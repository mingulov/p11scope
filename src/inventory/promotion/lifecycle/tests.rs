//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/promotion/lifecycle.rs
use super::*;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn domain() -> NativeDomainId {
    NativeDomainId::try_mint().expect("test domain mints")
}

fn image(cookie: u64, exec: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie: cookie,
        exec_id: exec,
    }
}

fn binding() -> SelectedActivationBinding {
    SelectedActivationBinding::new(domain(), 7, image(71, 72))
}

fn capacity() -> PromotionInstallCapacity {
    let coordinator = crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
        crate::attach::Scope::Pid(std::process::id()),
        crate::discovery::hooks::HookRegistry::builtin(),
        Vec::new(),
        vec![],
        crate::discovery::caller_registry::OsProcessSource,
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .expect("test coordinator builds");
    coordinator
        .reserve_promotion_install()
        .expect("test capacity reserves")
}

/// Scripted CAS source: mints for the expected binding, or refuses
/// on command. Records calls through a shared counter so tests pin
/// CAS-skipped-on-cancel.
struct StubSource {
    refuse: Option<NativeActivationRefusal>,
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl NativeActivationSource for StubSource {
    fn activate(
        &mut self,
        _session: &Session,
        expected: &SelectedActivationBinding,
    ) -> Result<NativeCasReceipt, NativeActivationRefusal> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(refusal) = self.refuse {
            return Err(refusal);
        }
        Ok(NativeCasReceipt::scripted(*expected))
    }
}

fn stub_source(
    refuse: Option<NativeActivationRefusal>,
) -> (Box<StubSource>, Arc<std::sync::atomic::AtomicUsize>) {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    (
        Box::new(StubSource {
            refuse,
            calls: Arc::clone(&calls),
        }),
        calls,
    )
}

#[test]
fn scripted_baseline_view_derives_for_live_original() {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    use crate::inventory_promotion::{CaptureId, Promoter};
    // The I4 fixture chain, pinned at home: a real self-pin, a
    // paired baseline view, a live promoter request, and a genuine
    // `for_request` derivation through every real check.
    let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
    let custody = crate::process::WeakProcessCustody::pinned_for_test(&pin);
    let incarnation = 1u32;
    let view = scripted_promotion_view_with_baseline_for_test(
        pin.pid(),
        pin.start_time(),
        incarnation,
        custody,
        0xC00,
        0xE9E,
    );
    let mut promoter = Promoter::new();
    assert!(promoter.enable(CaptureId::new(11)));
    promoter
        .request(Arc::clone(&view), CallerId(3), ModuleId(5))
        .expect("exact pair queues");
    let request = promoter.take_request().expect("mailbox holds it");
    let baseline = view
        .baseline()
        .expect("paired")
        .for_request(&request, &pin, incarnation)
        .expect("genuine derivation");
    assert!(
        baseline.matches_request(&request),
        "the derived baseline qualifies its request"
    );
    assert!(
        baseline.matches_original_and_exec(&pin, 0xE9E),
        "the row names the live original and exec"
    );
}

/// Poll until an event or the bound; tests fail loudly past it
/// instead of hanging on a wedged worker.
/// A destruction probe: the twin's liveness token moves into
/// the worker job and then into the built failure, so the twin's
/// `Weak` observes that specific owner's survival — alive while
/// retained, dead once destroyed. Never a recorded marker.
fn liveness_probe() -> (Arc<()>, std::sync::Weak<()>) {
    let probe = Arc::new(());
    let weak = Arc::downgrade(&probe);
    (probe, weak)
}

/// Wait for the probe to die: destruction past a detached worker
/// is asynchronous, so the negative control polls instead of
/// asserting on a single racy read.
fn wait_for_destruction(weak: &std::sync::Weak<()>, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        if weak.upgrade().is_none() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn poll_until(service: &mut SelectedLifecycleService, bound: Duration) -> Option<LifecycleEvent> {
    let deadline = Instant::now() + bound;
    let mut sink = std::io::sink();
    loop {
        if let Some(event) = service.poll(&mut sink) {
            return Some(event);
        }
        assert!(
            Instant::now() < deadline,
            "service emitted no event within the bound"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn proof_mint_binds_request_pair_and_binding() {
    let (_promoter, request) = taken_request_for_test();
    let lane = binding();
    let proof = SelectedActivationProof::mint(&request, lane, NativeCasReceipt::scripted(lane))
        .expect("matching receipt mints");
    assert_eq!(proof.pair(), PromotionPair::new(3, 5));
    assert!(proof.matches_lane(lane));
    let other = SelectedActivationBinding::new(lane.domain(), lane.generation(), image(9, 9));
    assert!(!proof.matches_lane(other));
}

#[test]
fn proof_mint_refuses_foreign_stale_and_mismatched_receipts() {
    let (_promoter, request) = taken_request_for_test();
    let lane = binding();
    let foreign = SelectedActivationBinding::new(domain(), lane.generation(), lane.image());
    let stale = SelectedActivationBinding::new(lane.domain(), lane.generation() + 1, lane.image());
    let mismatched = SelectedActivationBinding::new(lane.domain(), lane.generation(), image(9, 9));
    for wrong in [foreign, stale, mismatched] {
        assert_eq!(
            SelectedActivationProof::mint(&request, lane, NativeCasReceipt::scripted(wrong))
                .unwrap_err(),
            ProofMintRefusal::CasMismatch
        );
        assert!(!NativeCasReceipt::scripted(wrong).matches(lane));
    }
    assert!(
        !SelectedActivationProof::mint(&request, lane, NativeCasReceipt::scripted(lane))
            .expect("matching receipt mints")
            .matches_lane(foreign)
    );
}

#[test]
fn second_start_while_busy_refuses_and_keeps_first() {
    let (_promoter, first) = taken_request_for_test();
    let (_promoter, second) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    let (gate, release) = std::sync::mpsc::channel::<()>();
    service
        .start(first, capacity(), stub_source(None).0, move || {
            release.recv().expect("test releases the worker");
            PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
        })
        .expect("first start runs");
    assert!(!service.is_idle());
    assert_eq!(
        service
            .start(second, capacity(), stub_source(None).0, || {
                PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
            })
            .unwrap_err(),
        PromotionRefusal::Busy
    );
    gate.send(()).expect("test releases the worker");
    let event = poll_until(&mut service, Duration::from_secs(5)).expect("terminal event");
    assert!(
        matches!(event, LifecycleEvent::Status(_)),
        "failed job ends refused, never installing"
    );
    assert!(service.is_idle());
}

#[test]
fn failed_job_disposes_and_reports_preparation_failed() {
    let (mut promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    service
        .start(request, capacity(), stub_source(None).0, || {
            PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
        })
        .expect("start runs");
    let event = poll_until(&mut service, Duration::from_secs(5)).expect("terminal event");
    let LifecycleEvent::Status(update) = event else {
        panic!("failed job must not install");
    };
    assert_eq!(
        promoter.set_status(update),
        Some(super::super::PromotionState::Refused(
            PromotionRefusal::PreparationFailed
        ))
    );
    assert!(service.is_idle());
}

#[test]
fn worker_panic_reports_preparation_failed_without_installing() {
    let (mut promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    service
        .start(
            request,
            capacity(),
            stub_source(None).0,
            || -> PreparationOutcome { panic!("scripted worker panic") },
        )
        .expect("start runs");
    let event = poll_until(&mut service, Duration::from_secs(5)).expect("terminal event");
    let LifecycleEvent::Status(update) = event else {
        panic!("panicked worker must not install");
    };
    assert_eq!(
        promoter.set_status(update),
        Some(super::super::PromotionState::Refused(
            PromotionRefusal::PreparationFailed
        ))
    );
    assert!(service.is_idle());
}

#[test]
fn cancel_before_delivery_skips_cas_and_confirms_cancelled() {
    let (mut promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    let (gate, release) = std::sync::mpsc::channel::<()>();
    let (source, calls) = stub_source(None);
    service
        .start(request, capacity(), source, move || {
            release.recv().expect("test releases the worker");
            PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
        })
        .expect("start runs");
    service.note_cancel(PromotionEnd::Cancelled);
    gate.send(()).expect("test releases the worker");
    let event = poll_until(&mut service, Duration::from_secs(5)).expect("terminal event");
    let LifecycleEvent::Status(update) = event else {
        panic!("cancelled job must not install");
    };
    assert_eq!(
        promoter.set_status(update),
        Some(super::super::PromotionState::Ended(PromotionEnd::Cancelled))
    );
    assert!(service.is_idle());
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no activation CAS runs after cancellation was requested"
    );
}

fn scripted_subset(objects: &[(u32, u32)]) -> AttestedSubset {
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::{BTreeMap, BTreeSet};
    let required: BTreeMap<PinnedObjectId, BTreeSet<u32>> = objects
        .iter()
        .map(|(object, slot)| (PinnedObjectId(*object), BTreeSet::from([*slot])))
        .collect();
    AttestedSubset::scripted(
        crate::plan::AttachPlan::from_slots(Vec::new()),
        crate::discovery::identity::PinnedObjects::empty(),
        required,
    )
}

#[test]
fn subset_shape_accepts_exactly_one_required_object() {
    assert_eq!(validate_subset_shape(&scripted_subset(&[(3, 7)])), Ok(()));
}

#[test]
fn subset_shape_refuses_empty_and_ambiguous_coverage() {
    assert_eq!(
        validate_subset_shape(&scripted_subset(&[])),
        Err(PromotionRefusal::ManifestUnavailable)
    );
    assert_eq!(
        validate_subset_shape(&scripted_subset(&[(3, 7), (5, 9)])),
        Err(PromotionRefusal::EndpointAmbiguous)
    );
}

/// A thread-exit lag: dropped at worker termination, after the
/// outcome send. Models delivery preceding termination: the tick
/// must reap the message without waiting out thread exit.
struct ExitLag;
impl Drop for ExitLag {
    fn drop(&mut self) {
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[test]
fn poll_reaps_delivery_without_joining_a_live_worker() {
    thread_local! {
        static EXIT_LAG: std::cell::RefCell<Option<ExitLag>> =
            const { std::cell::RefCell::new(None) };
    }
    let (mut promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    service
        .start(request, capacity(), stub_source(None).0, || {
            EXIT_LAG.with(|slot| *slot.borrow_mut() = Some(ExitLag));
            PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
        })
        .expect("start runs");
    // No single poll waits out thread termination, even the one
    // that reaps the delivered outcome; the genuine terminal
    // status arrives from the detached delivery while the worker
    // still exits.
    let deadline = Instant::now() + Duration::from_secs(5);
    let event = loop {
        let tick = Instant::now();
        let mut sink = std::io::sink();
        if let Some(event) = service.poll(&mut sink) {
            break event;
        }
        assert!(
            tick.elapsed() < Duration::from_millis(100),
            "no single poll joins a live worker"
        );
        assert!(
            Instant::now() < deadline,
            "service emitted no event within the bound"
        );
        std::thread::sleep(Duration::from_millis(1));
    };
    let LifecycleEvent::Status(update) = event else {
        panic!("failed job must not install");
    };
    assert_eq!(
        promoter.set_status(update),
        Some(super::super::PromotionState::Refused(
            PromotionRefusal::PreparationFailed
        ))
    );
    assert!(service.is_idle());
}

#[test]
fn dropped_service_retains_unproved_owner_for_process_exit() {
    let id = SelectedLifecycleService::next_custody_test_id_for_test();
    let (probe, weak) = liveness_probe();
    let (mut promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    service
        .start(request, capacity(), stub_source(None).0, move || {
            PreparationOutcome::Failed(
                SelectedPreparationFailure::scripted_unproved_with_id(id)
                    .with_liveness_probe(probe),
            )
        })
        .expect("start runs");
    let event = poll_until(&mut service, Duration::from_secs(5)).expect("terminal event");
    let LifecycleEvent::Status(update) = event else {
        panic!("unproved job must not install");
    };
    assert_eq!(
        promoter.set_status(update),
        Some(super::super::PromotionState::Refused(
            PromotionRefusal::PreparationFailed
        ))
    );
    assert!(service.is_idle());
    drop(service);
    assert!(
        SelectedLifecycleService::custody_retained_ids_for_test().contains(&id),
        "this twin's unproved owner survives the service: {id}"
    );
    assert!(
        weak.upgrade().is_some(),
        "the destruction probe survives: the specific owner was retained, not just recorded"
    );
}

#[test]
fn dropped_service_without_retention_destroys_unproved_owner() {
    // Negative control: retention disabled (recording still
    // runs), so the marker still records while the probe must
    // observe destruction. Passes only if the probe is sensitive
    // to the owner's actual fate.
    let id = SelectedLifecycleService::next_custody_test_id_for_test();
    let (probe, weak) = liveness_probe();
    let (mut promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    service
        .start(request, capacity(), stub_source(None).0, move || {
            PreparationOutcome::Failed(
                SelectedPreparationFailure::scripted_unproved_with_id(id)
                    .with_liveness_probe(probe),
            )
        })
        .expect("start runs");
    let event = poll_until(&mut service, Duration::from_secs(5)).expect("terminal event");
    let LifecycleEvent::Status(update) = event else {
        panic!("unproved job must not install");
    };
    assert_eq!(
        promoter.set_status(update),
        Some(super::super::PromotionState::Refused(
            PromotionRefusal::PreparationFailed
        ))
    );
    assert!(service.is_idle());
    service.disable_retention_for_test();
    drop(service);
    assert!(
        SelectedLifecycleService::custody_retained_ids_for_test().contains(&id),
        "recording still runs with retention disabled: the marker alone cannot tell"
    );
    assert!(
        weak.upgrade().is_none(),
        "the probe dies: without retention the owner is destroyed"
    );
}

#[test]
fn dropped_service_retains_queued_outcome_for_process_exit() {
    let outcome_id = SelectedLifecycleService::next_custody_test_id_for_test();
    let (probe, weak) = liveness_probe();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let (_promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    let sent_rx = service.observe_post_send_for_test();
    service
        .start(request, capacity(), stub_source(None).0, move || {
            let outcome = PreparationOutcome::Failed(
                SelectedPreparationFailure::scripted_settled_with_id(outcome_id)
                    .with_liveness_probe(probe),
            );
            let _ = done_tx.send(());
            outcome
        })
        .expect("start runs");
    let channel_id = service
        .preparing_channel_id_for_test()
        .expect("preparing holds its channel");
    // Drop without polling: a delivered outcome is retained whole,
    // and a still-running worker's channel is retained so its late
    // send lands in custody. Either way this twin's own identity
    // survives; the drop itself never blocks and never joins.
    std::thread::sleep(Duration::from_millis(100));
    drop(service);
    let retained = SelectedLifecycleService::custody_retained_ids_for_test();
    assert!(
        retained.contains(&outcome_id) || retained.contains(&channel_id),
        "this twin's queued outcome ({outcome_id}) or its channel ({channel_id}) survives"
    );
    // The probe observes the specific outcome surviving — whether
    // retained directly (delivered) or through the retained
    // channel (late send). The job-done signal fires before the
    // wrapper's outcome send, so the twin also waits on the
    // post-send rendezvous: past it a descheduled worker no
    // longer owns the probe, and a broken retention would
    // already have settled and destroyed the outcome. No naked
    // sleep gates the survival check.
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the job builds its outcome");
    sent_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the wrapper's outcome send resolves");
    assert!(
        weak.upgrade().is_some(),
        "the destruction probe survives: the specific outcome was retained, not just recorded"
    );
}

#[test]
fn dropped_service_without_retention_destroys_queued_outcome() {
    // Negative control: retention disabled (recording still
    // runs). A delivered outcome drops in teardown; a late send
    // fails into the settle-and-drop path. Either way the probe
    // must observe destruction.
    let outcome_id = SelectedLifecycleService::next_custody_test_id_for_test();
    let (probe, weak) = liveness_probe();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let (_promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    service
        .start(request, capacity(), stub_source(None).0, move || {
            let outcome = PreparationOutcome::Failed(
                SelectedPreparationFailure::scripted_settled_with_id(outcome_id)
                    .with_liveness_probe(probe),
            );
            let _ = done_tx.send(());
            outcome
        })
        .expect("start runs");
    let channel_id = service
        .preparing_channel_id_for_test()
        .expect("preparing holds its channel");
    std::thread::sleep(Duration::from_millis(100));
    service.disable_retention_for_test();
    drop(service);
    let retained = SelectedLifecycleService::custody_retained_ids_for_test();
    assert!(
        retained.contains(&outcome_id) || retained.contains(&channel_id),
        "recording still runs with retention disabled: the marker alone cannot tell"
    );
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the job builds its outcome");
    assert!(
        wait_for_destruction(&weak, Duration::from_secs(5)),
        "the probe dies: without retention the queued outcome is destroyed"
    );
}

#[test]
fn dropped_service_retains_live_worker_channel_for_process_exit() {
    let (probe, weak) = liveness_probe();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let (_promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    let sent_rx = service.observe_post_send_for_test();
    let (gate, release) = std::sync::mpsc::channel::<()>();
    service
        .start(request, capacity(), stub_source(None).0, move || {
            release.recv().expect("test releases the worker");
            let outcome = PreparationOutcome::Failed(
                SelectedPreparationFailure::scripted_settled().with_liveness_probe(probe),
            );
            let _ = done_tx.send(());
            outcome
        })
        .expect("start runs");
    let channel_id = service
        .preparing_channel_id_for_test()
        .expect("preparing holds its channel");
    // Drop while the worker still runs: no delivery, no join, no
    // hang — this twin's own channel is retained for the late send.
    drop(service);
    assert!(
        SelectedLifecycleService::custody_retained_ids_for_test().contains(&channel_id),
        "this twin's live worker channel survives the service: {channel_id}"
    );
    // End-to-end channel liveness: the released worker's late
    // send must land in the retained channel instead of failing
    // into the settle-and-drop path. The probe rides the outcome
    // through the real channel — no marker. The job-done signal
    // fires before the wrapper's outcome send, so the twin waits
    // on the post-send rendezvous instead of a naked sleep: past
    // it a descheduled worker no longer owns the probe.
    gate.send(()).expect("the detached worker still exits");
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the worker builds its outcome");
    sent_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the wrapper's outcome send resolves");
    assert!(
        weak.upgrade().is_some(),
        "the late send lands in the retained channel: the outcome survives"
    );
}

#[test]
fn dropped_service_without_retention_drops_late_send() {
    // Negative control: the channel drops with the service, so
    // the released worker's late send fails into the
    // settle-and-drop path and the probe must observe the
    // outcome's destruction.
    let (probe, weak) = liveness_probe();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let (_promoter, request) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    let (gate, release) = std::sync::mpsc::channel::<()>();
    service
        .start(request, capacity(), stub_source(None).0, move || {
            release.recv().expect("test releases the worker");
            let outcome = PreparationOutcome::Failed(
                SelectedPreparationFailure::scripted_settled().with_liveness_probe(probe),
            );
            let _ = done_tx.send(());
            outcome
        })
        .expect("start runs");
    let channel_id = service
        .preparing_channel_id_for_test()
        .expect("preparing holds its channel");
    service.disable_retention_for_test();
    drop(service);
    assert!(
        SelectedLifecycleService::custody_retained_ids_for_test().contains(&channel_id),
        "recording still runs with retention disabled: the marker alone cannot tell"
    );
    gate.send(()).expect("the detached worker still exits");
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the worker builds its outcome");
    assert!(
        wait_for_destruction(&weak, Duration::from_secs(5)),
        "the probe dies: without retention the late send fails and the outcome is destroyed"
    );
}

#[test]
fn quiet_service_polls_none_and_confirms_nothing() {
    let mut service = SelectedLifecycleService::new();
    assert!(service.is_idle());
    let mut sink = std::io::sink();
    assert!(service.poll(&mut sink).is_none());
    assert!(service.note_installed().is_none());
    service.note_cancel(PromotionEnd::Cancelled);
    assert!(service.poll(&mut sink).is_none());
}

/// A worker thread the host refuses to create refuses the request; the
/// service stays idle and runs the next one.
#[test]
fn a_worker_that_cannot_be_created_refuses_and_stays_idle() {
    let (_promoter, first) = taken_request_for_test();
    let (_promoter, second) = taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    let job = || PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled());
    assert_eq!(
        service.start_on(
            crate::threads::builder().stack_size(1 << 60),
            first,
            capacity(),
            stub_source(None).0,
            job,
        ),
        Err(PromotionRefusal::PreparationFailed)
    );
    assert!(service.is_idle());
    service
        .start(second, capacity(), stub_source(None).0, job)
        .expect("the service starts the next request");
    poll_until(&mut service, Duration::from_secs(5)).expect("terminal event");
}
