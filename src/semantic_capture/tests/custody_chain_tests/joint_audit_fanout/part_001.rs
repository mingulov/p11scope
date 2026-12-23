use crate::semantics_objects::journal::{
    BootstrapReceipt, ScriptedBirthSource, SessionClosureGrant,
};
use crate::semantics_objects::{Lifetime, ObjectEffect, ObjectGap};

/// The allocation budget is not the first poll's work allowance. Reading
/// one BEGIN must leave room for its later physical END in this SAME owner.
#[test]
fn joint_machine_initial_work_preserves_full_original_capacity() {
    let mut scene = JointScene::for_audit(1);
    let pid = std::process::id();
    scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    let (begin, end) = scene.encoded(pid, 0, "C_SignInit", 1);
    scene.drain.source_mut().push_record(begin.to_vec());
    let reserve = scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_storage_reserver();
    let (mut raw, poll) = RawJointQuantum::begin_bounded_with_adapter(
        &mut scene.drain,
        &publish_object_descriptors(),
        4_096,
        1,
        None,
        &BirthFault,
        &scene.producers,
        |bytes| reserve.reserve(bytes),
        scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut(),
    )
    .unwrap();
    assert_eq!(poll.unwrap().attempted, 1);
    assert_eq!(scene.drain.source_mut().remaining(), 0);
    let identity = raw.h0_identity();
    let held = scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    // A genuine idle poll between the original BEGIN and END is not a new
    // allocation or an admission/terminal for that unfinished invocation.
    let idle = raw
        .continue_bounded_with_adapter(
            &mut scene.drain,
            &publish_object_descriptors(),
            1,
            None,
            &BirthFault,
            &scene.producers,
            scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
        )
        .unwrap();
    assert_eq!(idle.attempted, 0);
    scene.drain.source_mut().push_record(end.to_vec());
    let completed = raw
        .continue_bounded_with_adapter(
            &mut scene.drain,
            &publish_object_descriptors(),
            1,
            None,
            &BirthFault,
            &scene.producers,
            scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
        )
        .unwrap();
    assert_eq!(completed.attempted, 1);
    assert!(raw.h0_identity() == identity);
    assert_eq!(raw.pending_h0_records(), 1);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        held
    );
    assert_eq!(scene.drain.source_mut().remaining(), 0);
}

/// Zero initial work is unobserved, not an observed-empty read certificate.
#[test]
fn joint_machine_zero_initial_work_never_observes_empty() {
    let mut scene = JointScene::for_audit(1);
    let pid = std::process::id();
    scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    scene.push(pid, 0, "C_SignInit", 1);
    let boundary = scene.drain.consumption_cut().unwrap();
    let reserve = scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_storage_reserver();
    let adapter = scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut();
    let (mut raw, poll) = RawJointQuantum::begin_bounded_with_adapter(
        &mut scene.drain,
        &publish_object_descriptors(),
        4_096,
        0,
        None,
        &BirthFault,
        &scene.producers,
        |bytes| reserve.reserve(bytes),
        adapter,
    )
    .unwrap();
    assert!(
        poll.is_none(),
        "no poll result exists until the cursor was actually serviced"
    );
    assert_eq!(scene.drain.source_mut().remaining(), 2);
    assert!(boundary.same_boundary(&scene.drain.consumption_cut().unwrap()));
    assert_eq!(raw.pending_h0_records(), 0);
    assert_eq!(
        raw.validate_preparation(adapter, &scene.producers),
        Err(RawQuantumRefusal::H0Undelivered)
    );
    {
        let mut owned = scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *owned;
        let empty_report = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(empty_report.calls().count(), 0);
        assert_eq!(
            raw.validate_preparation(adapter, &scene.producers),
            Err(RawQuantumRefusal::H0Undelivered),
            "an H0 report cannot turn an unpolled Raw into an observed cut"
        );
    }
    let identity = raw.h0_identity();
    let poll = raw
        .continue_bounded_with_adapter(
            &mut scene.drain,
            &publish_object_descriptors(),
            1,
            None,
            &BirthFault,
            &scene.producers,
            adapter,
        )
        .unwrap();
    assert_eq!(poll.attempted, 1);
    assert_eq!(scene.drain.source_mut().remaining(), 1);
    assert!(raw.h0_identity() == identity);
}

// The machine owns all policy/state. This test adapter replaces only the
// existing Session cursor/map leaves and calls the real Capture, coordinator,
// birth validator and scoped native-reader builder below that boundary.
struct MachineNativeRows {
    publisher: NativePublisher,
    rows: std::collections::BTreeMap<crate::semantics_objects::ObjectDomain, Vec<NativeBirthRows>>,
    reads: Cell<(usize, usize)>,
    preparations: Vec<(
        crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        bool,
    )>,
    fail_after_preparation: bool,
    fail_births: bool,
    // One-shot refusal of the next scoped native read: the transient
    // whole-quantum re-validation a busy host can hit mid-run, or the
    // permanent reason a twin poses at the same seam.
    fail_native_once: Option<SemanticRefusal>,
    // Unmarked births stamp exec_attach_gen 0: the task predates the
    // lane's closure (a late attach), so the attach-observed fallback
    // applies deterministically, whatever the global attachment counter.
    predating_births: bool,
    absence_reads: Vec<(u64, ImageIdentity, u32)>,
    birth_outcomes: Vec<(
        u32,
        Result<crate::semantics_objects::journal::BirthKind, BirthObservationRefusal>,
    )>,
    pending_q_resolutions: usize,
    pending_q_calls: usize,
    collect_calls: usize,
    continue_calls: usize,
}

struct HeldMachineIo<'a> {
    drain: &'a mut EventDrain<ScriptedRecords>,
    h0: &'a SharedH0,
    producers: &'a SessionDrainProducers,
    attached: &'a crate::attach::AttachedSemanticSet,
    native: &'a mut MachineNativeRows,
    finish: Option<&'a mut FinishMachineFixture>,
    live_discovery: Option<&'a mut LiveMachineDiscovery>,
    stage_probe: Option<&'a mut StageFinishProbe>,
}

impl HeldMachineIo<'_> {
    fn checked_events_end(&mut self, calls_from: Option<usize>) -> usize {
        let script = &mut self.h0.0.borrow_mut().io.script;
        script.checked_events_end(self.drain, calls_from)
    }

    /// As [`JointMachineIo::reach_skipped_hooks`] does for the Session.
    fn reach_skip(&mut self) -> Option<u64> {
        let script = &mut self.h0.0.borrow_mut().io.script;
        let at = script.check_hooks(self.drain);
        (script.hooks.ring.reach_skip(at)).then_some(script.last_health.fault)
    }
}

/// An optional staged EVENTS drain behind `HeldMachineIo::stage_events`,
/// recording every stop the machine passes. `None` (every existing test)
/// keeps the trait's no-op; only armed finish tests observe staging.
struct StageFinishProbe {
    drain: crate::events::EventDrain<crate::events::StagedEvents<crate::events::ScriptedRecords>>,
    stops: Vec<Option<usize>>,
}

/// Original terminal I/O only. The machine owns Q, the final Raw, reports,
/// leases and publication association; these counters observe actual calls.
struct FinishMachineFixture {
    observer: crate::attach::CollectedFinishQObserverForTest,
    staged: crate::attach::DiscoveryStage,
    stop_requests: usize,
    q_observations: usize,
    at_q_coverage_failures: usize,
    stops: usize,
    at_stop: Option<FinishStopObservation>,
    /// F2 arm, default-off: a disclosing H0 stop simulation. The real
    /// `stop_collected_at_q` never drains disclosures, so a stop whose
    /// quadrant carries identities exists only when a twin arms these.
    /// The armed quadrant joins the stop report after the real stop,
    /// ahead of the collected stop union; existing tests arm nothing
    /// and observe byte-identical behavior.
    stop_disclosures: Vec<ReloadNotExcludedReport>,
    stop_snapshots: (u64, u64),
    /// F2 arm for take-refresh shed: the armed stop report carries
    /// shed interests. Default-off like the quadrant above.
    stop_take_shed: u32,
    /// Snapshot of the REAL stop report's shed immediately after
    /// `stop_collected_at_q`, before posed extras join: proves which
    /// shed the production at-Q drain carried (posed twins assert on
    /// this; existing tests ignore it).
    stop_real_shed: u32,
    /// Arm for the at-Q terminal-drain twin: pose one pending ingress
    /// refusal (spent budget, drained queue, one fresh key refused)
    /// immediately before the real at-Q stop, so no interim tick can
    /// drain it first. Default-off; existing tests observe
    /// byte-identical behavior.
    pose_pending_refusal_at_stop: bool,
}

struct FinishStopObservation {
    raw: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    revision: u64,
    reduced: u64,
    validations: usize,
    h3: (usize, bool),
}

impl HeldMachineIo<'_> {
    /// Match Session's fresh original-cursor check before any at-Q leaf.
    /// A pending prefix may precede Q; its producers may never advance Q.
    fn validate_finish_q(
        &self,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<(), SemanticRefusal> {
        let finish = self.finish.as_deref().ok_or(SemanticRefusal::Unavailable)?;
        let events = self
            .drain
            .consumption_cut()
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let drain = finish.observer.discovery_drain();
        let discovery = crate::events::discovery_drain_positions(drain);
        if !q.matches_owner(self.producers, finish.observer.discovery_domain())
            || !q.matches_discovery_drain(self.producers, drain)
            || !q.covers_events_bounds(&events)
            || events.producer_bound() != q.events_stop()
            || discovery.producer != q.discovery_stop()
            || discovery.consumer > q.discovery_stop()
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(())
    }
}
