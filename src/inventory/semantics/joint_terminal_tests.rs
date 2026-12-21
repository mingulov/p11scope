//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs
use super::*;
use crate::attach::ProducerDetachProgress;
use crate::discovery::caller_registry::RegistryLimits;
use crate::discovery::hooks::HookRegistry;
use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
use p11scope_ebpf_common::SlotSemantics;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

/// Scripted owned-detach progress for lanes without a live Session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetachScript {
    Pending,
    Complete,
    Unproved,
}

/// Scripted stash floor proving calls still route to this stub:
/// a lane without substituted I/O answers `None`.
const STUB_STASH_FLOOR: u64 = 77;

/// Shared stub state: the lane owns the stub, the test owns this.
struct WoundDownState {
    detach: DetachScript,
    failures: Vec<String>,
    detach_polls: usize,
    begin_calls: usize,
    finish_calls: usize,
}

/// Drop spy: proves the lane retains (or releases) its substituted I/O.
struct DropWatch(Rc<Cell<bool>>);

impl Drop for DropWatch {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

/// Substituted terminal I/O beneath the wound-down path: scripted
/// detach progress with kept failures, an H0 stop batch, and call
/// counts. Every other method is inert.
struct WoundDownStub {
    state: Rc<RefCell<WoundDownState>>,
    _watch: DropWatch,
}

impl LaneTestIo for WoundDownStub {
    fn stash_pending_floor(&self) -> Option<u64> {
        Some(STUB_STASH_FLOOR)
    }

    fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        self.state.borrow_mut().begin_calls += 1;
        Ok(())
    }

    fn poll_terminal_detach(
        &mut self,
        _out: &mut dyn std::io::Write,
    ) -> anyhow::Result<ProducerDetachProgress> {
        let mut state = self.state.borrow_mut();
        state.detach_polls += 1;
        match state.detach {
            DetachScript::Pending => Ok(ProducerDetachProgress::Pending),
            DetachScript::Complete => Ok(ProducerDetachProgress::Complete),
            DetachScript::Unproved => {
                anyhow::bail!("terminal detach unproved: {}", state.failures.join("; "))
            }
        }
    }

    fn validate_current(
        &mut self,
        _receipt: &CurrentPartitionReceipt,
        _report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal> {
        Err(CurrentReceiptRefusal::Stopped)
    }

    fn tick(&mut self, _domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }

    fn refresh(
        &mut self,
        _pin: Arc<PidPin>,
        _slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
        self.state.borrow_mut().finish_calls += 1;
        SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        None
    }

    fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
        LaneDrainOutcome {
            records: 0,
            post_q: false,
            backlog: false,
            failed: false,
        }
    }

    fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
        LaneDrainOutcome {
            records: 0,
            post_q: false,
            backlog: false,
            failed: false,
        }
    }
}

/// One scripted slot forms a shell lane: no Session, maps or cursor.
fn shell_lane_for_test() -> AttestedSemanticLane {
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: 0,
        object: PinnedObjectId(7),
        object_path: "joint-terminal-test".into(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: SlotSemantics::COUNT_ONLY,
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: Vec::new(),
    };
    let plan = crate::plan::AttachPlan::from_slots(vec![slot]);
    let subset = AttestedSubset::scripted(plan, PinnedObjects::empty(), BTreeMap::new());
    AttestedSemanticLane::start(
        subset,
        &Scope::Pid(std::process::id()),
        BackendSelection::Auto,
    )
    .expect("one scripted slot forms a shell lane")
}

fn coordinator_for_test() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .expect("a test coordinator builds")
}

fn io_lane_for_test(
    detach: DetachScript,
) -> (
    AttestedSemanticLane,
    Rc<RefCell<WoundDownState>>,
    Rc<Cell<bool>>,
) {
    let mut lane = shell_lane_for_test();
    let state = Rc::new(RefCell::new(WoundDownState {
        detach,
        failures: Vec::new(),
        detach_polls: 0,
        begin_calls: 0,
        finish_calls: 0,
    }));
    let dropped = Rc::new(Cell::new(false));
    lane.install_test_io(Box::new(WoundDownStub {
        state: Rc::clone(&state),
        _watch: DropWatch(Rc::clone(&dropped)),
    }));
    (lane, state, dropped)
}

#[test]
fn joint_lane_without_machine_has_no_machine_or_frame() {
    let lane = shell_lane_for_test();
    assert!(!lane.has_joint_machine());
    assert!(!lane.has_joint_frame());
}

#[test]
fn joint_lane_test_frame_seam_reports_first() {
    let mut lane = shell_lane_for_test();
    assert!(!lane.has_joint_frame());
    lane.set_test_joint_frame(true);
    assert!(lane.has_joint_frame());
    // The seam wins even over a finished lane: it is checked first.
    lane.test_finished = true;
    assert!(lane.has_joint_frame());
    lane.set_test_joint_frame(false);
    assert!(!lane.has_joint_frame());
}

/// Discovery-service spy beneath the linked pump: counts owner-seam
/// services; every other method is inert.
struct DiscoverySpy {
    calls: Rc<Cell<usize>>,
}

impl LaneTestIo for DiscoverySpy {
    fn service_live_discovery(&mut self) {
        self.calls.set(self.calls.get() + 1);
    }

    fn validate_current(
        &mut self,
        _receipt: &CurrentPartitionReceipt,
        _report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal> {
        Err(CurrentReceiptRefusal::Stopped)
    }

    fn tick(&mut self, _domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }

    fn refresh(
        &mut self,
        _pin: Arc<PidPin>,
        _slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
        SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        None
    }

    fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
        LaneDrainOutcome {
            records: 0,
            post_q: false,
            backlog: false,
            failed: false,
        }
    }

    fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
        LaneDrainOutcome {
            records: 0,
            post_q: false,
            backlog: false,
            failed: false,
        }
    }
}

/// A substituted linked Joint lane with a discovery spy: the pump's
/// test half. Each arm below flips one input from this healthy base.
fn linked_pump_lane_for_test() -> (AttestedSemanticLane, Rc<Cell<usize>>) {
    let mut lane = shell_lane_for_test();
    let calls = Rc::new(Cell::new(0));
    lane.install_test_io(Box::new(DiscoverySpy {
        calls: Rc::clone(&calls),
    }));
    lane.set_test_joint_machine(true);
    lane.set_test_joint_linked(true);
    (lane, calls)
}

fn pump_budget_for_test() -> (usize, std::time::Instant) {
    (
        8,
        std::time::Instant::now() + std::time::Duration::from_secs(10),
    )
}

#[test]
fn linked_pump_services_substituted_owner_seam() {
    // Positive: linked + machine + test I/O forwards to the owner
    // seam once and reports zero drained records (the test arm
    // counts, it never drains). Kills a missing test-arm forward.
    let (mut lane, calls) = linked_pump_lane_for_test();
    let (work, deadline) = pump_budget_for_test();
    assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
    assert_eq!(calls.get(), 1, "the pump forwards to the owner seam");
}

#[test]
fn linked_pump_skips_unlinked_and_machineless_lanes() {
    // Linked-only: the same lane unlinked never touches the seam.
    // Kills a pump without the linked gate and the guard-relax
    // variant (the classic lane service must not gain Joint lanes).
    let (mut lane, calls) = linked_pump_lane_for_test();
    lane.set_test_joint_linked(false);
    let (work, deadline) = pump_budget_for_test();
    assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
    assert_eq!(calls.get(), 0);
    // Machine-required: linked but machineless never touches it.
    let (mut lane, calls) = linked_pump_lane_for_test();
    lane.set_test_joint_machine(false);
    assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
    assert_eq!(calls.get(), 0);
}

#[test]
fn linked_pump_skips_terminal_and_gated_lanes() {
    // Terminal skips: finished, exit-retained and gated lanes
    // answer Ok(0) without touching the seam.
    let (work, deadline) = pump_budget_for_test();
    let (mut lane, calls) = linked_pump_lane_for_test();
    lane.test_finished = true;
    assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
    assert_eq!(calls.get(), 0);
    let (mut lane, calls) = linked_pump_lane_for_test();
    lane.exit_retained = true;
    assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
    assert_eq!(calls.get(), 0);
    let (mut lane, calls) = linked_pump_lane_for_test();
    lane.test_gated = true;
    assert_eq!(lane.service_linked_live_discovery(work, deadline), Ok(0));
    assert_eq!(calls.get(), 0);
}

#[test]
fn linked_pump_skips_empty_and_expired_budgets() {
    // Budget discipline: no work or an expired deadline never
    // touches the seam. Kills an unbounded-seam variant.
    let (mut lane, calls) = linked_pump_lane_for_test();
    let (_, deadline) = pump_budget_for_test();
    assert_eq!(lane.service_linked_live_discovery(0, deadline), Ok(0));
    assert_eq!(calls.get(), 0);
    let (mut lane, calls) = linked_pump_lane_for_test();
    let expired = std::time::Instant::now() - std::time::Duration::from_secs(1);
    assert_eq!(lane.service_linked_live_discovery(8, expired), Ok(0));
    assert_eq!(calls.get(), 0);
}

#[test]
fn live_start_refuses_unattested_before_any_factory_work() {
    // The conversion-envelope guard runs before the attested
    // factory with or without a journal request: no BPF access,
    // no bypass under the flag.
    use crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset;
    for journal in [
        None,
        Some(&crate::attach::journal::JournalSpec { key_sizes: false }),
    ] {
        let attach = AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![]),
            PinnedObjects::empty(),
            BTreeMap::new(),
        );
        let convert = AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![]),
            PinnedObjects::empty(),
            BTreeMap::new(),
        );
        assert!(
            matches!(
                AttestedSemanticLane::start_live(
                    attach,
                    convert,
                    &crate::attach::Scope::Pid(std::process::id()),
                    crate::attach::BackendSelection::Auto,
                    journal,
                ),
                Err(SemanticRefusal::Unattested)
            ),
            "journal={}: an empty conversion envelope refuses first",
            journal.is_some()
        );
    }
}

#[test]
fn live_pump_arm_calls_the_capture_and_maps_faults() {
    // The live arm needs privilege, so this pins its wiring: the
    // arm calls the shared live-discovery service on the real
    // session, maps a transport fault to Unavailable, and never
    // assigns the machine (a fault must not latch). Kills the
    // neutered-live mutant, which drops the capture call.
    let production = crate::test_support::split_sources::read("src/inventory/semantics.rs")
        .split_once("mod joint_terminal_tests")
        .unwrap()
        .0;
    let arm = production
        .split_once("fn service_linked_live_discovery(")
        .unwrap()
        .1
        .split_once("\n    }\n")
        .unwrap()
        .0;
    assert!(
        arm.contains(".service_live_discovery_until(&mut live.session, work, deadline)"),
        "the live arm pumps through the shared service: {arm}"
    );
    assert!(
        arm.contains("SemanticRefusal::Unavailable"),
        "a live transport fault refuses: {arm}"
    );
    assert!(
        !arm.contains("live_joint_machine = "),
        "a live fault never latches the machine: {arm}"
    );
}

#[test]
fn wound_down_before_finished_refuses() {
    let mut coordinator = coordinator_for_test();
    let mut lane = shell_lane_for_test();
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Err(SemanticRefusal::Unavailable)
    );
    // Substituted I/O does not waive the gate, and the detach is
    // never polled before Finish.
    let (mut lane, shared, _) = io_lane_for_test(DetachScript::Complete);
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Err(SemanticRefusal::Unavailable)
    );
    assert_eq!(shared.borrow().detach_polls, 0);
    // An exit-retained lane refuses before any other gate, still
    // without touching the detach — even unfinished.
    lane.exit_retained = true;
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Err(SemanticRefusal::Unavailable)
    );
    assert_eq!(shared.borrow().detach_polls, 0);
}

#[test]
fn wound_down_pending_detach_returns_false() {
    let mut coordinator = coordinator_for_test();
    let (mut lane, shared, _) = io_lane_for_test(DetachScript::Pending);
    lane.test_finished = true;
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Ok(false)
    );
    assert_eq!(shared.borrow().detach_polls, 1);
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Ok(false)
    );
    assert_eq!(shared.borrow().detach_polls, 2);
}

#[test]
fn wound_down_complete_detach_reports_drained_true() {
    let mut coordinator = coordinator_for_test();
    let (mut lane, shared, _) = io_lane_for_test(DetachScript::Complete);
    lane.test_finished = true;
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Ok(true)
    );
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Ok(true)
    );
    assert_eq!(shared.borrow().detach_polls, 2);
    // A finished shell lane has nothing to detach; the shared
    // retired-file chain is already empty.
    let mut lane = shell_lane_for_test();
    lane.test_finished = true;
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Ok(true)
    );
}

#[test]
fn wound_down_unproved_detach_errors_and_keeps_first_failure() {
    let mut coordinator = coordinator_for_test();
    let (mut lane, shared, _) = io_lane_for_test(DetachScript::Unproved);
    lane.test_finished = true;
    shared.borrow_mut().failures = vec![
        "joined producer cleanup did not prove complete settlement".into(),
        "a later poll failure".into(),
    ];
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Err(SemanticRefusal::Unavailable)
    );
    assert_eq!(
        shared.borrow().failures,
        vec![
            "joined producer cleanup did not prove complete settlement".to_string(),
            "a later poll failure".to_string(),
        ],
        "the first error is kept, nothing consumed or overwritten"
    );
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Err(SemanticRefusal::Unavailable)
    );
    assert_eq!(shared.borrow().detach_polls, 2);
}

#[test]
fn take_before_wound_down_refuses() {
    let mut lane = shell_lane_for_test();
    assert!(lane.take_joined_session().unwrap().is_none());
    // A finished frameless lane without a recorded wound-down
    // refuses: the poll-before-take order is enforced in-API.
    lane.test_finished = true;
    assert!(matches!(
        lane.take_joined_session(),
        Err(SemanticRefusal::Unavailable)
    ));
    // A retained frame blocks the take even when finished.
    lane.set_test_joint_frame(true);
    assert!(lane.take_joined_session().unwrap().is_none());
    lane.set_test_joint_frame(false);
    // Substituted lanes never ran a native session, but the
    // recorded wound-down is still required first.
    let (mut lane, _, _) = io_lane_for_test(DetachScript::Complete);
    lane.test_finished = true;
    assert!(matches!(
        lane.take_joined_session(),
        Err(SemanticRefusal::Unavailable)
    ));
}

#[test]
fn take_after_recorded_wound_down_hands_off_finished_and_frame() {
    // Production takes the live Session here, so a later
    // `is_finished` reads false and no frame is retained. The
    // substituted take mirrors that handoff: no native session
    // ran, but finished and the frame go with it.
    let mut coordinator = coordinator_for_test();
    let (mut lane, _, _) = io_lane_for_test(DetachScript::Complete);
    lane.test_finished = true;
    lane.set_test_joint_frame(true);
    lane.set_test_joint_machine(true);
    assert_eq!(
        lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
        Ok(true)
    );
    lane.set_test_joint_frame(false);
    assert!(lane.take_joined_session().unwrap().is_none());
    assert!(
        !lane.is_finished(),
        "the handoff takes finished with the session, like production"
    );
    assert!(
        !lane.has_joint_frame(),
        "the handoff takes the retained frame too"
    );
    assert!(
        !lane.has_joint_machine(),
        "the handoff takes the machine answer with the session"
    );
    // A second take stays not-ready, never a refusal: nothing is
    // left to hand off, exactly like a taken live lane.
    assert!(lane.take_joined_session().unwrap().is_none());
}

#[test]
fn take_after_abandon_refuses() {
    let mut coordinator = coordinator_for_test();
    let mut lane = shell_lane_for_test();
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain")
        .expect("disposition-required admits abandon");
    assert!(matches!(
        lane.take_joined_session(),
        Err(SemanticRefusal::Unavailable)
    ));
    assert!(matches!(
        lane.take_joined_session(),
        Err(SemanticRefusal::Unavailable)
    ));
}

#[test]
fn abandon_when_not_admitted_refuses() {
    let mut coordinator = coordinator_for_test();
    let mut lane = shell_lane_for_test();
    assert!(matches!(
        lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain"),
        Err(SemanticRefusal::Unavailable)
    ));
    assert!(!lane.is_finished());
    assert!(!lane.exit_retained);
    assert!(coordinator.registry().gaps().is_empty());
    // A refused abandon drops nothing: the substituted I/O stays
    // installed and answers afterwards.
    let (mut lane, shared, dropped) = io_lane_for_test(DetachScript::Pending);
    assert!(matches!(
        lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain"),
        Err(SemanticRefusal::Unavailable)
    ));
    assert!(!dropped.get());
    assert_eq!(shared.borrow().finish_calls, 0);
    assert_eq!(lane.stash_pending_floor(), Some(STUB_STASH_FLOOR));
    assert!(!dropped.get());
}

#[test]
fn abandon_on_disposition_builds_terminal_batch_and_retains() {
    let mut coordinator = coordinator_for_test();
    let (mut lane, shared, dropped) = io_lane_for_test(DetachScript::Pending);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    let domain = lane.domain();
    let batch = lane
        .abandon_finish_for_exit(&mut coordinator, "native ownership uncertain")
        .expect("disposition-required admits abandon");
    assert!(lane.is_finished());
    assert!(lane.exit_retained);
    assert_eq!(shared.borrow().finish_calls, 1);
    assert_eq!(batch.domain(), domain);
    assert!(batch.is_empty());
    // Scope gaps stage until publication; commit, then read back.
    coordinator
        .commit_batch(false)
        .expect("a fresh coordinator commits");
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].subject, "joint finish abandoned for exit");
    assert_eq!(gaps[0].reason, "native ownership uncertain");
    // Nothing is dropped and no detach begins: the substituted I/O
    // stays installed, unpolled, and answers afterwards.
    assert!(!dropped.get());
    assert_eq!(shared.borrow().detach_polls, 0);
    assert_eq!(shared.borrow().begin_calls, 0);
    assert!(lane.is_live());
    assert_eq!(lane.stash_pending_floor(), Some(STUB_STASH_FLOOR));
    assert!(!dropped.get());
    drop(lane);
    assert!(
        dropped.get(),
        "the drop watch fires: retention was real, not a dead spy"
    );
}

#[test]
fn abandon_then_poll_and_take_refuse_forever() {
    let mut coordinator = coordinator_for_test();
    let (mut lane, shared, _) = io_lane_for_test(DetachScript::Complete);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain")
        .expect("disposition-required admits abandon");
    for _ in 0..2 {
        assert_eq!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        );
        assert!(matches!(
            lane.take_joined_session(),
            Err(SemanticRefusal::Unavailable)
        ));
    }
    assert_eq!(
        shared.borrow().detach_polls,
        0,
        "refused polls never touch the detach"
    );
}

#[test]
fn abandon_on_joint_shell_lane_runs_once_and_records() {
    // The Joint path's abandon without substituted I/O (the live
    // `None` arm): a Joint-marked shell lane with a latched
    // disposition abandons once — terminal batch, finished,
    // exit-retained, one gap — and the second call refuses per
    // the contract ("A second call refuses: the first abandon
    // already exit-retained the lane.").
    let mut coordinator = coordinator_for_test();
    let mut lane = shell_lane_for_test();
    lane.set_test_joint_frame(true);
    lane.set_test_joint_machine(true);
    assert!(lane.has_joint_frame(), "the seam marks a Joint lane");
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    let domain = lane.domain();
    let batch = lane
        .abandon_finish_for_exit(&mut coordinator, "native ownership uncertain")
        .expect("disposition-required admits abandon on the Joint path");
    assert!(lane.is_finished(), "the abandon finishes the lane");
    assert!(lane.exit_retained, "the lane stays exit-retained");
    assert_eq!(batch.domain(), domain, "the batch names the lane");
    assert!(batch.is_empty(), "an empty finish abandons empty");
    // Scope gaps stage until publication; commit, then read back.
    coordinator
        .commit_batch(false)
        .expect("a fresh coordinator commits");
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1, "one abandon, one gap");
    assert_eq!(gaps[0].subject, "joint finish abandoned for exit");
    assert_eq!(gaps[0].reason, "native ownership uncertain");
    assert!(
        matches!(
            lane.abandon_finish_for_exit(&mut coordinator, "native ownership uncertain"),
            Err(SemanticRefusal::Unavailable)
        ),
        "a second abandon refuses: the first already exit-retained the lane"
    );
    coordinator
        .commit_batch(false)
        .expect("a fresh coordinator commits");
    assert_eq!(
        coordinator.registry().gaps().len(),
        1,
        "the refused abandon records nothing more"
    );
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        ),
        "the retained lane refuses the wound-down"
    );
    assert!(
        matches!(
            lane.take_joined_session(),
            Err(SemanticRefusal::Unavailable)
        ),
        "the retained lane refuses the take"
    );
}
