//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/setup.rs

use super::*;

/// The snapshot's resume grants: the single decider of whether a WorkLimit
/// pass runs again. It reads one `O(1)` [`ResumeObservation`] per accepted
/// pass; the covered ground itself is the cursor store's
/// [`ResumeHistory`], updated where each cursor is recorded inside the
/// credited scan, so publication and `finish_pass` never revisit cursors.
///
/// Termination: a WorkLimit pass is granted only by (a) the one initial
/// grant, spent by the first observation with unfinished work; (b) the
/// one settle grant; or (c) an observation whose progress rose past the
/// covered ground of an admitted (identity, layout) pair — finitely many,
/// see [`ResumeHistory`]. Work left by a stall stays the named
/// in-progress gap.
///
/// [`ResumeObservation`]: crate::discovery::scan_pass::ResumeObservation
/// [`ResumeHistory`]: crate::discovery::scan_pass::ResumeHistory
#[derive(Debug, Default)]
pub(in crate::inventory) struct SnapshotResumeLedger {
    /// The last observed pass left unfinished cursors.
    pub(in crate::inventory) unfinished: bool,
    /// The observed pass before it left unfinished cursors.
    pub(in crate::inventory) prev_unfinished: bool,
    /// The last observation earns a resume: it rose past covered ground
    /// or spent the initial grant.
    pub(in crate::inventory) advanced: bool,
    /// The initial unfinished grant was spent.
    pub(in crate::inventory) initial_granted: bool,
    /// The one settle pass was granted: once spent, later convergences
    /// end the snapshot instead of settling again.
    pub(in crate::inventory) settle_granted: bool,
    /// The posed twins' resume history, standing in for the cursor
    /// store's (production keeps it beside the cursors).
    #[cfg(test)]
    pub(in crate::inventory) posed: crate::discovery::scan_pass::ResumeHistory,
}

impl SnapshotResumeLedger {
    /// Observe one accepted pass's resume summary.
    pub(in crate::inventory) fn observe(
        &mut self,
        observation: crate::discovery::scan_pass::ResumeObservation,
    ) {
        let unfinished = observation.unfinished;
        let initial = unfinished && !self.initial_granted;
        self.initial_granted |= unfinished;
        self.prev_unfinished = self.unfinished;
        self.unfinished = unfinished;
        self.advanced = unfinished && (observation.raised || initial);
    }

    /// Whether the last pass left unfinished decode progress that earns
    /// another pass: past covered ground, or the first unfinished pass.
    /// When nothing moves past covered ground the fresh allowance moved
    /// no committed work forward, so the snapshot stops and reports the
    /// live in-progress gap honestly instead of spinning.
    pub(in crate::inventory) fn advancing(&self) -> bool {
        self.advanced
    }

    /// Whether the snapshot owes its one settle pass: the last pass left
    /// no unfinished decode progress, but the transaction still
    /// stopped on the work allowance — a scan that converged with
    /// no budget left to bind and publish. The settle pass re-emits
    /// the completed decode at ~zero work with a fresh allowance,
    /// so the bind runs. The grant is explicit and single-use: once
    /// spent, later convergences end the snapshot honestly instead of
    /// spinning on a bind that never fits.
    pub(in crate::inventory) fn settle_pending(&self, passes: u64) -> bool {
        !self.unfinished && !self.settle_granted && (self.prev_unfinished || passes == 1)
    }
}

pub(in crate::inventory) struct CgroupDriverState {
    pub(in crate::inventory) continuation: Option<crate::scope::inventory_cgroup::CgroupWalkState>,
    pub(in crate::inventory) limits: crate::scope::inventory_cgroup::CgroupWalkLimits,
    pub(in crate::inventory) control: crate::scope::inventory_cgroup::CollectionControl,
    pub(in crate::inventory) deadline: Option<Instant>,
    pub(in crate::inventory) observer: Option<crate::cgroup_stop_acceptance::Observer>,
    /// The last completion's outcome: the snapshot resume decision
    /// reads it with the resume ledger (a work stop plus an advancing
    /// ledger means another pass).
    pub(in crate::inventory) last_outcome:
        Option<crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome>,
    /// The single owner of the snapshot's resume termination.
    pub(in crate::inventory) resume: SnapshotResumeLedger,
}

impl CgroupDriverState {
    pub(in crate::inventory) fn new(
        deadline: Option<Instant>,
        source: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    ) -> Result<Self> {
        let control = crate::scope::inventory_cgroup::CollectionControl::new(deadline);
        let control = match source {
            Some(source) => control.with_operator_stop_source(source),
            None => control,
        };
        Ok(Self {
            continuation: Some(crate::scope::inventory_cgroup::CgroupWalkState::default()),
            limits: crate::scope::inventory_cgroup::CgroupWalkLimits::default(),
            control,
            deadline,
            observer: crate::cgroup_stop_acceptance::Observer::from_environment()?,
            last_outcome: None,
            resume: SnapshotResumeLedger::default(),
        })
    }
}

/// The classic loop's pass side over the production coordinator.
/// The promotion that installed the live slot lane: the capture and
/// request the end confirmation names, and the exact pair installed.
#[derive(Debug, Clone, Copy)]
pub(in crate::inventory) struct InstalledPromotion {
    pub(in crate::inventory) capture: crate::inventory_promotion::CaptureId,
    pub(in crate::inventory) request: crate::inventory_promotion::RequestId,
    pub(in crate::inventory) pair: crate::inventory_promotion::PromotionPair,
}

/// The Joint finish driver (§8.3): one finish per lane, begun once
/// at a stop, cancel or post-retirement hook, stepped once per
/// 10 ms hook within a 1024-action budget. Legacy lanes never leave
/// `NotBegun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::inventory) enum JointFinishDriver {
    /// No finish begun: the begin sites begin the lane's finish once.
    NotBegun,
    /// The finish is polling toward publication.
    Polling,
    /// The finish published: only the wound-down is polled.
    Published,
    /// The finite stop abandoned the finish: nothing runs.
    Abandoned,
}

/// The terminal paths that can meet a standing Joint publication.
/// Every one goes through [`ClassicDriver::own_terminal_joint_publications`],
/// and each variant is built at exactly one call site (pinned by
/// `terminal_owner_guard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalPath {
    /// The direct stop's settle, before any terminal commit.
    DirectStop,
    /// The retained run's entry, before any retained commit.
    RetainedEntry,
    /// The retained stuck bound's hold.
    RetainedStuck,
    /// A retained publication block with no seated Joint lane.
    RetainedDispose,
    /// The final disclosure dispatcher, before its commits.
    FinalDispatch,
    /// The driver's drop, after the final view.
    Drop,
}

impl TerminalPath {
    /// The cause a hold on this path names.
    pub(crate) fn cause(self) -> &'static str {
        match self {
            TerminalPath::DirectStop
            | TerminalPath::RetainedEntry
            | TerminalPath::RetainedDispose => "joint finish settle bound reached",
            TerminalPath::RetainedStuck => "retained joint publication timed out",
            TerminalPath::FinalDispatch => "joint publication still standing at the final view",
            TerminalPath::Drop => "joint publication still standing at teardown",
        }
    }
}

/// Who owns a standing Joint publication: the seated Joint lane, a
/// winding Joint finish, or no lane at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicationOwner {
    Nothing,
    Seated,
    Winding,
    Orphan,
}

/// How the terminal owner left one standing publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalResolution {
    /// Nothing stood.
    NothingStood,
    /// The owner's finish completed the publication.
    Finished,
    /// The publication was abandoned with its counted, named gap.
    Abandoned,
    /// A retained seated publication stays with the retained seated
    /// commit poll, which resumes it (its stuck bound holds it).
    SeatedCommitResumes,
}

/// The typed record of one terminal-owner pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TerminalPublicationRecord {
    pub(crate) path: TerminalPath,
    pub(crate) owner: PublicationOwner,
    pub(crate) phase: crate::discovery::engine::inventory_coordinator::JointPublicationPhase,
    pub(crate) resolution: TerminalResolution,
}

#[cfg(test)]
thread_local! {
    pub(in crate::inventory) static TERMINAL_RECORDS_FOR_TEST: std::cell::RefCell<Vec<TerminalPublicationRecord>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Test only: the owner's arm is skipped, as a future arm that
    /// forgets its publication would; the backstop must still resolve.
    pub(in crate::inventory) static SKIP_OWNER_ARM_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The owner the arm dispatch sees: the real owner, or (test only,
/// [`SKIP_OWNER_ARM_FOR_TEST`]) none, so the backstop is exercised.
pub(in crate::inventory) fn owner_arm(owner: PublicationOwner) -> PublicationOwner {
    #[cfg(test)]
    if SKIP_OWNER_ARM_FOR_TEST.with(std::cell::Cell::get) {
        return PublicationOwner::Nothing;
    }
    owner
}

/// Take this thread's terminal-owner records (test only).
#[cfg(test)]
pub(crate) fn take_terminal_records_for_test() -> Vec<TerminalPublicationRecord> {
    TERMINAL_RECORDS_FOR_TEST.with(|records| std::mem::take(&mut *records.borrow_mut()))
}

/// One exit hold's run error and its typed cause: `overload` is set
/// only when the held lane's terminal latch carries a typed overload
/// cause (a staging or admission refusal, a re-arm-admittable audit-step
/// latch, or either no-progress watchdog trip), the Joint stops the
/// terminal fold may degrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::inventory) struct HeldJointError {
    pub(in crate::inventory) error: String,
    pub(in crate::inventory) overload: bool,
}

/// What one finish step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::inventory) enum JointStepOutcome {
    /// Still polling, reaping, or already abandoned.
    Stayed,
    /// The detach joined: the caller retires or completes the lane.
    WoundDown,
    /// The finite stop abandoned and held the lane.
    Abandoned,
}

/// What one NotBegun §8.3 step did: nothing without a lane, one
/// commit poll that stayed or failed, or a poll plus a begin.
pub(in crate::inventory) enum NotBegunStep {
    Idle,
    Stepped,
    Began,
}

/// A promotion lane winding down inside its retiring domain (§8.6):
/// the whole lane stays owned across ticks while its detach reaps
/// (legacy) or its finish steps (Joint).
pub(in crate::inventory) struct WindingLane {
    /// The winding lane; `None` after the typed exit held it.
    pub(in crate::inventory) lane: Option<crate::inventory_semantics::AttestedSemanticLane>,
    /// A's promotion finish state.
    pub(in crate::inventory) finish: JointFinishDriver,
    /// Whether A carries a Joint promotion finish (legacy lanes wind
    /// through the wound-down phase only).
    pub(in crate::inventory) joint: bool,
    /// The first WoundDown handed the session off (the take carried
    /// it away): later ticks skip the finish step — the session is
    /// gone, so reaping again would fail closed — and retry the
    /// completion/retire tail with the retained proof.
    pub(in crate::inventory) joined: bool,
    /// This winding's counts are already disclosed (by a stop path or
    /// a winding exit hold): later stop calls stay silent, and the
    /// join tail and the exit hold skip their own disclosure when a
    /// stray tick steps the winding past the stop. The three winding
    /// legs share the one once-gate.
    pub(in crate::inventory) stop_disclosed: bool,
}

/// A wound-down domain whose coordinator namespace still retires. The
/// completion minter delivers once, so a proof spent on a refused
/// attempt is retained here for the retry, never re-polled.
pub(in crate::inventory) struct RetiringDomain {
    pub(in crate::inventory) domain: crate::attach::capture::NativeDomainId,
    pub(in crate::inventory) completion:
        Option<crate::inventory_promotion::lifecycle::SessionNativeCompletion>,
    /// A lane still winding down (legacy detach or Joint promotion
    /// finish); `None` once the lane handed its session off.
    pub(in crate::inventory) winding: Option<WindingLane>,
}

impl RetiringDomain {
    /// Lane-less retire tail, kept for the pre-T14 tests that pin it;
    /// production always winds a lane down first (§8.6).
    #[cfg(test)]
    pub(in crate::inventory) fn wound_down(domain: crate::attach::capture::NativeDomainId) -> Self {
        Self {
            domain,
            completion: None,
            winding: None,
        }
    }

    /// Keep A's whole lane for its promotion wind-down (§8.6).
    pub(in crate::inventory) fn winding(
        lane: crate::inventory_semantics::AttestedSemanticLane,
        joint: bool,
    ) -> Self {
        let domain = lane.domain();
        Self {
            domain,
            completion: None,
            winding: Some(WindingLane {
                lane: Some(lane),
                finish: JointFinishDriver::NotBegun,
                joint,
                joined: false,
                stop_disclosed: false,
            }),
        }
    }
}
