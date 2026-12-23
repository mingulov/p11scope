//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Inactive, single-owner service of the actual collected Joint pipeline.
//! This module retains originals and scheduling positions; all authority stays
//! in Capture, prepared admissions, the canonical ledger and the real frame.

use super::{JointCommitIo, RetainedJointBirths};
use crate::attach::{BirthObservationRefusal, CollectedFinishQ, SessionDrainProducers};
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::caller_registry::instance_input::AdmittedInstanceCall;
use crate::discovery::engine::inventory::image_guard::ImageAcquisition;
use crate::discovery::engine::inventory_coordinator::semantics::CompletedJointFinish;
use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
use crate::discovery::engine::inventory_coordinator::semantics::UnauditedH3Take;
use crate::discovery::engine::inventory_coordinator::{
    BatchReceipt, InventoryCoordinator, JointCommitProgress,
};
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::instances::{InstanceId, MAX_INSTANCES, MAX_PENDING};
use crate::events::{DiscoveryDomain, DispatchPoll};
#[cfg(test)]
use crate::inventory_semantics::FinishSite;
use crate::inventory_semantics::{
    AttachmentSite, AttestedSemanticLane, JOINT_FINISH_NO_PROGRESS_LIMIT,
    JOINT_FINISH_STORAGE_RETRIES, LaneDrainOutcome, LaneNegative, MAX_LANE_NEGATIVES,
    SemanticBatch, SemanticRefusal, finish_grant_admissible,
};
use crate::semantic_capture::{
    CommittedAbsenceBirth, CurrentPartitionReceipt, H0BirthCandidate, InvalidationScope,
    ReloadNotExcludedReport, RetainedBirthWitness, TickOutcome, TickReport,
    union_reload_disclosures,
};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use crate::semantics_objects::journal::joint_audit::DisposedJointQuantum;
use crate::semantics_objects::journal::joint_audit::IngestedJointQuantum;
use crate::semantics_objects::journal::joint_driver::{
    CollectedLedgerBinding, IngestedRaw, RawDisposeReason, RawDisposition, RawJointQuantum,
    RawQuantumIdentity, RawQuantumRefusal,
};
use crate::semantics_objects::journal::{
    ConsumptionOrdinal, EndpointClass, FaultEpoch, FaultReadError, JournalAdapter,
    JournalDomainProof, SessionClosureGrant, SessionDrainGrant,
};
use p11scope_ebpf_common::event_type;
use std::time::{Duration, Instant};

#[path = "machine/rearm_policy.rs"]
mod rearm_policy;
pub(crate) use rearm_policy::*;
#[path = "machine/machine_io.rs"]
mod machine_io;
pub(crate) use machine_io::*;
#[path = "machine/collected_reports.rs"]
mod collected_reports;
use collected_reports::*;
#[path = "machine/overload.rs"]
mod overload;
pub(crate) use overload::*;
#[path = "machine/absence_scan.rs"]
mod absence_scan;
#[path = "machine/advance.rs"]
mod advance;
use absence_scan::AbsenceScan;
#[path = "machine/progress_watch.rs"]
mod progress_watch;
use progress_watch::ProgressWatch;
#[path = "machine/latch.rs"]
mod latch;
use latch::Latch;
#[path = "machine/tallies.rs"]
mod tallies;
use tallies::Tallies;
#[path = "machine/finish_stop_advance.rs"]
mod finish_stop_advance;
#[path = "machine/machine_finish.rs"]
mod machine_finish;
#[path = "machine/machine_pending_q.rs"]
mod machine_pending_q;
#[path = "machine/machine_rearm.rs"]
mod machine_rearm;
#[path = "machine/machine_service.rs"]
mod machine_service;
#[path = "machine/machine_setup.rs"]
mod machine_setup;
#[path = "machine/machine_test_poses.rs"]
mod machine_test_poses;
#[path = "machine/machine_test_views.rs"]
mod machine_test_views;
#[path = "machine/session_io.rs"]
mod session_io;
pub(in crate::inventory_semantics::joint) use session_io::*;
#[path = "machine/lane_joint.rs"]
mod lane_joint;

/// Scheduling state over the original owner, not an alternate capture/model.
pub(crate) struct LiveJointMachine {
    producers: SessionDrainProducers,
    ledger: Option<CollectedLedgerBinding>,
    phase: Option<Phase>,
    /// Whether the machine stands stopped, and on what.
    latch: Latch,
    grant: Option<SessionDrainGrant>,
    births: RetainedJointBirths,
    /// Where the Idle absence scan stands.
    absence: AbsenceScan,
    /// The bounds on steps that make no progress.
    watch: ProgressWatch,
    demand: Option<Demand>,
    prepared_base: u64,
    // A request-attempt latch only; it proves no Q, Stop or publication.
    // Its inline bytes are included in the existing size_of::<Self>() lease.
    finish: Option<FinishControl>,
    finish_original: Option<RawQuantumIdentity>,
    finish_disposed: Option<DisposedJointQuantum>,
    finish_completed: Option<CompletedJointFinish>,
    finish_receipt: Option<BatchReceipt>,
    /// Running quanta abandoned and re-armed past in this run: the
    /// stop gap's count. The rate window bounds, not this total.
    running_rearms: u32,
    /// Stamps of the re-arms inside the current [`RUNNING_REARM_WINDOW`],
    /// in boot-clock nanoseconds: a fixed ring, so the window costs no
    /// heap past the machine's own pool reservation. `None` slots are
    /// free or expired.
    rearm_window: [Option<u64>; RUNNING_REARM_LIMIT as usize],
    /// Posed boot clock for the running re-arm window (tests only):
    /// `Some(Some(t))` poses instant `t`, `Some(None)` poses a failed
    /// read; unposed, production reads the boot clock.
    #[cfg(test)]
    posed_rearm_now: Option<Option<u64>>,
    /// Why the last attempted running re-arm was refused, for the
    /// stop gap. A success clears it; a call with no latched
    /// disposition attempts nothing and leaves it alone.
    rearm_refusal: Option<RunningRearmRefusal>,
    #[cfg(test)]
    refuse_finish_q_merge_once: bool,
    #[cfg(test)]
    refuse_pending_q_merge_once: bool,
    // Armed one-shot fault for the latch tests (read at each site).
    #[cfg(test)]
    inject: Option<FinishSite>,
    // Posed Audited stall for the no-progress twin: the arm skips its
    // commit, spends nothing and stays Audited, the same observable as
    // a live no-progress poll. Production never sets this.
    #[cfg(test)]
    pose_no_progress_poll: bool,
    // Posed pre-grant extension timeout for the bound twin: the
    // Collecting arm closes as if the wall-time bound expired, without
    // waiting it out. Production never sets this.
    #[cfg(test)]
    pose_pregrant_close_timeout: bool,
    /// Diagnostic counts.
    tallies: Tallies,
    // All original phase buffers and birth leases drop before inline storage.
    _storage: ResourceLease,
}

#[cfg(test)]
thread_local! {
    static FINISH_Q_ADDR: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct ActualFault<'a>(&'a dyn FaultEpoch);
impl FaultEpoch for ActualFault<'_> {
    fn fault_epoch(&self) -> Result<u64, FaultReadError> {
        self.0.fault_epoch()
    }
}

fn native_for_phase<I: JointMachineIo, R>(
    io: &mut I,
    lane: &mut AttestedSemanticLane,
    births: &RetainedJointBirths,
    q: Option<&CollectedFinishQ>,
    inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
) -> Result<R, SemanticRefusal> {
    match q {
        Some(q) => io.with_native_at_q(lane, births, q, inspect),
        None => io.with_native(lane, births, inspect),
    }
}

enum Step {
    Continue,
    Yield,
    Published,
}

#[cfg(test)]
#[path = "machine/binding_reservation_tests.rs"]
mod binding_reservation_tests;
