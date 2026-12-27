//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Inactive, single-owner service of the actual collected Joint pipeline.
//! This module retains originals and scheduling positions; all authority stays
//! in Capture, prepared admissions, the canonical ledger and the real frame.

use super::{CollectedBinding, JointCommitIo, RetainedJointBirths};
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
    AttachmentSite, AttestedSemanticLane, AwaitedScans, JOINT_FINISH_NO_PROGRESS_LIMIT,
    JOINT_FINISH_STORAGE_RETRIES, LaneDrainOutcome, LaneNegative, MAX_LANE_NEGATIVES,
    SemanticBatch, SemanticRefusal, finish_grant_admissible,
};
use crate::semantic_capture::{
    BirthOffer, CommittedAbsenceBirth, CurrentPartitionReceipt, InvalidationScope,
    ReloadNotExcludedReport, RetainedBirthWitness, TickOutcome, TickReport,
    union_reload_disclosures,
};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use crate::semantics_objects::journal::joint_audit::DisposedJointQuantum;
use crate::semantics_objects::journal::joint_audit::IngestedJointQuantum;
use crate::semantics_objects::journal::joint_driver::{
    CollectedLedgerBinding, EventsStop, IngestedRaw, RawDisposeReason, RawDisposition,
    RawJointQuantum, RawQuantumIdentity, RawQuantumRefusal,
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
// Returning the actual owned phase on every error prevents a failed callback
// from dropping Raw/H8/report/frame custody or replaying its earlier phase.
macro_rules! retain_on_refusal {
    ($phase:expr, $result:expr) => {
        match $result {
            Ok(value) => value,
            Err(_) => return ($phase, Err(SemanticRefusal::Unavailable)),
        }
    };
}

#[path = "machine/advance.rs"]
mod advance;
#[path = "machine/audited_advance.rs"]
mod audited_advance;
#[path = "machine/collecting_advance.rs"]
mod collecting_advance;
#[path = "machine/idle_advance.rs"]
mod idle_advance;
use absence_scan::AbsenceScan;
#[cfg(test)]
#[path = "machine/posed_faults.rs"]
mod posed_faults;
#[cfg(test)]
use posed_faults::PosedFaults;
#[path = "machine/progress_watch.rs"]
mod progress_watch;
use progress_watch::ProgressWatch;
#[path = "machine/rearm_rate.rs"]
mod rearm_rate;
use rearm_rate::RearmRate;
#[path = "machine/capture_binding.rs"]
mod capture_binding;
use capture_binding::CaptureBinding;
#[path = "machine/commit_demand.rs"]
mod commit_demand;
use commit_demand::CommitDemand;
#[path = "machine/finish_custody.rs"]
mod finish_custody;
use finish_custody::FinishCustody;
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
    /// The capture this machine is tied to.
    binding: CaptureBinding,
    phase: Option<Phase>,
    /// Whether the machine stands stopped, and on what.
    latch: Latch,
    births: RetainedJointBirths,
    /// Where the Idle absence scan stands.
    absence: AbsenceScan,
    /// Hooks were skipped behind the last quantum: the next one stays empty
    /// and ends every key history.
    closing_histories: bool,
    /// The bounds on steps that make no progress.
    watch: ProgressWatch,
    /// The driver's outstanding commit request.
    demand: CommitDemand,
    /// What a begun Finish owns.
    finish: FinishCustody,
    /// The rate bound on running re-arms.
    rearm: RearmRate,
    #[cfg(test)]
    posed: PosedFaults,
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
