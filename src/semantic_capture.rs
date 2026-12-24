//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private collect/audit/route/scan orchestration. This does not activate a
//! semantic reducer or alter physical counts (the later activation tasks).

#![cfg_attr(not(test), allow(dead_code))]

use crate::attach::Session;
use crate::attach::capture::{NativeDomainId, ReadWindow};
use crate::attach::image_query::{CompleteEpochs, ImageQueryRefusal, ImageScanProof};
use crate::discovery::caller_registry::now_ns;
use crate::discovery::identity::{PinnedObjectId, RetainedInventoryTarget};
use crate::discovery::instances::{
    CallFacts, EntryIp, InstanceId, InstanceRouter, MAX_INSTANCES, MAX_PENDING, ObserveOutcome,
    RELOAD_NOT_EXCLUDED_LABEL, Route, RouterLimits, UnknownReason,
};
use crate::events::{DecodedEventRecord, DiscoveryItem};
use crate::process::{PidPin, process_start_time};
use crate::semantics_objects::journal::joint_driver::{CollectedCallOrigin, H0Delivery};
use crate::semantics_objects::journal::{
    BirthKind, BootstrapReceipt, FaultReadError, JournalAdapter, JournalBirthCut,
    JournalDomainProof,
};
use p11scope_ebpf_common::object_wire::ValidatedObjectCall;
use p11scope_ebpf_common::{EventRecord, ImageIdentity, event_type, instance};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

mod accept_scan;
mod birth_commit;
mod birth_receipts;
mod cadence_cursor;
mod capture_io;
mod collected;
mod coverage;
mod coverage_state;
mod discovery_status;
mod ended_task;
mod fault_era;
mod health;
mod joined_rotation;
mod live_discovery;
mod positions;
#[cfg(test)]
mod probe;
mod read_budget;
mod refresh_admission;
mod refresh_queue;
mod report;
mod retention;
mod revised;
mod skipped_hooks;
mod stop_latch;
mod take_refresh;
mod tallies;
mod tasks;
mod tick_loop;
mod tick_refresh;
mod waiting;
pub(crate) use birth_receipts::*;
use cadence_cursor::CadenceCursor;
use capture_io::*;
use coverage_state::CoverageState;
use discovery_status::DiscoveryStatus;
use fault_era::FaultEra;
pub(crate) use health::*;
use joined_rotation::JoinedRotation;
use positions::Positions;
#[cfg(test)]
use probe::TestProbe;
use refresh_admission::RefreshAdmission;
pub(crate) use refresh_queue::*;
pub(crate) use report::*;
use retention::Retention;
use revised::Revised;
use skipped_hooks::SkippedHooks;
use stop_latch::StopLatch;
use tallies::Tallies;
use tasks::TaskBinding;
use tasks::TaskTable;
pub(crate) use tasks::TerminalTaskProof;
use waiting::{Held, WaitingCalls};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub(crate) object: PinnedObjectId,
    pub(crate) file_slot: u32,
    pub(crate) offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CurrentReceiptRefusal {
    Domain,
    Custody,
    Attachment,
    Epoch,
    Partition,
    Deadline,
    Audit,
    Stopped,
}

/// I/O observations only. The capture owner applies all receipt decisions.
struct ReceiptState {
    image: ImageIdentity,
    epochs: CompleteEpochs,
    watched: RetainedInventoryTarget,
}

/// One latch belongs to one retained physical-authority episode, within the
/// coordinator's existing record budgets. H0 scans cannot reopen an episode.
struct PhysicalGapEpisode {
    domain: NativeDomainId,
    image: ImageIdentity,
    pin: Arc<PidPin>,
    applied: AtomicBool,
}

/// Task3's completed physical adjudicator alone gains the production factory.
/// A provisional scan marker or scalar caller fact cannot construct a gap.
/// This slice requires an already accepted H0 cookie-to-original-Arc binding;
/// handling a genuine gap before that first scan remains a Task3 prerequisite.
pub(crate) struct PhysicalSemanticGap {
    episode: Arc<PhysicalGapEpisode>,
}
impl fmt::Debug for PhysicalSemanticGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PhysicalSemanticGap(<private>)")
    }
}
impl PhysicalSemanticGap {
    /// Sole production factory: the coordinator's final physical
    /// adjudication mints one gap per proven genuine-loss episode from
    /// the binding's domain, image and stable custody Arc. Fields stay
    /// private, Debug stays redacted, and the episode starts unapplied;
    /// H0 re-checks custody, image and association at the cut. The finite
    /// loss cause travels with the finalizer's loss mapping, not here.
    pub(crate) fn adjudicated(
        domain: NativeDomainId,
        image: ImageIdentity,
        pin: Arc<PidPin>,
    ) -> Self {
        Self {
            episode: Arc::new(PhysicalGapEpisode {
                domain,
                image,
                pin,
                applied: AtomicBool::new(false),
            }),
        }
    }
    #[cfg(test)]
    fn test_episode(domain: NativeDomainId, image: ImageIdentity, pin: Arc<PidPin>) -> Self {
        Self {
            episode: Arc::new(PhysicalGapEpisode {
                domain,
                image,
                pin,
                applied: AtomicBool::new(false),
            }),
        }
    }
    #[cfg(test)]
    fn test_repeat(&self) -> Self {
        Self {
            episode: self.episode.clone(),
        }
    }
}

/// How long a retained never-bound image waits for its binding proof
/// before its records expire mid-run as Unobserved. Generous against
/// the observed ~10 s bind delay at system scale; past it the records
/// shed with the existing disclosure instead of occupying the pending
/// budget until stop.
const RETAINED_IMAGE_HORIZON: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
pub(crate) struct TickLimits {
    pub(crate) records: usize,
    pub(crate) scans: usize,
    pub(crate) terminal_reads: usize,
    pub(crate) bindings: usize,
    pub(crate) pending_for: Duration,
    pub(crate) scan_slice: Duration,
}
impl Default for TickLimits {
    fn default() -> Self {
        Self {
            records: MAX_PENDING,
            scans: 4,
            terminal_reads: 16,
            bindings: MAX_INSTANCES,
            pending_for: Duration::from_secs(2),
            scan_slice: Duration::from_millis(50),
        }
    }
}

struct Awaiting {
    record: DecodedEventRecord,
    endpoint: Option<Endpoint>,
    collected_origin: Option<CollectedCallOrigin>,
}

impl Awaiting {
    /// The (task cookie, exec id, file slot) whose scan can route this call.
    fn key(&self) -> (u64, u64, u32) {
        let image = self.record.base.event.image;
        (
            image.task_cookie,
            image.exec_id,
            u32::from(self.record.base.continuity.entry_stamp.file_slot_plus1).saturating_sub(1),
        )
    }
}

/// Only this owner's actual collection allocator constructs the position.
pub(crate) struct H0Allocation(u64);
impl H0Allocation {
    pub(crate) fn ordinal(self) -> u64 {
        self.0
    }
}
/// The fields left here are what no component decides: the capture's identity,
/// its router, its configured limits and the tick in progress.
pub(crate) struct SemanticCapture {
    identity: u64,
    router: Revised<InstanceRouter>,
    /// The collected quantum of the tick in progress (`None` outside
    /// a collected tick): a routed call notes it for its key's birth
    /// retry.
    tick_quantum: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
    limits: TickLimits,
    positions: Positions,
    fault: FaultEra,
    skipped: SkippedHooks,
    coverage: CoverageState,
    stop: StopLatch,
    discovery: DiscoveryStatus,
    work: WaitingCalls,
    joined: JoinedRotation,
    retention: Retention,
    tasks: TaskTable,
    refresh: RefreshAdmission,
    cadence: CadenceCursor,
    tallies: Tallies,
    /// The time the reads of processes have in one pass.
    reads: read_budget::ReadBudget,
    #[cfg(test)]
    probe: TestProbe,
}

pub(crate) type PendingH3Original<'a> = (
    Option<u64>,
    Option<CollectedCallOrigin>,
    &'a EventRecord,
    Option<crate::semantics_objects::journal::joint_driver::JointResourceOrigin>,
);
/// Coverage-failure state for the stuck-transaction diagnostic only:
/// (capture image_failed, pending discovery complete, (router
/// image_failed, faulted key count, faulted-overflow latch), router
/// counters). Test-visible; production behavior never reads it.
#[cfg(test)]
pub(crate) type RouterCoverageForTest = (
    bool,
    bool,
    (bool, usize, bool),
    crate::discovery::instances::RouterCounters,
);
static NEXT_SEMANTIC_CAPTURE: AtomicU64 = AtomicU64::new(0);

/// Lane-attach cutover in clock ticks since boot: `/proc/uptime` read at
/// H0 construction (production constructs H0 right after the session
/// attaches), rounded up to whole ticks. A task whose `/proc` start time
/// is strictly later provably started after attach; both readings share
/// the boot-time basis. `None` (unreadable clock) disables retention,
/// failing closed to immediate shed.
pub(crate) fn current_uptime_ticks() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/uptime").ok()?;
    let secs = scopekit_procfs::host::parse_uptime_secs(&text)?;
    // SAFETY: sysconf with _SC_CLK_TCK only reads a constant.
    let per_sec: u64 = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }
        .try_into()
        .ok()
        .filter(|tps| *tps > 0)?;
    let ticks = (secs * per_sec as f64).ceil();
    if ticks.is_finite() && ticks >= 0.0 {
        Some(ticks as u64)
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) fn assert_actual_absence_birth_fixture() {
    tests::actual_absence_birth_fixture();
}

#[cfg(test)]
pub(crate) fn deliver_collected_raw_for_resource_test(
    raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    domain: NativeDomainId,
) -> TickReport {
    tests::deliver_collected_raw_for_resource_test(raw, domain)
}

#[cfg(test)]
mod discovery_service_tests;

#[cfg(test)]
mod tests;
