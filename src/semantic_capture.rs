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
mod capture_io;
mod collected;
mod coverage;
mod ended_task;
mod health;
mod live_discovery;
mod read_budget;
mod refresh_queue;
mod report;
mod take_refresh;
mod tick_loop;
mod tick_refresh;
pub(crate) use birth_receipts::*;
use capture_io::*;
pub(crate) use health::*;
pub(crate) use refresh_queue::*;
pub(crate) use report::*;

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

/// Only this owner's actual collection allocator constructs the position.
pub(crate) struct H0Allocation(u64);
impl H0Allocation {
    pub(crate) fn ordinal(self) -> u64 {
        self.0
    }
}
struct TaskBinding {
    domain: NativeDomainId,
    image: ImageIdentity,
    pin: Arc<PidPin>,
    current: bool,
}

/// Only a retained owning binding can mint this proof, and only after the
/// original pidfd itself becomes READY. Retain the Arc through deadbit commit.
pub(crate) struct TerminalTaskProof {
    domain: NativeDomainId,
    cookie: u64,
    _pin: Arc<PidPin>,
}
impl TerminalTaskProof {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn cookie(&self) -> u64 {
        self.cookie
    }
}

pub(crate) struct SemanticCapture {
    identity: u64,
    router: Revised<InstanceRouter>,
    /// The collected quantum of the tick in progress (`None` outside
    /// a collected tick): a routed call notes it for its key's birth
    /// retry.
    tick_quantum: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
    limits: TickLimits,
    next_token: u64,
    awaiting: BTreeMap<u64, Awaiting>,
    jobs: VecDeque<ScanJob>,
    bindings: BTreeMap<u64, TaskBinding>,
    /// Post-attach retention cutover (clock ticks since boot, rounded up
    /// at construction). `None` disables retention: every pin-less drain
    /// sheds immediately, exactly as before.
    retention_attach_ticks: Option<u64>,
    /// Pin-less images held for the imminent binding: first-drain
    /// monotonic ns per image, for registration backdating, plus the
    /// capture-clock retention instant for the horizon. Membership only;
    /// the records wait in `awaiting`/router-pending under the existing
    /// pending budget. Entries leave when their records are gone and no
    /// binding holds that exact image, or when the retention horizon
    /// expires them; a joined image keeps its drain stamp for conversion.
    /// At most one entry per pending or bound image.
    retained: BTreeMap<(u64, u64), (u64, Instant)>,
    terminal_cursor: u64,
    /// Bound tasks whose process was seen ended (collected ticks only).
    ended_tasks: BTreeMap<u64, ended_task::EndedTask>,
    /// Scans and checks of a process that ran past their time slice.
    late_reads: AtomicU64,
    /// The time the reads of processes have in one pass.
    reads: read_budget::ReadBudget,
    /// Pins this tick may still read to make room in a full table.
    room_reads: usize,
    /// Resume cursor (awaiting token) for the held-admission requeue:
    /// each pass visits held keys after it, then wraps. This carries
    /// no authority.
    held_requeue_cursor: u64,
    /// Fairness among tick-local Joined partitions when Pending scans leave
    /// fewer scan slots than the later calls need. This carries no authority.
    joined_refresh_cursor: Option<(u64, u64, u32)>,
    fault: u64,
    sticky: u64,
    image_failed: bool,
    /// First-cause record for the permanent coverage latch, set once
    /// by `fail_coverage` alongside `image_failed`. Naming only;
    /// routing never reads it.
    coverage_cause: Option<CoverageFailureCause>,
    exhausted: bool,
    /// A scoped quantum failure failed this tick's batch: every call in it
    /// routes CoverageFault exactly as under `image_failed`, but the flag
    /// clears when the batch ends, so the next tick audits normally. Set
    /// only by `fail_quantum_coverage`, only for a collected delivery
    /// whose audit proves a bounded loss.
    batch_failed: bool,
    /// A discovery-only live service can run while the previous H0 batch is
    /// retained. Keep failures until the next collection audits its real prefix.
    pending_discovery_status: CollectionStatus,
    stopped: bool,
    /// Tests-only seal-take hold: while set, every birth-health check
    /// refuses with partition contention (retry), even after the
    /// capture stopped. The live stop cell holds a seal pending across
    /// the stop with this, then clears it so the take hits its final
    /// Stopped refusal. Memory-only flag, no budget impact.
    #[cfg(test)]
    hold_takes_for_test: bool,
    /// Tests-only batch-shed pose: while set, every tick's batch
    /// routes shed with the real CoverageFault label and counting,
    /// approximating (not reproducing) a scoped quantum failure: it
    /// skips the coverage invalidation and job clearing the natural
    /// shed performs, so posed records match the natural shed's
    /// labels and counts but not its full side effects. The shed
    /// cell forces its q1 shed deterministically with this.
    /// Memory-only flag, no budget impact.
    #[cfg(test)]
    fail_batches_for_test: bool,
    continuity_cuts: u64,
    /// Diagnostic-only birth-funnel formation: sighting receipts minted
    /// carrying a birth, and New/AdmittedFirst births withheld by the
    /// one-observation re-offer cooldown despite a present cut.
    /// Saturating; instrumentation only, never authority.
    birth_offers_formed: u64,
    birth_cooled_withheld: u64,
    /// Hook recursion-miss total and miss-caused fault raises at the last
    /// audit (counts only): a raise count that moved marks the fault move
    /// as a hook-miss era for the router's instance carry.
    hook_misses: u64,
    miss_raises: u64,
    /// Retained takes that succeeded across same-instance drift (the
    /// receipt was stale but current truth still names its
    /// instance): diagnostic only, counted under shared borrows.
    take_drift_tolerated: AtomicU64,
    /// Partition refreshes a raced take requested, by
    /// (task cookie, exec id, file slot): the next tick re-observes
    /// these keys through the normal joined sweep, so the router
    /// follows current truth and the retried take validates. Takes
    /// request under shared borrows; the tick drains. Creation takes
    /// a budget unit (see [`RefreshInterestQueue`]).
    refresh_interests: Mutex<RefreshInterestQueue>,
    /// Refresh requests refused at ingress (a full queue, a spent
    /// creation budget, or a contended lock): counted in the
    /// cadence's dropped total.
    refresh_ingress_refused: AtomicU64,
    /// Pending-disclosure shed/refusal side counters (see
    /// [`PendingShedSides`]): drained by [`Self::drain_pending_shed`]
    /// into every tick, cadence and stop report.
    pending_shed: PendingShedSides,
    /// Take-refresh keys re-scanned by cadence sweeps
    /// (diagnostic only): counted under the exclusive sweep
    /// borrow; the stop disclosure reads this beside the
    /// seal-bootstrap arms.
    take_refresh_scans: u64,
    /// The cadence cursor's held interest and resume stage (`None`
    /// when idle). See [`Self::sweep_take_refresh_with`].
    take_refresh_held: Option<HeldRefresh>,
    /// A cadence health read saw the fault, sticky or miss-raise state
    /// move (or fail): the cursor leaves applying it to the next
    /// tick's audit and does no further I/O until that audit runs.
    take_refresh_audit_deferred: bool,
    take_refresh_counts: TakeRefreshCounts,
    /// Last tick's scan count and refusals, for the stuck-transaction
    /// diagnostic only. Test-visible; production behavior never reads it.
    #[cfg(test)]
    last_tick_scans_for_test: usize,
    #[cfg(test)]
    last_tick_refusals_for_test: Vec<ImageQueryRefusal>,
    /// Last scan refusal per awaited (cookie, exec, file) key, for the
    /// stuck-transaction diagnostic only. Test-visible.
    #[cfg(test)]
    last_refusal_by_key_for_test: BTreeMap<(u64, u64, u32), ImageQueryRefusal>,
    /// Entries visited by whole-table walks (pending-job prune and
    /// the pin's prior-binding walk), for the budgeted cadence twins
    /// only. Test-visible; production behavior never reads it.
    #[cfg(test)]
    walk_units_for_test: usize,
    /// First failed collected quantum's audit, latched for the
    /// stuck-transaction diagnostic only. Later (usually empty,
    /// healthy) quanta must not overwrite the failure that shed.
    /// Test-visible; production behavior never reads it.
    #[cfg(test)]
    first_failed_quantum_audit_for_test:
        Option<crate::semantics_objects::journal::JournalCollection>,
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
