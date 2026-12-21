//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Loading and attaching. One selected entry uprobe + one uretprobe serve
//! each slot; the attach cookie carries the slot index.

use crate::discovery::hooks::HookAbi;
use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
use crate::discovery::loader::LoaderContextId;
use crate::events;
use crate::plan::{AttachPlan, ObjectSlotEligibility, Slot};
use crate::run::OwnedChild;
use anyhow::{Context as _, Result, anyhow, bail};
use aya::maps::{Array, HashMap, Map, MapError, MapType, PerCpuArray, ProgramArray};
use aya::programs::raw_trace_point::RawTracePointLinkId;
use aya::programs::tp_btf::BtfTracePointLinkId;
use aya::programs::uprobe::{UProbeAttachLocation, UProbeAttachPoint, UProbeLinkId, UProbeScope};
use aya::programs::{BtfTracePoint, RawTracePoint, UProbe};
use aya::{Btf, Ebpf, EbpfLoader};
use p11scope_bpf_multi::{
    BPF_PROG_LOAD, BPF_PROG_TYPE_KPROBE, GroupHalt, attach_group, bisect_attach,
};
use p11scope_ebpf_common::object_wire::{ObjectDescriptorWire, publish_object_descriptors};
use p11scope_ebpf_common::{
    ARG_NONE, CFG_FLAGS, CounterMode, DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES,
    DISCOVERY_COUNTER_EXPORT_STATE_FAILURES, DISCOVERY_COUNTER_LOADER_HITS,
    DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES, DISCOVERY_COUNTER_RING_LOSS,
    EVIDENCE_ABI_REFUSALS, EVIDENCE_LENGTH_INSERT_FAILURES, EVIDENCE_LENGTH_STASH_MISMATCHES,
    EVIDENCE_RING_LOSS, FLAG_COUNT_ONLY_ARMED, FLAG_POLICY_AGGREGATE, FLAG_POLICY_ALLOWLISTED,
    FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA, FUNCTION_NAME_MAX_BYTES, FunctionNameKey,
    IMAGE_IDENTITY_TICKET_LIMIT, ImageBankSelect, ImageIdentityControl, LOADER_GATE_ROW_FORMAT,
    LOADER_GATE_SLOTS, LoaderGateControlV2, MAX_DESCRIPTORS, PAIR_CALLS_SECOND_SLOT, PAUSE_ARMED,
    PRODUCED_DISCOVERY, PRODUCED_EVENTS, PauseKey, ROOT_AFFILIATION_POSITIVE,
    RootAffiliationControl, SlotSemantics, TAIL_CALLS_INTERFACE_WORKER_SLOT,
    TAIL_CALLS_TEMPLATE_SECOND_SLOT, THREAD_OWNER_LIMIT, ThreadOwnerControl, attach_cookie,
};
use p11scope_manifest::elf::ElfAbi;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) mod reexec_diagnostic;
#[cfg(feature = "h6-reexec-diagnostic")]
use reexec_diagnostic::{Outcome as DiagnosticOutcome, Phase as DiagnosticPhase};
use std::fs::File;
use std::io;
use std::mem::size_of_val;
use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

#[allow(dead_code)] // Unselected Counts bank transaction; no public loader/selector.
pub(crate) mod counter_banks;
mod counter_generation;
pub(crate) mod detailed_identity;
mod ended_pid_retirement;
mod global_retirement;
pub(crate) mod journal;
mod multi_host;
#[allow(dead_code)] // Collected carrier is staged before its coordinator activation.
mod native_retirement;
#[cfg(test)]
pub(crate) use multi_host::denied_line;
#[cfg(test)]
pub(crate) use multi_host::{MultiCapableHost, MultiHostStage};
pub(crate) use multi_host::{MultiHostRefusal, MultiHostVerdict, require_multi_capable_host};
mod object_stop;
#[cfg(test)]
pub(crate) use native_retirement::fixture::RetirementFixture;
#[allow(unused_imports)] // Shared crate-private ports consumed by the next Engine packet.
pub(crate) use native_retirement::{
    CollectedGroupDeferral, CollectedRetirementState, CollectedRetirementTicket, DeferralProgress,
    RetainedInputMeasure, RetainedRetirementInput, RetainedRetirementInputRefusal,
    RetirementProgress,
};
pub(crate) use native_retirement::{RetirementPoll, RetirementTicket};
#[allow(dead_code)] // B2 records private facts; B3 supplies request-bound validation.
mod pid_continuity;
pub(crate) use ended_pid_retirement::EndedPidRetirement;
#[cfg(test)]
pub(crate) use pid_continuity::engine_fixture::{
    AttachmentBoundaryChange, PidSessionFixture, PreflightChange,
};
pub(crate) use pid_continuity::{
    CompletedRearmReceipt, ExecBinding, LifecycleFacts, PhysicalGapSummary, PidContinuityRefusal,
    PidLifecycleTap, PreservationReceipt, clock_origins_comparable,
    clock_origins_incomparable_reason,
};
#[cfg(test)]
pub(crate) use pid_continuity::{
    TimeNsRead, clock_origins_comparable_with, read_ns_link, read_ns_offsets,
};

// I3 will consume this preparation capability; I2b installs no callers or links.
#[allow(dead_code)]
mod inventory;
pub(crate) use inventory::EXPECTED_INVENTORY_DISCOVERY_BYTES;
#[allow(unused_imports)]
pub(crate) use inventory::PreparedInventory;
pub(crate) use inventory::capture;
#[allow(dead_code)] // Closed preparation; activation CAS is native, its promotion proof is joint.
pub(crate) mod selected_detailed;
mod stop_gate;
pub(crate) use stop_gate::{FirstStop, StopGate, stop_gate_map_data, validate_stop_gate};
// Task 3 Stage A: the readers are consumed by the Task 6 native seam
// (`stage_native`, DR-T3A-1) and today by the privileged instance gates.
pub(crate) mod host_btf;
#[allow(dead_code)]
pub(crate) mod image_query;
#[allow(dead_code)]
mod instance;
pub(crate) use instance::InstanceHooksCause;
pub(crate) mod member_stop;
pub(crate) mod prearm_witness;
#[cfg(test)]
pub(crate) fn raise_fault_test_cell(cell: &std::sync::atomic::AtomicU64) -> Result<u64> {
    instance::raise_fault_cell(cell)
}
#[cfg(test)]
pub(crate) fn semantic_receipt_readback_test(
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
) -> std::result::Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
    semantic_receipt_readback(policy, descriptors)
}
#[cfg(test)]
pub(crate) fn semantic_receipt_query_refusal_test(
    error: image_query::ImageQueryRefusal,
) -> crate::semantic_capture::CurrentReceiptRefusal {
    semantic_receipt_query_refusal(error)
}
#[cfg(test)]
pub(crate) use instance::{AbsenceBirthSource, observe_absence_birth};
#[allow(unused_imports)]
pub(crate) use instance::{
    BirthAdmissionBinding, BirthObservationRefusal, BirthRowError, BirthRowReader,
    COPY_VMA_RET_PROGRAM, CopyVmaTarget, EXEC_RELEASE_MMAP_PROGRAM, ExecBirthSource,
    ExecReleaseTarget, HookStats, HookTargets, INSTANCE_PROGRAMS, InstanceMaps, InstanceTracking,
    LiveBirthRows, SessionGrantToken, WatchedFile, active_instance_programs, observe_exec_birth,
    observe_retained_birth,
};
mod cleanup_worker;
pub mod identity_iter;

mod clock;
mod links;
mod load;
mod probes_multi;
mod probes_single;
mod retire;
mod session;
mod snapshot;
pub use cleanup_worker::CleanupInterrupted;
/// Test seams for the freed-slot two-clock bound live here so the
/// privileged leg can name batch states and the measured close cost.
#[cfg(test)]
pub(crate) use cleanup_worker::{BatchStatus, SINGLE_LINK_CLOSE_MS};
pub(crate) use cleanup_worker::{CleanupWorker, DetachOrder, OwnedLink};
#[cfg(test)]
mod async_value_flags_tests;
#[cfg(test)]
mod instance_tests;

#[cfg(test)]
mod continuation_guard_tests;
/// Private image-bank feasibility driver, present only in opt-in lib tests.
#[cfg(all(test, p11scope_image_bank_proof))]
mod image_bank_proof;
#[cfg(test)]
#[path = "attach/joint_cells_native_tests.rs"]
mod joint_cells;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod native_completion_tests;

pub(crate) use self::clock::*;
pub(crate) use self::links::*;
pub(crate) use self::load::*;
pub(crate) use self::probes_multi::*;
pub(crate) use self::probes_single::*;
pub(crate) use self::retire::*;
pub(crate) use self::session::*;
pub(crate) use self::snapshot::*;

#[cfg(test)]
thread_local! {
    /// Test-only: a privileged test seeds sticky owner poison into the
    /// published OWNER_CTL image (before freeze, exact readback included) to
    /// prove a halted capture is disclosed end to end. Per thread, so it
    /// cannot leak into concurrently starting sessions.
    pub(crate) static TEST_OWNER_POISON: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Prepares identity maps for the unowned, PID-scoped ABI qualification example.
///
/// This grants no owned-child root-seed authority; production capture retains
/// that authority internally.
#[doc(hidden)]
pub fn prepare_qualification_identity(ebpf: &mut Ebpf, pid: NonZeroU32) -> Result<()> {
    prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD)
}

/// Which processes the capture covers. Scope is always explicit.
#[derive(Debug, Clone)]
pub enum Scope {
    Pid(u32),
    /// Native cgroup-array membership matches this cgroup and descendants.
    Cgroup {
        id: u64,
        path: PathBuf,
        dir: Arc<File>,
    },
    /// Whole-machine capture: every process passes the BPF scope gate. No
    /// PID list and no cgroup descriptor are published; userspace discovery
    /// sweeps `/proc` under the same scan cap as cgroup scope.
    System,
}

impl Scope {
    /// Stable scope kind for the JSON `capture` section (`pid`, `cgroup`,
    /// `system`). The kind itself carries no PID number or cgroup path:
    /// the pid-scope target exe is named separately in `capture.caller`
    /// (or a named unknown reason), while the raw target pid stays in
    /// stderr diagnostics, never in the report.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Pid(_) => "pid",
            Self::Cgroup { .. } => "cgroup",
            Self::System => "system",
        }
    }
}

/// Immutable capture behavior selected by userspace before attachment.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum CapturePolicy {
    Allowlisted,
    UnsafeUnvalidatedMetadata,
    AggregateOnly,
    Counter(CounterMode),
}

impl CapturePolicy {
    pub fn from_cli(mode: &str, unsafe_requested: bool, unsafe_compiled: bool) -> Result<Self> {
        match mode {
            "metrics" if unsafe_requested => {
                bail!("--unsafe-unvalidated-metadata is not available in metrics mode")
            }
            "metrics" => Ok(Self::AggregateOnly),
            "profile" | "trace" if unsafe_requested && !unsafe_compiled => bail!(
                "--unsafe-unvalidated-metadata requires a build with the unsafe-unvalidated-metadata Cargo feature"
            ),
            "profile" | "trace" if unsafe_requested => Ok(Self::UnsafeUnvalidatedMetadata),
            "profile" | "trace" => Ok(Self::Allowlisted),
            _ => bail!("unknown capture mode {mode:?}"),
        }
    }

    pub const fn config_bit(self) -> u64 {
        match self {
            Self::Allowlisted => FLAG_POLICY_ALLOWLISTED,
            Self::UnsafeUnvalidatedMetadata => FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
            Self::AggregateOnly | Self::Counter(_) => FLAG_POLICY_AGGREGATE,
        }
    }

    pub const fn privacy_mode(self) -> &'static str {
        match self {
            Self::Allowlisted => "allowlisted",
            Self::UnsafeUnvalidatedMetadata => "unsafe-unvalidated-metadata",
            Self::AggregateOnly => "aggregate-only",
            Self::Counter(_) => "aggregate-only",
        }
    }

    pub const fn uses_events(self) -> bool {
        !self.is_aggregate()
    }

    pub const fn is_aggregate(self) -> bool {
        matches!(self, Self::AggregateOnly | Self::Counter(_))
    }

    pub const fn counter_mode(self) -> Option<CounterMode> {
        match self {
            Self::Counter(mode) => Some(mode),
            Self::Allowlisted | Self::UnsafeUnvalidatedMetadata | Self::AggregateOnly => None,
        }
    }

    /// Whether this policy may arm extensive mode (`--track-short-lived`,
    /// 6.14 Option B): the exe-identity read arms Detailed-object
    /// captures only, never a counter object. Explicit match, not
    /// `counter_mode().is_none()`: a future variant must decide here
    /// at compile time.
    pub const fn allows_track_short_lived(self) -> bool {
        match self {
            Self::Allowlisted | Self::UnsafeUnvalidatedMetadata | Self::AggregateOnly => true,
            Self::Counter(_) => false,
        }
    }

    /// Whether this policy may arm in-place count-only narrowing:
    /// Detailed objects gate their switch read on the armed bit, so
    /// only sessions that may downgrade set it at load. Counter
    /// objects carry no switch. Explicit match, not
    /// `counter_mode().is_none()`: a future variant must decide here
    /// at compile time.
    pub const fn allows_count_only_armed(self) -> bool {
        match self {
            Self::Allowlisted | Self::UnsafeUnvalidatedMetadata | Self::AggregateOnly => true,
            Self::Counter(_) => false,
        }
    }

    /// Whether the policy can consume load-instance continuity (Task 3 Stage
    /// A): profile/trace join per-call records to load instances, so their
    /// sessions attach the three mapping hooks; metrics (aggregate-only)
    /// never drains a per-call record and skips them. The split is Task 1d's
    /// overhead gate: the hooks cost ~280-415 ns per mapping event
    /// system-wide (plus the fentry trampoline), so a policy that cannot use
    /// them must not pay. Explicit match, not `uses_events()`: a future
    /// variant must decide here at compile time.
    pub const fn wants_instance_hooks(self) -> bool {
        match self {
            Self::Allowlisted | Self::UnsafeUnvalidatedMetadata => true,
            Self::AggregateOnly | Self::Counter(_) => false,
        }
    }

    pub const fn uses_unsafe_decoders(self) -> bool {
        matches!(self, Self::UnsafeUnvalidatedMetadata)
    }
}

/// Resolved static attach backend: one multi link per (attach path, entry
/// program) group, or today's one-per-endpoint singles. Dynamic
/// loader/export probes stay singles under both backends.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AttachBackend {
    Multi,
    Singles,
}

/// Operator's `--attach-backend` request: `auto` follows a functional
/// probe (never the kernel version; see [`select_session_backend`]),
/// `multi`/`singles` force one.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub enum BackendSelection {
    #[default]
    Auto,
    Multi,
    Singles,
}

impl BackendSelection {
    pub fn from_cli(value: &str) -> Result<Self> {
        match value {
            "auto" => Ok(Self::Auto),
            "multi" => Ok(Self::Multi),
            "singles" => Ok(Self::Singles),
            _ => bail!("--attach-backend: invalid value {value:?} (expected auto|multi|singles)"),
        }
    }
}

/// A multi link attempt proved the kernel lacks multi support. The
/// session retries on singles (auto) or surfaces this as a hard error
/// (forced multi).
#[derive(Debug)]
pub(crate) struct BackendFallbackRequired {
    error: io::Error,
}

impl BackendFallbackRequired {
    fn unsupported(error: io::Error) -> Self {
        Self { error }
    }
}

impl std::fmt::Display for BackendFallbackRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "multi-uprobe unsupported by the running kernel: {}",
            self.error
        )
    }
}

impl std::error::Error for BackendFallbackRequired {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// The classic session's static attach backend, as selected before any
/// object loads (DR-CLASSIC-PID0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionBackend {
    pub backend: AttachBackend,
    /// Why `auto` runs per-offset links (a failed probe), else `None`.
    pub fallback: Option<String>,
}

/// Frozen errno-only predecessor of [`classify_bpf_loop_probe_with_log`],
/// kept for its contract test below: a loaded probe proves availability
/// outright; a rejected probe proves absence only when the control loaded
/// (otherwise privilege or the environment, not the kernel, refused);
/// anything unexpected defers to the real load instead of claiming absence.
/// Production classifies by the verifier's words, never by the errno alone.
#[cfg(test)]
pub(crate) fn classify_bpf_loop_probe(
    control: &io::Result<()>,
    probe: &io::Result<()>,
) -> BpfLoopVerdict {
    if probe.is_ok() {
        return BpfLoopVerdict::Available;
    }
    let probe_error = probe.as_ref().unwrap_err();
    match control {
        Ok(()) => {
            if probe_error.raw_os_error() == Some(libc::EINVAL) {
                BpfLoopVerdict::Unavailable(format!(
                    "the kernel loads BPF programs but rejects the bpf_loop (helper 181) \
                     probe ({probe_error}); counter bank objects need Linux 5.17+"
                ))
            } else {
                BpfLoopVerdict::Unknown(format!(
                    "the bpf_loop (helper 181) probe failed unexpectedly ({probe_error}) \
                     while the control load succeeded"
                ))
            }
        }
        Err(control_error) => BpfLoopVerdict::Unknown(format!(
            "bpf_loop (helper 181) support is unproven (control load: {control_error}; \
             probe load: {probe_error})"
        )),
    }
}

/// An opaque capture session. Public callers can inspect session evidence:
///
/// ```
/// use p11scope::attach::Session;
/// fn evidence(session: &Session) -> (usize, usize) {
///     (session.attached_probes(), session.attach_failures().len())
/// }
/// ```
///
/// Session state cannot be manufactured by external callers:
///
/// ```compile_fail
/// use p11scope::attach::Session;
/// #[allow(unreachable_code)]
/// fn construct() -> Session {
///     Session {
///         ebpf: panic!("compile-only placeholder"),
///         events_domain: panic!("compile-only placeholder"),
///         events_consumer: panic!("compile-only placeholder"),
///         discovery_domain: panic!("compile-only placeholder"),
///         discovery_consumer: panic!("compile-only placeholder"),
///         root_seed: panic!("compile-only placeholder"),
///         attach_failures: panic!("compile-only placeholder"),
///         detach_failures: panic!("compile-only placeholder"),
///         producers_detached: panic!("compile-only placeholder"),
///         detach_wall_ms: panic!("compile-only placeholder"),
///         successful_static: panic!("compile-only placeholder"),
///         dynamic_attach_evidence: panic!("compile-only placeholder"),
///         policy: panic!("compile-only placeholder"),
///         uprobe_scope: panic!("compile-only placeholder"),
///         pause_key: panic!("compile-only placeholder"),
///         lifecycle_tracking_unavailable: panic!("compile-only placeholder"),
///         process_creation_tracking_unavailable: panic!("compile-only placeholder"),
///         retained_static: panic!("compile-only placeholder"),
///         links: panic!("compile-only placeholder"),
///     }
/// }
/// ```
///
/// Mutable access to the BPF object is reserved to the capture implementation:
///
/// ```compile_fail
/// use p11scope::attach::Session;
/// fn mutate(session: &mut Session) -> &mut aya::Ebpf {
///     &mut session.ebpf
/// }
/// ```
///
/// Owned-root and pause capabilities are private to the capture implementation:
///
/// ```compile_fail
/// use p11scope::attach::RootSeed;
/// ```
///
/// ```compile_fail
/// use p11scope::attach::OwnedPauseGeneration;
/// ```
pub struct Session {
    return_probe_admission: Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
    /// Mmap of the STOP_GATE cell. Declared first so the mapping unmaps
    /// before the map FDs owned by `ebpf` close.
    stop_gate: StopGate,
    native_selection: Option<selected_detailed::NativeSelection>,
    image_coverage: image_query::CoverageControl,
    image_query: Option<image_query::ImageQueryOwner>,
    pub(crate) ebpf: Ebpf,
    events_domain: events::EventsDomain,
    /// The session's single retained `EVENTS` consumer, built once from
    /// the retained domain descriptor on first drain and reused by every
    /// later poll. It owns a duplicated descriptor plus its mappings, so
    /// it never borrows `ebpf`; `None` until the first drain keeps
    /// metrics-mode sessions (which never drain) free of reader setup.
    events_consumer: Option<events::OwnedDrain>,
    discovery_domain: events::DiscoveryDomain,
    trace_coverage: Option<detailed_identity::TraceCoverage>,
    trace_proof: Option<detailed_identity::ProofSession>,
    /// One cursor over DISCOVERY for all dequeues. The owned mapping is
    /// created lazily and then lives until this Session is dropped.
    discovery_consumer: Option<events::OwnedDiscoveryDrain>,
    /// Items moved off the DISCOVERY ring but not yet dequeued (RB-2).
    discovery_staged: DiscoveryStage,
    root_seed: Option<RootSeed>,
    attach_failures: Vec<(u32, String)>,
    /// Publication failures, derived into `nest_untracked` at reads.
    slot_object_failures: u64,
    /// Slots the latest `attach_targets` call left unfinished by fd
    /// exhaustion (fix6 A3), overwritten per call: the engine withholds
    /// exactly these for a next-tick retry instead of deactivating them.
    /// They stay in the call's `failed` list (partial links still detach)
    /// but out of `attach_failures` evidence (they never failed).
    attach_exhausted: BTreeSet<u32>,
    detach_failures: Vec<String>,
    /// Attach units whose detach failed (ruling JK-22a): only these refuse
    /// future attachment, through [`attachment_admission_for`]. Unrelated
    /// targets keep admitting; a [`DetachQuarantine::Global`] entry refuses
    /// everything, as before.
    detach_quarantine: BTreeSet<DetachQuarantine>,
    /// The first recorded detach reason per quarantined unit, for the
    /// refusal the unit carries.
    quarantine_reasons: BTreeMap<DetachQuarantine, String>,
    /// Every producer detach succeeded without retained ownership uncertainty.
    /// This permits the existing best-effort terminal poll, not callback
    /// settlement or exact root retirement.
    producers_detached: bool,
    /// Wall time the producer detach took, in whole milliseconds; zero
    /// until `detach_producers` runs.
    detach_wall_ms: u64,
    /// CLOCK_MONOTONIC reading when the session became fully attached
    /// (T2, G-14): `None` until `note_attach_complete` runs at loop entry,
    /// so a session that never reached its loop reports no attach time —
    /// never 0, never an estimate.
    attach_mono_ns: Option<u64>,
    /// Per-slot attach-complete instants (packet 6.13, R2-D1-5): the first
    /// real per-slot completion stamp per slot, retained from every
    /// `attach_targets` call. First wins: re-attachment never rewrites the
    /// instant coverage began. Detach never removes these: they are
    /// historical facts, and capture-held ordering evidence reads them.
    slot_attached_at: BTreeMap<u32, u64>,
    /// The first real attach per attach point (object, file offset), across
    /// every slot that ever held it: the instant that `attach_targets` call
    /// began (no call entered before it can be counted) and its
    /// attach-complete stamp (every call entered after it is counted). A
    /// probe replaced mid-capture gets a new slot (and a new
    /// `slot_attached_at` entry) but keeps this first attach. First wins;
    /// detach never removes it.
    key_first_attach: BTreeMap<crate::plan::AttachKey, (Option<u64>, u64)>,
    /// Reserved once before BPF preparation, in process-local allocation order.
    /// Collection identity only; this grants no capture or lifetime authority.
    counter_collection_generation: NonZeroU64,
    successful_static: BTreeSet<StaticEndpoint>,
    dynamic_attach_evidence: DynamicAttachEvidence,
    policy: CapturePolicy,
    /// The embedded flavor this session was set up with, checked at the
    /// gate before anything loaded. Grouping and output evidence read
    /// this, never a re-read of the global cache.
    embedded_flavor: EmbeddedFlavor,
    /// Load-time backend: static endpoint twins load with attach type 48
    /// under multi, so the attach path must match the load decision.
    backend: AttachBackend,
    /// The operator's `--attach-backend` and why an `auto` session runs
    /// per-offset links (DR-CLASSIC-PID0).
    selection: BackendSelection,
    backend_fallback: Option<String>,
    /// Dynamic (loader/export) probes attach through uprobe-multi links.
    /// Set at preparation from [`dynamic_multi_links`]: multi backend plus
    /// a proven kernel pid filter. The load flags and every dynamic attach
    /// read this one decision, so they cannot disagree.
    dynamic_multi: bool,
    /// Approved mechanism ids the `MECH_SHAPE` publication could not
    /// fit (JK-22a): the official-first subset published, count gapped.
    unpublished_mechanisms: u64,
    uprobe_scope: UProbeScope,
    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pause_key: Option<PauseKey>,
    lifecycle_tracking_unavailable: Option<String>,
    process_creation_tracking_unavailable: Option<String>,
    /// Exact reattach facts per statically attached slot, retained so a
    /// multi-group rebuild can reattach surviving siblings; pruned as the
    /// slot's last link detaches (see [`RetainedStaticTarget`]).
    retained_static: BTreeMap<u32, RetainedStaticTarget>,
    /// In-place downgrade slots whose latest refusal may have left a
    /// set `SLOT_COUNT_ONLY` cell under the unchanged semantic
    /// retained entry ([`InPlaceDowngradeRefusal::disputes_attestation`]):
    /// the identical-entry fast path in [`Session::count_only_switched`]
    /// would otherwise hide them from the switched-semantic refusal.
    /// Sticky and fail-closed: Packet 2's detach+replace owns clearing.
    count_only_disputed: BTreeSet<u32>,
    /// Whether this session armed in-place count-only narrowing at
    /// load (`FLAG_COUNT_ONLY_ARMED` in CONFIG): only armed sessions
    /// downgrade, and only their BPF entries read the switch cells.
    count_only_armed: bool,
    pid_pairs: pid_continuity::PairBook,
    global_retirements: global_retirement::Retirements,
    native_retirement: native_retirement::NativeRetirement,
    /// Removed members of partially covered shared-Multi groups. Their
    /// links stay in `links` until the terminal detach closes them; every
    /// selective mutation guard refuses while this is nonempty, and the
    /// native mint requires these slots proven terminally submitted.
    deferred_group_slots: BTreeSet<u32>,
    /// Slots of the links the terminal detach actually submitted. The
    /// mint proves `deferred_group_slots` against this set.
    submitted_terminal_slots: BTreeSet<u32>,
    pid_health: pid_continuity::OwnerHealth,
    prepared_owner_limit: u64,
    pid_lifecycle: Option<PidLifecycleTap>,
    links: RevisedLinks,
    /// Task 3 Stage A continuity witness: hook links, watched files and the
    /// refusal reason when instance routing is unavailable.
    instance: InstanceTracking,
    /// Background link cleanup, pre-started during preparation so the
    /// worker thread exists before any submit. `None` once a detach has
    /// driven it to completion; a fresh worker is created if links ever
    /// need closing afterwards.
    cleanup_worker: Option<CleanupWorker>,
    /// Terminal transfer and settlement belong to this exact Session. An
    /// interrupted/failed drive can never infer success from empty links.
    producer_detach: OwnedProducerDetach,
    /// Sticky native-completion mint refusal: set once a mint attempt
    /// fails after its terminal poll consumed records, after which the
    /// Session can never mint (see [`NativeCompletionMint`]).
    native_completion_mint: NativeCompletionMint,
    /// H7 slice D: receipt-bound object rows for 608-byte decode, frozen
    /// by `Session::start_attested` only. `None` everywhere else keeps
    /// those lanes 368-byte-only.
    object_decode: Option<ObjectDecodeTable>,
    #[cfg(feature = "h6-reexec-diagnostic")]
    reexec_diagnostic: Option<reexec_diagnostic::Diagnostic>,
    /// Check name for the last counter staging call when it refused a bare
    /// `Topology`, `None` otherwise. Lets an Engine counter start say which
    /// check failed; refusal values are unchanged.
    last_counter_stage_check: Option<&'static str>,
    /// This session prepared with the production journal object (entry/return
    /// roots swapped for the journal pair). Retained from the successful
    /// preparation; attach naming resolves the journal pair for journal
    /// sessions. Nothing selects journal yet, so this stays false until the
    /// activation packet threads a journal selection.
    journal: bool,
    /// This journal session rides `--key-sizes` length capture: length
    /// endpoints link the length pair. Retained beside `journal`;
    /// meaningless (always false) without it.
    key_sizes: bool,
    /// Linkage of the attachment the attested start sealed: `None` until a
    /// successful native seal retains its derived linkage. The producers
    /// drain derives its linkage from this retained sealed fact, never from
    /// a literal.
    sealed_journal_linked: Option<bool>,
    /// Last: synchronous Aya links/maps/pins drop before the reservation.
    /// Every asynchronous transferred link also carries the same keepalive.
    counter_banks: Option<counter_banks::CounterBanks>,
}

/// Substituted native I/O drives the same terminal state/receipt consumer.
#[cfg(test)]
pub(crate) fn drive_owned_producer_detach_for_test(
    worker: CleanupWorker,
    second_signal: &dyn Fn() -> bool,
    out: &mut dyn std::io::Write,
) -> Result<()> {
    let had_work = worker.has_submissions();
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    job.drive(&mut Vec::new(), &mut false, &mut 0, second_signal, out)
}

/// A detach error leaves a Session's ownership bookkeeping inconsistent.
/// It does not prove a kernel producer survived or that the kernel is quiet.
/// Session-wide refusal is kept for the scripted test sessions;
/// production Sessions admit per target through
/// [`attachment_admission_for`], while capture and cleanup of existing
/// ownership continue either way.
#[cfg(test)]
pub(crate) fn attachment_admission(
    detach_failures: &[String],
    proposed_additions: bool,
) -> Result<()> {
    if proposed_additions && !detach_failures.is_empty() {
        bail!(
            "new producer attachment is refused after a detach bookkeeping failure; start a new session"
        );
    }
    Ok(())
}

#[cfg(test)]
fn detach_selected_with<T>(
    mut selected: Vec<(ProducerProgram, T)>,
    mut detach: impl FnMut(T) -> Result<()>,
) -> Vec<anyhow::Error> {
    selected.sort_by_key(|(producer, _)| detach_producer_order(producer));
    selected
        .into_iter()
        .filter_map(|(_, link)| detach(link).err())
        .collect()
}

/// What one [`Session::replace_targets`] call attached: the replacements
/// that completed, whether their cleanup detach failed, and any group
/// rebuilds that cleanup triggered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplacementOutcome {
    /// (slot, attach timestamp) for every replacement fully attached.
    pub completed: Vec<(u32, Option<u64>)>,
    /// A partial replacement detach failed once; the caller blocks additions.
    pub failed_detach: bool,
    /// Group rebuilds the replacement's cleanup detaches triggered.
    pub rebuild: DetachOutcome,
}

/// Outcome of one [`Session::downgrade_in_place`] batch: slots now
/// count-only through their live links, and slots that refused with
/// their reason and must take today's detach+replace path instead.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use]
pub struct InPlaceDowngradeOutcome {
    /// Slots whose switch flipped 0->1 with no detach and no new link.
    pub downgraded: Vec<u32>,
    /// (slot, reason) for every slot that keeps today's path.
    pub refused: Vec<(u32, InPlaceDowngradeRefusal)>,
}

/// Why one slot refused an in-place downgrade and keeps today's
/// detach+replace path with its named physical gap. Packet 2 matches
/// on the variant — write vs read-back failure especially — never on
/// message text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InPlaceDowngradeRefusal {
    /// The slot names no retained static target.
    NoRetainedTarget,
    /// The replacement descriptor by number.
    NewDescriptorNotCountOnly(u32),
    /// The replacement descriptor is 0 but its semantics are not
    /// count-only, so userspace metadata would disagree with BPF.
    NewSemanticsNotCountOnly,
    /// The retained descriptor is already count-only.
    OldDescriptorAlreadyCountOnly,
    /// The replacement names a different attach key than the live link.
    AttachKeyChanged,
    /// The slot has no live link.
    NoLiveLink,
    /// Unsafe-decoder builds take today's path.
    UnsafeDecoderBuild,
    /// The slot has no live entry link.
    NoLiveEntryLink,
    /// The live entry link names another program.
    LiveEntryProgramMismatch {
        /// The program the slot's links must carry.
        expected: &'static str,
    },
    /// The narrowed slot resolves another entry program.
    ResolvedEntryProgramMismatch {
        /// The program the narrowed slot resolves.
        resolved: &'static str,
        /// The program the slot's links carry.
        expected: &'static str,
    },
    /// The session never armed count-only narrowing at load, so its
    /// BPF entries never read the switch: narrowing would silently
    /// disagree with userspace metadata.
    SwitchNotArmed,
    /// The session embeds no `SLOT_COUNT_ONLY` map.
    NoSwitchMap,
    /// The switch map has an unexpected shape.
    SwitchMapShape(String),
    /// The switch cell cannot be read before the write.
    SwitchRead(String),
    /// The switch cell is already set: narrowing-only, no rewrite.
    SwitchAlreadySet,
    /// The narrowing write failed.
    SwitchWrite(String),
    /// The switch cell cannot be read back after the write.
    SwitchReadBack(String),
    /// The switch cell read back a value other than set.
    SwitchReadBackMismatch(u32),
}

impl std::fmt::Display for InPlaceDowngradeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRetainedTarget => write!(f, "has no retained static target"),
            Self::NewDescriptorNotCountOnly(descriptor) => {
                write!(f, "new descriptor {descriptor} is not count-only")
            }
            Self::NewSemanticsNotCountOnly => write!(f, "new semantics are not count-only"),
            Self::OldDescriptorAlreadyCountOnly => {
                write!(f, "old descriptor is already count-only")
            }
            Self::AttachKeyChanged => write!(f, "attach key changed under the live link"),
            Self::NoLiveLink => write!(f, "has no live link"),
            Self::UnsafeDecoderBuild => write!(f, "unsafe-decoder build takes today's path"),
            Self::NoLiveEntryLink => write!(f, "has no live entry link"),
            Self::LiveEntryProgramMismatch { expected } => {
                write!(f, "live entry program is not {expected}")
            }
            Self::ResolvedEntryProgramMismatch { resolved, expected } => {
                write!(f, "count-only entry program is {resolved}, not {expected}")
            }
            Self::SwitchNotArmed => write!(f, "session never armed count-only narrowing"),
            Self::NoSwitchMap => write!(f, "session has no SLOT_COUNT_ONLY map"),
            Self::SwitchMapShape(error) => {
                write!(f, "switch map has an unexpected shape: {error}")
            }
            Self::SwitchRead(error) => {
                write!(f, "cannot read its count-only switch: {error}")
            }
            Self::SwitchAlreadySet => write!(f, "count-only switch already set"),
            Self::SwitchWrite(error) => {
                write!(f, "cannot write its count-only switch: {error}")
            }
            Self::SwitchReadBack(error) => {
                write!(f, "cannot read back its count-only switch: {error}")
            }
            Self::SwitchReadBackMismatch(read) => {
                write!(f, "count-only switch read back {read}, not set")
            }
        }
    }
}

impl InPlaceDowngradeRefusal {
    /// Refusals that may leave a set `SLOT_COUNT_ONLY` cell under the
    /// unchanged semantic retained entry: an observed set cell, or a
    /// commit whose write landed but whose read-back failed or
    /// disagreed. A disputed slot reads switched for attested
    /// revalidation even when its retained entry is identical to the
    /// plan slot, so the receipt refuses it instead of attesting
    /// semantic capture the narrowed BPF slot no longer performs.
    fn disputes_attestation(&self) -> bool {
        matches!(
            self,
            Self::SwitchAlreadySet | Self::SwitchReadBack(_) | Self::SwitchReadBackMismatch(_)
        )
    }
}

/// What one [`Session::detach_slots`] call rebuilt, if anything: per-member
/// evidence for multi-group survivors plus the gap count. Empty when no
/// group needed a rebuild (singles detach, whole-bundle detach).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetachOutcome {
    /// Only the ordinary global candidate consumer may defer publication.
    pub(crate) pending: Option<RetirementTicket>,
    /// (slot, reactivation timestamp) for every survivor fully reattached,
    /// including unchanged siblings.
    pub recompleted: Vec<(u32, Option<u64>)>,
    /// (slot, reason) for every survivor that lost its links; the caller
    /// deactivates these in the plan exactly like failed fresh targets.
    pub rebuild_failures: Vec<(u32, String)>,
    /// How many groups dropped and rebuilt: one published gap window each.
    pub rebuilt_groups: u64,
}

/// Test-only interim attachment generation: every successful test
/// sealing mints the next value, so the closure generation the
/// journal observes always names a real sealed endpoint set. The
/// counter holds the count minted so far; the minted generation is
/// one-based (1, 2, ...) exactly like the production attach-cell
/// mint (`mint_attach_cell`), because 0 names the unstamped row /
/// ordinary seal the DEMO-4 late-attach fallback reads as
/// predates-closure. Fenced from production (which mints from the
/// mmapable attach cell): the interim counter alone never feeds
/// production authority.
#[cfg(test)]
static ATTACHMENT_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Test-only seal over fixture-built maps through the same validation:
/// host tests seal their successful-attachment evidence here (and via
/// `seal_test_attachment`). Fenced from production, which seals
/// through `seal_attached_subset_native` with a native mint. The
/// sealed receipt is the successful-attachment evidence birth
/// observation requires.
#[cfg(test)]
pub(crate) fn seal_attached_subset_with(
    subset: crate::inventory_semantics::AttestedSubset,
    domain: crate::attach::capture::NativeDomainId,
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    owned_sides: &BTreeSet<StaticEndpoint>,
    watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
) -> std::result::Result<AttachedSemanticSet, crate::inventory_semantics::SemanticRefusal> {
    let mut attached = AttachedSemanticSet {
        domain,
        subset,
        generation: 0,
        // The test seal models the linked 0.6.0 world, so the Joint
        // suites keep exercising birth-to-grant mapping.
        journal_linked: true,
    };
    // Seal time: no downgrade could have committed before the seal.
    attached.validate_with(
        domain,
        policy,
        descriptors,
        retained,
        owned_sides,
        watched,
        &BTreeSet::new(),
    )?;
    // Only a successful sealing mints: the generation always names a
    // complete validated endpoint set, never a refused one. One-based
    // like the production attach-cell mint: a first sealing minting 0
    // would stamp a real closure's rows with the unstamped value the
    // late-attach fallback reads as predates-closure. Exhaustion
    // refuses like the failed native mint.
    attached.generation = ATTACHMENT_GENERATION
        .fetch_add(1, Ordering::SeqCst)
        .checked_add(1)
        .ok_or(crate::inventory_semantics::SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::SealMint,
        ))?;
    Ok(attached)
}

/// Test-only sealed attachment over a fixture subset: actual attach
/// scheduling and retention through the Session seams; only link I/O
/// is scripted. Birth observation tests seal their
/// successful-attachment evidence here.
#[cfg(test)]
pub(crate) fn seal_test_attachment(
    subset: crate::inventory_semantics::AttestedSubset,
    domain: crate::attach::capture::NativeDomainId,
    pins: &crate::discovery::identity::PinnedObjects,
) -> AttachedSemanticSet {
    let outcome = attach_targets_with(
        subset.plan().slots.as_slice(),
        CapturePolicy::Allowlisted,
        false,
        |slot| Ok(subset.pins().abi_for(slot.object).unwrap()),
        |_, _, _| Ok(()),
        |_| Some(1),
    )
    .unwrap();
    let targets = subset
        .plan()
        .slots
        .iter()
        .map(|slot| {
            (
                slot.index,
                (
                    subset.pins().attach_path_for(slot.object).unwrap(),
                    subset.pins().abi_for(slot.object).unwrap(),
                ),
            )
        })
        .collect();
    let mut retained = BTreeMap::new();
    retain_from_successful(
        &mut retained,
        &subset.plan().slots,
        &targets,
        &outcome.successful,
    );
    seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &outcome.successful,
        |id| pins.retain_inventory_target(id).ok(),
    )
    .expect("fixture attachment seals")
}

/// Closure-change fixture: consume the SAME retained envelope, rerun the
/// normal successful test sealing/validate_with path, then mint its next
/// generation. No pathname reopen or bare generation setter is involved.
#[cfg(test)]
pub(crate) fn reseal_test_attachment(
    attached: AttachedSemanticSet,
    pins: &crate::discovery::identity::PinnedObjects,
) -> AttachedSemanticSet {
    let AttachedSemanticSet { domain, subset, .. } = attached;
    seal_test_attachment(subset, domain, pins)
}

/// Whole-table receipt readback over an already-read descriptor list,
/// through the same per-entry comparison the live strides use.
#[cfg(test)]
fn semantic_receipt_readback(
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
) -> std::result::Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    let descriptors = descriptors.map_err(|_| Refusal::Attachment)?;
    semantic_receipt_readback_range(
        policy,
        descriptors.len(),
        0,
        p11scope_ebpf_common::MAX_DESCRIPTORS,
        || true,
        |index| {
            descriptors
                .get(index as usize)
                .copied()
                .ok_or(Refusal::Attachment)
        },
    )
    .map(|_| ())
}

#[cfg(test)]
#[path = "inventory/semantics_tests.rs"]
pub(crate) mod inventory_semantics_tests;

/// Ordinary Detailed grouping for host tests: production regroups through
/// [`group_static_slots_with_roots`] with the session's journal selection.
#[cfg(test)]
fn group_static_slots(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    attach_targets: &BTreeMap<u32, (PathBuf, ElfAbi)>,
) -> Vec<StaticGroup> {
    group_static_slots_with_roots(
        slots,
        policy,
        object_has_unsafe,
        attach_targets,
        StaticRoots::Detailed,
        None,
        false,
        false,
    )
    .expect("every selected Detailed target has retained pinned facts")
}

/// Attaches regrouped static slots: per group, the return link(s) first,
/// then the entry link(s) over the return-paired members only, so an
/// entry is never attempted without its return. Kernel-rejected offsets
/// bisect into per-slot failures; permission errors fail the side and
/// the loop continues with the next group; fd exhaustion ends the run
/// with one summary like singles; an unsupported kernel aborts with
/// [`BackendFallbackRequired`]. Returns the live links (one bundle per
/// attached side) plus the singles-shaped [`AttachOutcome`].
#[cfg(test)]
fn attach_target_groups_with<T>(
    groups: &[StaticGroup],
    completed_at: impl FnMut(&Slot) -> Option<u64>,
    mut attach_link: impl FnMut(&'static str, &Path, &[(u64, u64)], bool) -> io::Result<T>,
) -> Result<(Vec<MultiLinkBundle<T>>, AttachOutcome), BackendFallbackRequired> {
    attach_target_groups_observed_with(groups, completed_at, |program, path, sites, is_return| {
        pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
            attach_link(program, path, sites, is_return)
        })
    })
}

/// Reattaches regrouped rebuild survivors to fixpoint, one group at a
/// time: returns before entries per group (via
/// [`attach_target_groups_with`]), so an entry-partial survivor (return
/// live, entry refused) drops with its exact failure and the round's
/// bundles detach entries-first before the remainder reattaches. A clean
/// group's bundles are never detached for another group's partial. Only
/// kept links contribute successes or completions; fd exhaustion and an
/// unsupported kernel stop the run with every remainder recorded
/// explicitly. Terminates: every dirty round strictly shrinks its group.
#[cfg(test)]
fn reattach_rebuilt_groups_with<T>(
    groups: &[StaticGroup],
    completed_at: impl FnMut(&Slot) -> Option<u64>,
    mut attach_link: impl FnMut(&'static str, &Path, &[(u64, u64)], bool) -> io::Result<T>,
    detach_bundles: impl FnMut(Vec<MultiLinkBundle<T>>),
) -> (Vec<MultiLinkBundle<T>>, AttachOutcome) {
    reattach_rebuilt_groups_observed_with(
        groups,
        completed_at,
        |program, path, sites, is_return| {
            pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                attach_link(program, path, sites, is_return)
            })
        },
        detach_bundles,
    )
}

#[cfg(test)]
/// Attach scheduling and retention over injected link I/O: production
/// passes the live linker, host tests a scripted one. The scheduling,
/// pairing and completion rules are identical either way.
pub(crate) fn attach_targets_with(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    abi_for: impl FnMut(&Slot) -> Result<ElfAbi>,
    mut attach: impl FnMut(&'static str, &Slot, UProbeAttachPoint<'static>) -> Result<()>,
    completed_at: impl FnMut(&Slot) -> Option<u64>,
) -> Result<AttachOutcome> {
    attach_targets_observed_with(
        slots,
        policy,
        object_has_unsafe,
        abi_for,
        |program, slot, point| {
            pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                attach(program, slot, point)
            })
        },
        completed_at,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StaticRoots {
    Detailed,
    CounterBanks,
}

#[cfg(test)]
fn attach_targets_observed_with(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    abi_for: impl FnMut(&Slot) -> Result<ElfAbi>,
    attach: impl FnMut(
        &'static str,
        &Slot,
        UProbeAttachPoint<'static>,
    ) -> pid_continuity::NativeAttempt<(), anyhow::Error>,
    completed_at: impl FnMut(&Slot) -> Option<u64>,
) -> Result<AttachOutcome> {
    attach_targets_observed_with_roots(
        slots,
        policy,
        object_has_unsafe,
        StaticRoots::Detailed,
        None,
        abi_for,
        attach,
        completed_at,
    )
}

/// Whether the embedded Detailed object carries stubbed attribute capture.
/// Entry capture is inlined, so the rule proves its scalar reader is called,
/// and identifies the return adapter exactly, without confusing its closure
/// with its body. Panics on missing, ambiguous or half-wired evidence.
/// One copy of the rule: this delegates to the production probe.
#[cfg(test)]
pub(crate) fn embedded_object_is_stubbed() -> bool {
    let parsed =
        aya_obj::Object::parse(crate::EBPF_OBJECT).expect("embedded Detailed object parses");
    embedded_object_capture_is_stubbed(parsed)
}

/// Test-only entry lookup: one copy of the rule, panicking where the
/// production probe refuses.
#[cfg(test)]
fn embedded_object_capture_entry(parsed: aya_obj::Object) -> (aya_obj::Function, u32) {
    probed_capture_entry(parsed).expect("embedded Detailed bytes must probe")
}

/// Test-only reachability walk: one copy of the rule, panicking where
/// the production probe refuses.
#[cfg(test)]
fn embedded_entry_reaches_reader(entry: &aya_obj::Function, reader_id: u32) -> bool {
    probed_entry_reaches_reader(entry, reader_id).expect("embedded Detailed bytes must probe")
}

/// Test-only stub rule: one copy of the rule, panicking where the
/// production probe refuses.
#[cfg(test)]
fn embedded_object_capture_is_stubbed(parsed: aya_obj::Object) -> bool {
    probed_capture_is_stubbed(parsed).expect("embedded Detailed bytes must probe")
}

#[cfg(test)]
thread_local! {
    static TEST_FLAVOR_OVERRIDE: std::cell::RefCell<
        Option<Result<EmbeddedFlavor, FlavorProbeError>>,
    > = const { std::cell::RefCell::new(None) };
}

/// Test seam: hold a planted flavor (or probe error) on this thread while
/// the guard lives. The injection is per thread (the pidns test-seam
/// shape), so a test sees it on its own thread only and no other test is
/// affected. The previous value restores on drop, also on a panic; nested
/// holders compose.
#[cfg(test)]
pub(crate) struct FlavorOverrideGuard {
    previous: Option<Result<EmbeddedFlavor, FlavorProbeError>>,
}

#[cfg(test)]
impl Drop for FlavorOverrideGuard {
    fn drop(&mut self) {
        TEST_FLAVOR_OVERRIDE.with(|cell| *cell.borrow_mut() = self.previous.take());
    }
}

#[cfg(test)]
pub(crate) fn hold_embedded_flavor_for_test(
    flavor: Result<EmbeddedFlavor, FlavorProbeError>,
) -> FlavorOverrideGuard {
    let previous = TEST_FLAVOR_OVERRIDE.with(|cell| cell.borrow_mut().replace(flavor));
    FlavorOverrideGuard { previous }
}

#[cfg(test)]
fn test_flavor_override() -> Option<Result<EmbeddedFlavor, FlavorProbeError>> {
    TEST_FLAVOR_OVERRIDE.with(|cell| cell.borrow().clone())
}

impl Session {}

#[cfg(test)]
pub(crate) use tests::CollectedFinishQObserverForTest;

#[cfg(test)]
mod capture_policy;
#[cfg(test)]
mod policy_output;
#[cfg(test)]
mod post_setup_shed_tests;
#[cfg(test)]
mod tests;
