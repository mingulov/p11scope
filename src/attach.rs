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
    IMAGE_IDENTITY_TICKET_LIMIT, ImageBankSelect, ImageIdentityControl, LoaderGateControl,
    MAX_DESCRIPTORS, PAIR_CALLS_SECOND_SLOT, PAUSE_ARMED, PRODUCED_DISCOVERY, PRODUCED_EVENTS,
    PauseKey, ROOT_AFFILIATION_POSITIVE, RootAffiliationControl, SlotSemantics,
    TAIL_CALLS_INTERFACE_WORKER_SLOT, TAIL_CALLS_TEMPLATE_SECOND_SLOT, THREAD_OWNER_LIMIT,
    ThreadOwnerControl, attach_cookie,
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

const BPF_F_RDONLY_PROG: u32 = 1 << 7;
const BPF_F_MMAPABLE: u32 = 1024;
#[derive(Debug)]
pub(crate) enum DynamicLoaderAttachFailure {
    KernelUnavailable(anyhow::Error),
    Provenance(anyhow::Error),
    Registry(anyhow::Error),
    ProgramMissing,
    ProgramType(anyhow::Error),
    InvalidPid,
}

impl std::fmt::Display for DynamicLoaderAttachFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KernelUnavailable(error)
            | Self::Provenance(error)
            | Self::Registry(error)
            | Self::ProgramType(error) => write!(formatter, "{error:#}"),
            Self::ProgramMissing => {
                formatter.write_str("program dl_debug_state missing from object")
            }
            Self::InvalidPid => formatter.write_str("dynamic loader PID must be non-zero"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct ExactMapMetadata {
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
}

const fn map_metadata(
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
) -> ExactMapMetadata {
    ExactMapMetadata {
        map_type,
        key_size,
        value_size,
        max_entries,
        flags,
    }
}

const BASE_POLICY_MAPS: [(&str, ExactMapMetadata); 10] = [
    (
        "CONFIG",
        map_metadata(MapType::Array, 4, 8, 2, BPF_F_RDONLY_PROG),
    ),
    (
        "PID_FILTER",
        map_metadata(MapType::Hash, 4, 8, 1_024, BPF_F_RDONLY_PROG),
    ),
    (
        "CGROUP_FILTER",
        map_metadata(MapType::CgroupArray, 4, 4, 1, 0),
    ),
    (
        "DESCRIPTORS",
        map_metadata(MapType::Array, 4, 18, MAX_DESCRIPTORS, BPF_F_RDONLY_PROG),
    ),
    (
        "ASYNC_FUNCTIONS",
        map_metadata(MapType::Hash, 32, 4, 128, BPF_F_RDONLY_PROG),
    ),
    (
        "MECH_SHAPE",
        map_metadata(
            MapType::Hash,
            8,
            4,
            p11scope_ebpf_common::MAX_MECH_SHAPES,
            BPF_F_RDONLY_PROG,
        ),
    ),
    (
        "TAIL_CALLS",
        map_metadata(MapType::ProgramArray, 4, 4, 2, 0),
    ),
    // Never populated and frozen before any program loads: the static
    // endpoint programs' kernel-stack opt-out. They load for uprobe-multi
    // under the multi backend, and a program array accepts one expected
    // attach type (CVE-2025-40123), so they cannot share TAIL_CALLS.
    (
        "STACK_GUARD",
        map_metadata(MapType::ProgramArray, 4, 4, 1, 0),
    ),
    // H7 slice B subordinate custody: the loader-published frozen object
    // descriptor table (multi-entry read-only array: freezing defers past
    // load like DESCRIPTORS) and the verified zero template (frozen with
    // the published maps before any program loads).
    (
        "OBJECT_DESCRIPTORS",
        map_metadata(MapType::Array, 4, 16, MAX_DESCRIPTORS, BPF_F_RDONLY_PROG),
    ),
    (
        "OBJECT_ZERO",
        map_metadata(MapType::Array, 4, 432, 1, BPF_F_RDONLY_PROG),
    ),
];
const FEATURE_POLICY_MAPS: [(&str, ExactMapMetadata); 2] = [
    (
        "ATTR_BOOL_BITS",
        map_metadata(MapType::Hash, 4, 4, 16, BPF_F_RDONLY_PROG),
    ),
    // The pair-to-second continuation array. It is populated after the
    // programs load, so it defers its freeze past publication; see
    // `publish_and_freeze_tail_calls`.
    (
        "PAIR_CALLS",
        map_metadata(MapType::ProgramArray, 4, 4, 1, 0),
    ),
];
const TAIL_POLICY_MAP: &str = "TAIL_CALLS";
const STACK_GUARD_MAP: &str = "STACK_GUARD";
const PAIR_POLICY_MAP: &str = "PAIR_CALLS";
const DEFAULT_PROGRAMS: [&str; 13] = [
    "p11_entry",
    "p11_return",
    "task_newtask",
    "dl_debug_state",
    "function_list_entry",
    "function_list_return",
    "interface_list_entry",
    "interface_list_return",
    "interface_list_worker",
    "interface_entry",
    "interface_return",
    "sched_process_exec",
    "sched_process_exit",
];
const UNSAFE_PROGRAMS: [&str; 5] = [
    "p11_entry_ia32",
    "p11_entry_template",
    "p11_entry_template_types",
    "p11_entry_template_pair",
    "p11_entry_template_second",
];

#[repr(C)]
#[derive(Default)]
struct BpfMapFreezeAttr {
    map_fd: u32,
}

pub(crate) fn policy_map_data<'a>(name: &str, map: &'a Map) -> Result<&'a aya::maps::MapData> {
    match map {
        Map::Array(map) | Map::HashMap(map) | Map::CgroupArray(map) | Map::ProgramArray(map) => {
            Ok(map)
        }
        other => bail!("refusing unexpected {name} policy map variant {other:?}"),
    }
}

fn validate_map_metadata(
    name: &str,
    data: &aya::maps::MapData,
    expected: ExactMapMetadata,
) -> Result<()> {
    compare_map_metadata(name, read_map_metadata(name, data)?, expected)
}

fn read_map_metadata(name: &str, data: &aya::maps::MapData) -> Result<ExactMapMetadata> {
    let info = data
        .info()
        .with_context(|| format!("reading {name} map info"))?;
    Ok(ExactMapMetadata {
        map_type: info.map_type()?,
        key_size: info.key_size(),
        value_size: info.value_size(),
        max_entries: info.max_entries(),
        flags: info.map_flags(),
    })
}

fn compare_map_metadata(
    name: &str,
    actual: ExactMapMetadata,
    expected: ExactMapMetadata,
) -> Result<()> {
    if actual != expected {
        bail!("{name} metadata {actual:?} differs from exact expected {expected:?}");
    }
    Ok(())
}

const IDENTITY_MAPS: [(&str, ExactMapMetadata); 6] = [
    (
        "TASK_COOKIE",
        map_metadata(MapType::TaskStorage, 4, 8, 0, 1),
    ),
    (
        "THREAD_OWNER",
        // Detailed includes H8's two retained journal words. Inventory's
        // separate objects intentionally keep the 544-byte base owner.
        map_metadata(MapType::TaskStorage, 4, 560, 0, 1),
    ),
    (
        "ROOT_AFFILIATION",
        map_metadata(MapType::TaskStorage, 4, 8, 0, 1),
    ),
    ("COOKIE_CTL", map_metadata(MapType::Array, 4, 40, 1, 0)),
    ("OWNER_CTL", map_metadata(MapType::Array, 4, 56, 1, 0)),
    ("ROOT_CTL", map_metadata(MapType::Array, 4, 64, 1, 0)),
];

/// True when this build wires the loader gate (`P11SCOPE_LOADER_GATE=1`,
/// emitted by build.rs as `P11SCOPE_LOADER_GATE_ENABLED`). Only gate-1
/// Detailed objects carry [`GATE_IDENTITY_MAPS`]; every other flavor and
/// every gate-0 object stays gate-free.
pub(crate) const LOADER_GATE_BUILD: bool = {
    // Byte comparison: `matches!` on `str` is not const.
    let bytes = env!("P11SCOPE_LOADER_GATE_ENABLED").as_bytes();
    bytes.len() == 1 && bytes[0] == b'1'
};

/// Per-object gate requirement: only Detailed and journal sessions load a
/// gate-carrying object in gate-1 builds. Counter objects never carry the
/// gate maps (build.rs gates `BpfFlavor::Detailed` only), so a gate-1
/// build requires no gate for them; requiring it refused every counter
/// mode (C1) while doctor reported them available.
fn identity_gate_required(is_counter_object: bool) -> bool {
    LOADER_GATE_BUILD && !is_counter_object
}

/// Exact metadata for every map a gate-1 Detailed object adds, read from
/// the built object (BTF DATASEC plus the Rust `maps` section). Counter
/// and inventory objects never carry these; a gate-0 build refuses them.
const GATE_IDENTITY_MAPS: [(&str, ExactMapMetadata); 5] = [
    (
        "TASK_COOKIE_B",
        map_metadata(MapType::TaskStorage, 4, 8, 0, 1),
    ),
    ("COOKIE_CTL_B", map_metadata(MapType::Array, 4, 40, 1, 0)),
    (
        "IMAGE_BANK_SELECT",
        map_metadata(MapType::Array, 4, 96, 1, 0),
    ),
    ("LOADER_GATE", map_metadata(MapType::Array, 4, 32, 256, 0)),
    ("LOADER_GATE_CTL", map_metadata(MapType::Array, 4, 72, 1, 0)),
];

fn validate_identity_inventory<'a>(
    maps: impl Iterator<Item = (&'a str, bool)>,
    gate: bool,
) -> Result<()> {
    let mut storage = BTreeSet::new();
    for (name, unsupported) in maps {
        if !gate
            && GATE_IDENTITY_MAPS
                .iter()
                .any(|(candidate, _)| *candidate == name)
        {
            bail!("unexpected gate-1 map {name} in a gate-0 inventory");
        }
        if unsupported {
            // Task 3 Stage A's process-epoch task storage is not an identity
            // map; the instance tracker validates its own metadata.
            if name == "PROC_EPOCH" {
                continue;
            }
            let known = matches!(name, "TASK_COOKIE" | "THREAD_OWNER" | "ROOT_AFFILIATION")
                || (gate && name == "TASK_COOKIE_B");
            if !known {
                bail!("unexpected Unsupported map {name}");
            }
            storage.insert(name);
        } else if matches!(name, "TASK_COOKIE" | "THREAD_OWNER" | "ROOT_AFFILIATION")
            || (gate && name == "TASK_COOKIE_B")
        {
            bail!("{name} must be an Unsupported task-storage map");
        }
    }
    let mut required = BTreeSet::from(["ROOT_AFFILIATION", "TASK_COOKIE", "THREAD_OWNER"]);
    if gate {
        required.insert("TASK_COOKIE_B");
    }
    if storage != required {
        bail!("missing required task-storage maps: {storage:?}");
    }
    Ok(())
}

/// Presence gate for the gate-1 identity maps: every name in
/// [`GATE_IDENTITY_MAPS`] must exist before per-map validation.
/// `prepare_identity` runs it ahead of the metadata checks so a
/// missing gate map refuses naming the map.
fn validate_gate_map_presence<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let names: BTreeSet<&'a str> = names.collect();
    for (name, _) in GATE_IDENTITY_MAPS {
        if !names.contains(name) {
            bail!("missing {name} map");
        }
    }
    Ok(())
}

fn identity_map_data<'a>(name: &str, map: &'a Map) -> Result<&'a aya::maps::MapData> {
    let expected = IDENTITY_MAPS
        .iter()
        .chain(GATE_IDENTITY_MAPS.iter())
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, expected)| expected)
        .with_context(|| format!("unexpected identity map {name}"))?;
    let data = match (name, map) {
        (
            "TASK_COOKIE" | "THREAD_OWNER" | "ROOT_AFFILIATION" | "TASK_COOKIE_B",
            Map::Unsupported(data),
        ) => data,
        (
            "COOKIE_CTL" | "OWNER_CTL" | "ROOT_CTL" | "COOKIE_CTL_B" | "IMAGE_BANK_SELECT"
            | "LOADER_GATE" | "LOADER_GATE_CTL",
            Map::Array(data),
        ) => data,
        _ => bail!("unexpected {name} identity map variant"),
    };
    validate_map_metadata(name, data, *expected)?;
    Ok(data)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdentityPreparation {
    WriteCookie,
    ReadCookie,
    WriteBankSelect,
    ReadBankSelect,
    WriteOwner,
    ReadOwner,
    WriteRoot,
    ReadRoot,
    SeedRoot,
    ReadSeed,
    Freeze(&'static str),
}

fn prepare_identity_with(
    owned: bool,
    gate: bool,
    mut operation: impl FnMut(IdentityPreparation) -> Result<()>,
) -> Result<()> {
    let image = [
        IdentityPreparation::WriteCookie,
        IdentityPreparation::ReadCookie,
    ];
    let bank = gate.then_some([
        IdentityPreparation::WriteBankSelect,
        IdentityPreparation::ReadBankSelect,
    ]);
    let rest = [
        IdentityPreparation::WriteOwner,
        IdentityPreparation::ReadOwner,
        IdentityPreparation::WriteRoot,
        IdentityPreparation::ReadRoot,
    ];
    let bank_storage = gate.then_some(IdentityPreparation::Freeze("TASK_COOKIE_B"));
    for step in image
        .into_iter()
        .chain(bank.into_iter().flatten())
        .chain(rest)
        .chain(owned.then_some(IdentityPreparation::SeedRoot))
        .chain(owned.then_some(IdentityPreparation::ReadSeed))
        .chain([IdentityPreparation::Freeze("TASK_COOKIE")])
        .chain(bank_storage)
        .chain([
            IdentityPreparation::Freeze("THREAD_OWNER"),
            IdentityPreparation::Freeze("ROOT_AFFILIATION"),
            IdentityPreparation::Freeze("COOKIE_CTL"),
            IdentityPreparation::Freeze("OWNER_CTL"),
            IdentityPreparation::Freeze("ROOT_CTL"),
        ])
    {
        operation(step).with_context(|| format!("identity preparation {step:?}"))?;
    }
    Ok(())
}

fn cookie_control_fields(c: ImageIdentityControl) -> [u64; 5] {
    [
        c.limit,
        c.next_ticket,
        c.unavailable,
        c.create_failures,
        c.retry_exhausted,
    ]
}

fn owner_control_fields(c: ThreadOwnerControl) -> [u64; 7] {
    [
        c.limit,
        c.outstanding,
        c.poison,
        c.admission_failures,
        c.reclamation_failures,
        c.abandoned_start,
        c.abandoned_discovery,
    ]
}

fn root_control_fields(c: RootAffiliationControl) -> [u64; 8] {
    [
        c.affiliation_reserved,
        c.failure_flags,
        c.admission_failures,
        c.create_failures,
        c.malformed_failures,
        c.classifier_failures,
        c.delete_failures,
        c.refund_failures,
    ]
}

fn validate_root_control_readback(
    expected: RootAffiliationControl,
    actual: RootAffiliationControl,
) -> Result<()> {
    if root_control_fields(actual) != root_control_fields(expected) {
        bail!("ROOT_CTL exact readback differs from initial control");
    }
    Ok(())
}

fn initial_root_control(owned: bool) -> RootAffiliationControl {
    RootAffiliationControl {
        affiliation_reserved: u64::from(owned),
        ..Default::default()
    }
}

/// The bank-A prepared select image every gate-1 load publishes before
/// links: bank A current and prepared, every count and incarnation zero.
/// The bank-aware allocator refuses all issuance until this exists, so no
/// gate-1 identity can precede it. Bank B stays unprepared here; its
/// preparation (fresh `COOKIE_CTL_B` plus the `prepared[1]` flip before
/// bank A fills) has no owner yet and lands with the cutover work.
fn initial_bank_select() -> ImageBankSelect {
    ImageBankSelect {
        bank: 0,
        prepared: [1, 0],
        ..Default::default()
    }
}

fn bank_select_fields(c: ImageBankSelect) -> [u64; 12] {
    [
        c.bank,
        c.prepared[0],
        c.prepared[1],
        c.cuts,
        c.refusals,
        c.incarnation[0],
        c.incarnation[1],
        c.folded[0],
        c.folded[1],
        c.folds,
        c.folded_issued,
        c.update_losses,
    ]
}

fn validate_bank_select_readback(expected: ImageBankSelect, actual: ImageBankSelect) -> Result<()> {
    if bank_select_fields(actual) != bank_select_fields(expected) {
        bail!("IMAGE_BANK_SELECT exact readback differs from initial select");
    }
    Ok(())
}

fn root_seed_authority<'fd>(
    scope: &Scope,
    child_pid: u32,
    original_pidfd: std::io::Result<BorrowedFd<'fd>>,
) -> Result<BorrowedFd<'fd>> {
    crate::scope::scope_names_child(scope, child_pid).map_err(|error| {
        anyhow!("owned root seed requires a scope naming the owned child: {error:#}")
    })?;
    original_pidfd.context("borrowing original owned-child pidfd for root seed")
}

/// Which PID lifecycle tap a session carries: the single process under
/// `OneProcess`, the owned child beside a process-wide owned run, and
/// none anywhere else. The tap is a userspace pid-matcher over the
/// session's discovery stream: under a run cgroup it witnesses exactly
/// the direct child's EXEC/EXIT records, never a descendant's.
fn pid_lifecycle_tap_for(
    uprobe_scope: UProbeScope,
    owned_pid: Option<NonZeroU32>,
    domain: &events::DiscoveryDomain,
) -> Option<PidLifecycleTap> {
    match uprobe_scope {
        UProbeScope::OneProcess(pid) => Some(PidLifecycleTap::new(pid, domain.clone())),
        UProbeScope::AllProcesses => owned_pid.map(|pid| PidLifecycleTap::new(pid, domain.clone())),
        UProbeScope::CallingProcess => None,
    }
}

fn owner_limit_for_start(actual: ExactMapMetadata) -> Result<u64> {
    // These are the two existing START object shapes. Accepting the small
    // shape here does not relax the normal frozen object inventory elsewhere.
    if !matches!(actual.max_entries, 16_384 | 1) {
        bail!("unsupported START capacity {}", actual.max_entries);
    }
    compare_map_metadata(
        "START",
        actual,
        map_metadata(
            MapType::Hash,
            std::mem::size_of::<p11scope_ebpf_common::StartKey>() as u32,
            std::mem::size_of::<p11scope_ebpf_common::CallStart>() as u32,
            actual.max_entries,
            0,
        ),
    )?;
    let overhead = THREAD_OWNER_LIMIT
        .checked_sub(u64::from(p11scope_ebpf_common::START_ENTRIES))
        .context("invalid common thread-owner reservation overhead")?;
    u64::from(actual.max_entries)
        .checked_add(overhead)
        .context("thread-owner reservation limit overflow")
}

#[cfg(test)]
thread_local! {
    /// Test-only: a privileged test seeds sticky owner poison into the
    /// published OWNER_CTL image (before freeze, exact readback included) to
    /// prove a halted capture is disclosed end to end. Per thread, so it
    /// cannot leak into concurrently starting sessions.
    pub(crate) static TEST_OWNER_POISON: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Always zero outside tests: production never publishes poison.
fn test_seeded_owner_poison() -> u64 {
    #[cfg(test)]
    {
        TEST_OWNER_POISON.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        0
    }
}

fn owner_limit_from_start(ebpf: &Ebpf) -> Result<u64> {
    let map = ebpf.map("START").context("START map")?;
    let Map::HashMap(data) = map else {
        bail!("unexpected START map variant");
    };
    owner_limit_for_start(read_map_metadata("START", data)?)
}

fn prepare_identity(
    ebpf: &mut Ebpf,
    scope: &Scope,
    child: Option<&OwnedChild>,
    gate: bool,
) -> Result<()> {
    validate_identity_inventory(
        ebpf.maps()
            .map(|(name, map)| (name, matches!(map, Map::Unsupported(_)))),
        gate,
    )?;
    for (name, _) in IDENTITY_MAPS {
        identity_map_data(
            name,
            ebpf.map(name)
                .with_context(|| format!("missing {name} map"))?,
        )?;
    }
    if gate {
        validate_gate_map_presence(ebpf.maps().map(|(name, _)| name))?;
        for (name, _) in GATE_IDENTITY_MAPS {
            identity_map_data(
                name,
                ebpf.map(name)
                    .with_context(|| format!("missing {name} map"))?,
            )?;
        }
    }
    let cookie = crate::capacity::TicketPolicy::v2().control_image();
    let owner = ThreadOwnerControl {
        limit: owner_limit_from_start(ebpf)?,
        poison: test_seeded_owner_poison(),
        ..Default::default()
    };
    let root_pidfd = child
        .map(|child| root_seed_authority(scope, child.pid(), child.pin().pidfd()))
        .transpose()?;
    let root = initial_root_control(root_pidfd.is_some());
    let bank_select = initial_bank_select();
    prepare_identity_with(root_pidfd.is_some(), gate, |step| {
        match step {
            IdentityPreparation::WriteCookie => {
                let mut control: Array<_, ImageIdentityControl> =
                    Array::try_from(ebpf.map_mut("COOKIE_CTL").context("COOKIE_CTL map")?)?;
                control.set(0, cookie, 0)?;
            }
            IdentityPreparation::ReadCookie => {
                let control: Array<_, ImageIdentityControl> =
                    Array::try_from(ebpf.map("COOKIE_CTL").context("COOKIE_CTL map")?)?;
                if cookie_control_fields(control.get(&0, 0)?) != cookie_control_fields(cookie) {
                    bail!("COOKIE_CTL exact readback differs from initial control");
                }
            }
            IdentityPreparation::WriteBankSelect => {
                let mut select: Array<_, ImageBankSelect> = Array::try_from(
                    ebpf.map_mut("IMAGE_BANK_SELECT")
                        .context("IMAGE_BANK_SELECT map")?,
                )?;
                select.set(0, bank_select, 0)?;
            }
            IdentityPreparation::ReadBankSelect => {
                let select: Array<_, ImageBankSelect> = Array::try_from(
                    ebpf.map("IMAGE_BANK_SELECT")
                        .context("IMAGE_BANK_SELECT map")?,
                )?;
                validate_bank_select_readback(bank_select, select.get(&0, 0)?)?;
            }
            IdentityPreparation::WriteOwner => {
                let mut control: Array<_, ThreadOwnerControl> =
                    Array::try_from(ebpf.map_mut("OWNER_CTL").context("OWNER_CTL map")?)?;
                control.set(0, owner, 0)?;
            }
            IdentityPreparation::ReadOwner => {
                let control: Array<_, ThreadOwnerControl> =
                    Array::try_from(ebpf.map("OWNER_CTL").context("OWNER_CTL map")?)?;
                if owner_control_fields(control.get(&0, 0)?) != owner_control_fields(owner) {
                    bail!("OWNER_CTL exact readback differs from initial control");
                }
            }
            IdentityPreparation::WriteRoot => {
                let mut control: Array<_, RootAffiliationControl> =
                    Array::try_from(ebpf.map_mut("ROOT_CTL").context("ROOT_CTL map")?)?;
                control.set(0, root, 0)?;
            }
            IdentityPreparation::ReadRoot => {
                let control: Array<_, RootAffiliationControl> =
                    Array::try_from(ebpf.map("ROOT_CTL").context("ROOT_CTL map")?)?;
                validate_root_control_readback(root, control.get(&0, 0)?)?;
            }
            IdentityPreparation::SeedRoot => {
                let pidfd = root_pidfd.context("owned root seed lost its original pidfd")?;
                let map = ebpf
                    .map("ROOT_AFFILIATION")
                    .context("ROOT_AFFILIATION map")?;
                let map_fd = identity_map_data("ROOT_AFFILIATION", map)?.fd().as_fd();
                root_affiliation_element(map_fd, pidfd, RootElementOperation::Seed)?;
            }
            IdentityPreparation::ReadSeed => {
                let pidfd = root_pidfd.context("owned root readback lost its original pidfd")?;
                let map = ebpf
                    .map("ROOT_AFFILIATION")
                    .context("ROOT_AFFILIATION map")?;
                let map_fd = identity_map_data("ROOT_AFFILIATION", map)?.fd().as_fd();
                root_affiliation_element(map_fd, pidfd, RootElementOperation::Read)?;
            }
            IdentityPreparation::Freeze(name) => {
                freeze_map(name, ebpf.map(name).with_context(|| format!("{name} map"))?)?
            }
        }
        Ok(())
    })
}

/// Prepares identity maps for the unowned, PID-scoped ABI qualification example.
///
/// This grants no owned-child root-seed authority; production capture retains
/// that authority internally.
#[doc(hidden)]
pub fn prepare_qualification_identity(ebpf: &mut Ebpf, pid: NonZeroU32) -> Result<()> {
    prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD)
}

fn validate_policy_map(ebpf: &Ebpf, name: &str, expected: ExactMapMetadata) -> Result<()> {
    let map = ebpf.map(name).with_context(|| format!("{name} map"))?;
    validate_map_metadata(name, policy_map_data(name, map)?, expected)
}

fn validate_policy_maps(ebpf: &Ebpf, object_has_unsafe: bool) -> Result<()> {
    for (name, expected) in BASE_POLICY_MAPS {
        validate_policy_map(ebpf, name, expected)?;
    }
    for (name, expected) in FEATURE_POLICY_MAPS {
        if object_has_unsafe {
            validate_policy_map(ebpf, name, expected)?;
        } else if ebpf.map(name).is_some() {
            bail!("{name} must be absent from the default eBPF object");
        }
    }
    Ok(())
}

/// I4: the PID witness map verdict behind `validate_pid_start_tick_map`:
/// a Detailed session requires the map exactly when this build enabled
/// the birth marker; counter banks forbid it independently of the
/// Detailed build selection.
fn pid_start_tick_verdict(present: bool, roots: StaticRoots, expected: bool) -> Result<()> {
    const NAME: &str = "PID_START_TICK";
    match (roots, expected, present) {
        (StaticRoots::CounterBanks, _, true) => {
            bail!("{NAME} present in a counter bank object")
        }
        (StaticRoots::CounterBanks, _, false) | (StaticRoots::Detailed, false, false) => Ok(()),
        (StaticRoots::Detailed, false, true) => {
            bail!("{NAME} present in a marker-off Detailed object (stale build)")
        }
        (StaticRoots::Detailed, true, false) => {
            bail!("{NAME} missing from the Detailed object (stale build)")
        }
        (StaticRoots::Detailed, true, true) => Ok(()),
    }
}

/// I4: whether a Detailed-roots session's object carries the PID
/// witness. The journal object always runs the exec birth, so it always
/// carries the map; the Detailed object carries it exactly in marker
/// builds.
fn pid_witness_expected(journal: bool, marker_build: bool) -> bool {
    journal || marker_build
}

/// I4: requires `PID_START_TICK` exactly where the session's object runs
/// the exec birth (every journal object; the Detailed object of marker
/// builds), and validates its exact metadata. A present map always
/// validates exactly; absence is decided by the verdict above.
fn validate_pid_start_tick_map(ebpf: &Ebpf, roots: StaticRoots, journal: bool) -> Result<()> {
    const NAME: &str = "PID_START_TICK";
    let expected = pid_witness_expected(journal, cfg!(p11scope_birth_marker));
    let map = ebpf.map(NAME);
    pid_start_tick_verdict(map.is_some(), roots, expected)?;
    if let Some(map) = map {
        validate_map_metadata(
            NAME,
            policy_map_data(NAME, map)?,
            map_metadata(MapType::Hash, 4, 8, 1_024, BPF_F_RDONLY_PROG),
        )?;
    }
    Ok(())
}

fn is_identity_map(name: &str) -> bool {
    IDENTITY_MAPS
        .iter()
        .chain(GATE_IDENTITY_MAPS.iter())
        .any(|(candidate, _)| *candidate == name)
}

fn freeze_map(name: &str, map: &Map) -> Result<()> {
    let data = if is_identity_map(name) {
        identity_map_data(name, map)
    } else {
        policy_map_data(name, map)
    }
    .with_context(|| format!("refusing to freeze unexpected {name} map variant"))?;
    freeze_map_data(name, data)
}

/// Issue the freeze only after the owning object's exact map contract was
/// checked. Inventory and Detailed have distinct THREAD_OWNER value layouts.
fn freeze_map_data(name: &str, data: &aya::maps::MapData) -> Result<()> {
    let attr = BpfMapFreezeAttr {
        map_fd: data.fd().as_fd().as_raw_fd() as u32,
    };
    // SAFETY: `attr` is the complete zero-reserved BPF_MAP_FREEZE command
    // payload and its borrowed storage remains live for the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            22u32,
            &attr as *const BpfMapFreezeAttr,
            size_of_val(&attr),
        )
    };
    if rc == -1 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("freezing {name}"));
    }
    Ok(())
}

#[repr(C)]
#[derive(Default)]
struct BpfMapElementAttr {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

const BPF_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_NOEXIST: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootElementOperation {
    Seed,
    Read,
}

fn root_affiliation_element_with(
    map_fd: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    operation: RootElementOperation,
    mut syscall: impl FnMut(u32, &BpfMapElementAttr, usize) -> std::io::Result<()>,
) -> Result<()> {
    let key = pidfd.as_raw_fd();
    match operation {
        RootElementOperation::Seed => {
            let value = ROOT_AFFILIATION_POSITIVE;
            let attr = BpfMapElementAttr {
                map_fd: map_fd.as_raw_fd() as u32,
                key: (&key as *const i32) as u64,
                value: (&value as *const u64) as u64,
                flags: BPF_NOEXIST,
                ..BpfMapElementAttr::default()
            };
            syscall(BPF_MAP_UPDATE_ELEM, &attr, size_of_val(&attr))
                .context("seeding ROOT_AFFILIATION through original pidfd with BPF_NOEXIST")?;
        }
        RootElementOperation::Read => {
            let mut readback = 0u64;
            pidfd_task_storage_lookup_with(map_fd, pidfd, &mut readback, &mut syscall)
                .context("reading back ROOT_AFFILIATION through original pidfd")?;
            if readback != ROOT_AFFILIATION_POSITIVE {
                bail!(
                    "ROOT_AFFILIATION readback {readback} differs from expected positive value {ROOT_AFFILIATION_POSITIVE}"
                );
            }
        }
    }
    Ok(())
}

/// One u64 task-storage element looked up through a pidfd key (flags 0):
/// the kernel resolves the pidfd to its current task, so the answer is for
/// the process generation that descriptor retains. Shared by the
/// ROOT_AFFILIATION readback and the capture facade's TASK_COOKIE query.
/// ENOENT (no element) is returned unchanged for the caller to classify.
fn pidfd_task_storage_lookup_with(
    map_fd: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    value: &mut u64,
    mut syscall: impl FnMut(u32, &BpfMapElementAttr, usize) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let key = pidfd.as_raw_fd();
    let attr = BpfMapElementAttr {
        map_fd: map_fd.as_raw_fd() as u32,
        key: (&key as *const i32) as u64,
        value: (value as *mut u64) as u64,
        ..BpfMapElementAttr::default()
    };
    syscall(BPF_MAP_LOOKUP_ELEM, &attr, size_of_val(&attr))
}

/// The real map-element syscall behind the `_with` seams.
fn bpf_map_element_syscall(
    command: u32,
    attr: &BpfMapElementAttr,
    size: usize,
) -> std::io::Result<()> {
    // SAFETY: the typed key/value and complete zero-reserved attr remain live
    // for this exact map-element syscall invocation.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, command, attr, size) };
    if rc == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn root_affiliation_element(
    map_fd: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    operation: RootElementOperation,
) -> Result<()> {
    root_affiliation_element_with(map_fd, pidfd, operation, bpf_map_element_syscall)
}

fn program_array_lookup_result(
    name: &str,
    key: u32,
    value: u32,
    result: std::io::Result<()>,
) -> Result<Option<u32>> {
    match result {
        Ok(()) => Ok(Some(value)),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading back {name}[{key}]")),
    }
}

fn program_array_id(name: &str, map: &Map, key: u32) -> Result<Option<u32>> {
    let data = match map {
        Map::ProgramArray(map) => map,
        other => bail!("refusing to read unexpected {name} map variant {other:?}"),
    };
    let mut value = 0u32;
    let attr = BpfMapElementAttr {
        map_fd: data.fd().as_fd().as_raw_fd() as u32,
        key: (&key as *const u32) as u64,
        value: (&mut value as *mut u32) as u64,
        ..BpfMapElementAttr::default()
    };
    // SAFETY: `key`, `value`, and `attr` stay live for BPF_MAP_LOOKUP_ELEM;
    // the map metadata has already pinned their exact u32 sizes.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            1u32,
            &attr as *const BpfMapElementAttr,
            size_of_val(&attr),
        )
    };
    let result = if rc == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    };
    program_array_lookup_result(name, key, value, result)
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

/// Whether the running kernel's uprobe_multi pid filter covers every
/// thread of the named process, proven once per run by a functional probe
/// (`p11scope_bpf_multi::probe_pid_filter_hits`: a counting link with
/// `pid` = self, called from this thread and a fresh sibling, which must
/// both fire, and from a forked child process, which must not). A version
/// check would be wrong both ways: 6.6-6.9 shipped a thread-exact filter
/// (`current != link->task`), fixed by "bpf: fix multi-uprobe PID
/// filtering logic" in 6.10 and backported to 6.9.12 and 6.6.y, and
/// distribution kernels carry their own backports. Fixed kernels bind the
/// link to the target's task (`get_pid_task(..., PIDTYPE_TGID)`, then
/// `current->mm != link->task->mm`, `same_thread_group` from 6.12), so a
/// later process reusing the PID never fires it.
pub(crate) fn kernel_multi_pid_filter() -> std::result::Result<(), String> {
    static VERDICT: std::sync::OnceLock<std::result::Result<(), String>> =
        std::sync::OnceLock::new();
    VERDICT
        .get_or_init(|| match p11scope_bpf_multi::probe_pid_filter_hits() {
            Ok(hits) if hits.proves_pid_scope() => Ok(()),
            Ok(hits) if hits.other_process > 0 => Err(format!(
                "the kernel uprobe-multi pid filter also fired for another process \
                 ({} hit(s)): it does not exclude other processes",
                hits.other_process
            )),
            Ok(hits) => Err(format!(
                "the kernel uprobe-multi pid filter fired for {} of 2 threads of the \
                 named process",
                hits.own_threads
            )),
            Err(error) => Err(format!("the uprobe-multi pid filter probe failed: {error}")),
        })
        .clone()
}

/// The classic session's static attach backend, as selected before any
/// object loads (DR-CLASSIC-PID0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionBackend {
    pub backend: AttachBackend,
    /// Why `auto` runs per-offset links (a failed probe), else `None`.
    pub fallback: Option<String>,
}

/// The production functional probe: a mapless no-op program linked as a
/// one-offset uprobe-multi probe at the observer's own anchor (the doctor
/// row's self-link), dropped at once. It never fires a capture program.
pub(crate) fn multi_functional_probe() -> std::result::Result<(), String> {
    require_multi_capable_host()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Verdict of the functional bpf_loop (helper 181) probe that gates counter
/// preparation: the 8192 owner cleanup calls helper 181, first shipped in
/// Linux 5.17. Proven by the verifier's words on a minimal program that
/// calls it, never by the errno alone and never by the kernel version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BpfLoopVerdict {
    /// The probe program loaded: counter bank objects can load here.
    Available,
    /// A control program loaded but the verifier named an unknown helper
    /// 181: this kernel cannot run counter bank objects.
    Unavailable(String),
    /// Neither outcome was proven (no BPF privilege, unexpected errors):
    /// preparation proceeds and the real load reports its own failure.
    Unknown(String),
}

/// Minimal bpf_loop probe: `call 181; exit`, two instructions, never
/// attached. A callback-carrying probe cannot load anywhere: the pseudo-func
/// callback load demands BTF func_info on every kernel, so errno-only
/// classification would refuse counter modes everywhere. The bare call is
/// instead classified by the verifier's own words (see
/// [`classify_bpf_loop_probe_with_log`]): kernels that know the helper name
/// `bpf_loop#181` before rejecting the uninitialized registers, kernels
/// without it report `invalid func unknown#181`.
static BPF_LOOP_PROBE_INSNS: [u8; 16] = [
    0x85, 0x00, 0x00, 0x00, 0xb5, 0x00, 0x00, 0x00, // call 181 (bpf_loop)
    0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // exit
];

/// Control load: `r0 = 0; exit`, the same two-instruction shape as the
/// multi scratch control. Plain kprobe type with no attach type, so it
/// loads on every kernel back to the 5.15 floor when BPF privilege holds
/// (the multi scratch's attach type 48 is itself rejected there).
static BPF_LOOP_CONTROL_INSNS: [u8; 16] = [
    0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
];

/// Kernel-visible probe names (bpftool inventory). Underscores, not dashes:
/// the kernel rejects `-` in object names with a logless EINVAL.
const BPF_LOOP_PROBE_NAME: &str = "p11scope_bpf181";
const BPF_LOOP_CONTROL_NAME: &str = "p11scope_bpfctl";

/// `BPF_PROG_LOAD` attr, the same 152-byte shape as the multi scratch
/// loader (field offsets verified against `linux/bpf.h` there). Duplicated
/// rather than shared: that loader is multi-typed and cannot serve as the
/// 5.15-floor control.
#[repr(C)]
struct BpfLoopProgAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
    attach_prog_fd: u32,
    core_relo_cnt: u32,
    fd_array: u64,
    core_relos: u64,
    core_relo_rec_size: u32,
    log_true_size: u32,
    prog_token_fd: i32,
    fd_array_cnt: u32,
}

// UAPI layout, checked at compile time in every profile: a drift must fail
// the build that loads BPF, not only a debug run.
const _: () = assert!(size_of::<BpfLoopProgAttr>() == 152);
const _: () = assert!(std::mem::offset_of!(BpfLoopProgAttr, prog_name) == 48);
const _: () = assert!(std::mem::offset_of!(BpfLoopProgAttr, expected_attach_type) == 68);
const _: () = assert!(std::mem::offset_of!(BpfLoopProgAttr, prog_btf_fd) == 72);
const _: () = assert!(BPF_LOOP_PROBE_INSNS.len().is_multiple_of(8));
const _: () = assert!(BPF_LOOP_CONTROL_INSNS.len().is_multiple_of(8));
const _: () = assert!(BPF_LOOP_PROBE_NAME.len() < 16);
const _: () = assert!(BPF_LOOP_CONTROL_NAME.len() < 16);

/// Load one logless probe program (plain kprobe type, never attached): the
/// fd drops at the caller, unloading it. Serves the control load, whose
/// verdict needs no verifier words; the helper-identity probe loads through
/// [`bpf_loop_prog_load_with_log`].
fn bpf_loop_prog_load(insns: &[u8], name: &str) -> io::Result<OwnedFd> {
    let mut attr: BpfLoopProgAttr = unsafe { std::mem::zeroed() };
    attr.prog_type = BPF_PROG_TYPE_KPROBE;
    attr.insn_cnt = (insns.len() / 8) as u32;
    attr.insns = insns.as_ptr() as u64;
    attr.license = c"GPL".as_ptr() as u64;
    let bytes = name.as_bytes();
    attr.prog_name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: raw bpf() with a caller-sized attr; exactly what libbpf does.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD as libc::c_long,
            std::ptr::addr_of_mut!(attr).cast::<libc::c_void>(),
            size_of::<BpfLoopProgAttr>(),
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: bpf() returned a fresh owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
    }
}

/// Helper-identity probe load: the same kprobe-type, never-attached load as
/// [`bpf_loop_prog_load`], but with `log_level = 1` and a bounded local
/// 4096-byte verifier log so the classifier reads the kernel's own words.
/// The fd drops at the caller, unloading the program; the log is cut at the
/// first NUL and never printed to the user.
fn bpf_loop_prog_load_with_log(insns: &[u8], name: &str) -> (io::Result<OwnedFd>, String) {
    let mut log = [0u8; 4096];
    let mut attr: BpfLoopProgAttr = unsafe { std::mem::zeroed() };
    attr.prog_type = BPF_PROG_TYPE_KPROBE;
    attr.insn_cnt = (insns.len() / 8) as u32;
    attr.insns = insns.as_ptr() as u64;
    attr.license = c"GPL".as_ptr() as u64;
    attr.log_level = 1;
    attr.log_size = log.len() as u32;
    attr.log_buf = log.as_mut_ptr() as u64;
    let bytes = name.as_bytes();
    attr.prog_name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: raw bpf() with a caller-sized attr; exactly what libbpf does.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD as libc::c_long,
            std::ptr::addr_of_mut!(attr).cast::<libc::c_void>(),
            size_of::<BpfLoopProgAttr>(),
        )
    };
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    let text = String::from_utf8_lossy(&log[..end]).into_owned();
    if ret < 0 {
        (Err(io::Error::last_os_error()), text)
    } else {
        // SAFETY: bpf() returned a fresh owned fd.
        (Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) }), text)
    }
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

/// Pure helper-identity verdict over the control result, the probe result
/// and the probe's verifier log, so the word rules are unit-testable: a
/// loaded probe proves availability outright; `invalid func` in the log
/// proves absence, but only when the control loaded (otherwise privilege or
/// the environment, not the kernel, refused); a log that names `bpf_loop#181`
/// with none of the `unknown func`, `cannot use helper` or `not allowed`
/// refusal wordings treats the helper as usable even though the bare call
/// itself is rejected (the name comes from the kernel's static helper
/// table, printed before the program-type check, so a refusal wording in
/// the same log means this program type cannot use the helper and defers
/// instead); anything else (empty or truncated log, failed control,
/// unrecognized words) defers to the real load instead of claiming absence.
/// Verdict details stay finite sentences (errno allowed); the raw log is
/// never surfaced.
pub(crate) fn classify_bpf_loop_probe_with_log(
    control: &io::Result<()>,
    probe: &io::Result<()>,
    log: &str,
) -> BpfLoopVerdict {
    if probe.is_ok() {
        return BpfLoopVerdict::Available;
    }
    let probe_error = probe.as_ref().unwrap_err();
    if log.contains("invalid func") {
        if control.is_ok() {
            return BpfLoopVerdict::Unavailable(format!(
                "the kernel loads BPF programs but rejects the bpf_loop (helper 181) \
                 probe ({probe_error}); counter bank objects need Linux 5.17+"
            ));
        }
        let control_error = control.as_ref().unwrap_err();
        return BpfLoopVerdict::Unknown(format!(
            "bpf_loop (helper 181) support is unproven (control load: {control_error}; \
             probe load: {probe_error})"
        ));
    }
    if log.contains("bpf_loop#181")
        && !log.contains("unknown func")
        && !log.contains("cannot use helper")
        && !log.contains("not allowed")
    {
        return BpfLoopVerdict::Available;
    }
    match control {
        Ok(()) => BpfLoopVerdict::Unknown(format!(
            "the bpf_loop (helper 181) probe failed unexpectedly ({probe_error}) \
             while the control load succeeded"
        )),
        Err(control_error) => BpfLoopVerdict::Unknown(format!(
            "bpf_loop (helper 181) support is unproven (control load: {control_error}; \
             probe load: {probe_error})"
        )),
    }
}

/// Functional bpf_loop (helper 181) probe: a control no-op load plus the
/// helper-identity `call 181` load with its verifier log. Neither program
/// is ever attached; both fds drop before return, unloading them. Helper
/// presence is read from the verifier's own words, never from the errno
/// alone and never from the kernel version.
pub(crate) fn kernel_bpf_loop_probe() -> BpfLoopVerdict {
    let control = bpf_loop_prog_load(&BPF_LOOP_CONTROL_INSNS, BPF_LOOP_CONTROL_NAME).map(|_| ());
    let (probe, log) = bpf_loop_prog_load_with_log(&BPF_LOOP_PROBE_INSNS, BPF_LOOP_PROBE_NAME);
    classify_bpf_loop_probe_with_log(&control, &probe.map(|_| ()), &log)
}

/// First backend attempted for a classic session, decided by functional
/// probes, never by the kernel version (owner directive "kernel tiers").
/// Public live callers establish required host eligibility before this
/// separate scoped backend decision, including for explicit Singles.
///
/// - `singles`: per-offset links, never probed.
/// - PID scope (`pid_scope`): uprobe-multi only where `pid_probe` proves
///   the kernel pid filter covers every thread of the named process and
///   no other process (`kernel_multi_pid_filter`); the links then name the
///   target, so no other process mapping the provider carries a
///   breakpoint, and the in-BPF PID guard stays as a second check. Where
///   it is not proven, `auto` runs per-offset links bound to the target
///   with the probe's reason, and forced `multi` is refused: a PID-scoped
///   uprobe-multi link never names pid 0.
/// - Cgroup and system scope: links name pid 0 and the in-BPF scope gate
///   decides. `auto` takes uprobe-multi where `multi_probe` links one,
///   else per-offset links with its reason; forced `multi` attempts
///   regardless.
///
/// An auto uprobe-multi session that the kernel still refuses is rebuilt
/// on per-offset links at session granularity (see [`Session::start`]).
pub(crate) fn select_session_backend(
    selection: BackendSelection,
    pid_scope: bool,
    multi_probe: impl FnOnce() -> std::result::Result<(), String>,
    pid_probe: impl FnOnce() -> std::result::Result<(), String>,
) -> Result<SessionBackend> {
    let chosen = |backend, fallback| SessionBackend { backend, fallback };
    Ok(match (selection, pid_scope) {
        (BackendSelection::Singles, _) => chosen(AttachBackend::Singles, None),
        (BackendSelection::Multi, false) => chosen(AttachBackend::Multi, None),
        (BackendSelection::Multi, true) => {
            pid_probe().map_err(|reason| {
                anyhow!(
                    "--attach-backend multi under --pid needs a proven kernel uprobe-multi pid \
                     filter (links never name pid 0): {reason}"
                )
            })?;
            chosen(AttachBackend::Multi, None)
        }
        (BackendSelection::Auto, true) => match pid_probe() {
            Ok(()) => chosen(AttachBackend::Multi, None),
            Err(reason) => chosen(
                AttachBackend::Singles,
                Some(format!(
                    "uprobe-multi under --pid needs a proven kernel pid filter: {reason}"
                )),
            ),
        },
        (BackendSelection::Auto, false) => match multi_probe() {
            Ok(()) => chosen(AttachBackend::Multi, None),
            Err(reason) => chosen(
                AttachBackend::Singles,
                Some(format!(
                    "the uprobe-multi functional probe failed: {reason}"
                )),
            ),
        },
    })
}

/// The static endpoint twins (every program `static_probe_side` routes)
/// load with `expected_attach_type=48` under multi so one program can own
/// the group's return/entry links, and the template-second continuation loads
/// with its caller's attach type (multi under multi, plain under singles):
/// it is the tail-call target the pair installs into PAIR_CALLS, and since
/// CVE-2025-40123 a program array accepts only programs with its owner's
/// expected attach type. The continuation is never attached
/// (`static_probe_side` stays `None` for it). Dynamic probes load multi
/// when `dynamic_multi` says their attach goes through links, and the
/// interface worker follows them (shared TAIL_CALLS); everything else
/// (diagnostic, lifecycle) loads plain under both backends.
pub(crate) fn loads_with_multi_flag(
    backend: AttachBackend,
    program: &str,
    dynamic_multi: bool,
) -> bool {
    backend == AttachBackend::Multi
        && (static_probe_side(program).is_some()
            || program == MULTI_LOADED_TAIL_TARGET
            || (dynamic_multi && uses_dynamic_load_flag(program)))
}

/// Programs that load with the dynamic flag: the seven live-discovery
/// hooks plus the interface worker they tail-call. The worker is never
/// attached, but it shares TAIL_CALLS with the hooks, and since
/// CVE-2025-40123 every program referencing one array must load with one
/// expected attach type — so the worker follows the hooks' flag. No other
/// program references TAIL_CALLS (the static endpoints use STACK_GUARD,
/// lifecycle programs use no array).
fn uses_dynamic_load_flag(program: &str) -> bool {
    matches!(
        program,
        "dl_debug_state"
            | "function_list_entry"
            | "function_list_return"
            | "interface_list_entry"
            | "interface_list_return"
            | "interface_entry"
            | "interface_return"
            | "interface_list_worker"
    )
}

/// Dynamic (loader/export) probes attach through uprobe-multi links only
/// where the session backend is multi AND the kernel pid filter is proven:
/// dynamic probes filter by target pid, and the 6.9.x thread bug would
/// silently miss sibling threads. Everywhere else they stay on per-probe
/// perf attach (which paranoid 3+ gates). Pure over the probe verdict so
/// tests script it; preparation passes the live probe.
fn dynamic_multi_links(backend: AttachBackend, pid_filter_proven: bool) -> bool {
    backend == AttachBackend::Multi && pid_filter_proven
}

/// The one tail-call target that loads for uprobe-multi: never attached, only
/// installed into PAIR_CALLS.
const MULTI_LOADED_TAIL_TARGET: &str = "p11_entry_template_second";

fn process_creation_capture_enabled(scope: &Scope, policy: CapturePolicy) -> bool {
    let _ = (scope, policy);
    true
}

pub(crate) struct OwnedPauseGeneration {
    tgid: u32,
    generation: NonZeroU64,
}

impl OwnedPauseGeneration {
    #[allow(dead_code)] // Task 8 invokes the reviewed owned-run Engine route.
    pub(crate) fn from_owned_child(child: &OwnedChild) -> Self {
        Self {
            tgid: child.pid(),
            generation: child.generation(),
        }
    }
}

fn pause_key_for(
    scope: &Scope,
    capability: Option<&OwnedPauseGeneration>,
) -> Result<Option<PauseKey>> {
    match (scope, capability) {
        (_, None) => Ok(None),
        (Scope::Pid(pid), Some(capability)) if *pid == capability.tgid => Ok(Some(PauseKey {
            tgid: capability.tgid,
            pad: 0,
            generation_token: capability.generation.get(),
        })),
        (Scope::Pid(pid), Some(capability)) => bail!(
            "owned pause generation PID {} does not match selected PID {pid}",
            capability.tgid
        ),
        (Scope::Cgroup { .. }, Some(capability)) => {
            // A run-tree session binds its owned generation to the
            // run cgroup: the key names the owned child, proven by
            // live membership through the retained descriptor.
            crate::scope::scope_names_child(scope, capability.tgid)?;
            Ok(Some(PauseKey {
                tgid: capability.tgid,
                pad: 0,
                generation_token: capability.generation.get(),
            }))
        }
        (Scope::System, Some(_)) => {
            bail!("owned pause generation requires PID or run-cgroup scope")
        }
    }
}

/// Issued only after the original-pidfd seed, readback and all map freezes.
/// Sharing this exact object proves which original owner was seeded; descriptor
/// and PID numbers are not used to manufacture or compare acknowledgements.
pub(crate) struct RootSeed {
    pin: std::sync::Arc<crate::process::PidPin>,
    domain: events::EventsDomain,
}
impl RootSeed {
    pub(crate) fn acknowledges(&self, child: &OwnedChild) -> bool {
        std::sync::Arc::ptr_eq(&self.pin, &child.seed_pin())
    }
    pub(crate) fn domain(&self) -> &events::EventsDomain {
        &self.domain
    }
    #[cfg(test)]
    pub(crate) fn test_acknowledgement(child: &OwnedChild, domain: events::EventsDomain) -> Self {
        Self {
            pin: child.seed_pin(),
            domain,
        }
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
    /// Approved mechanism ids the `MECH_SHAPE` publication could not fit
    /// (ruling JK-22a): the official-first subset published instead of
    /// refusing the session, and this count gapped them. Zero unless the
    /// approval union exceeded the map.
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

/// Move-only terminal work, stored inside its original Session. Submission is
/// not settlement; only the joined worker receipt can reach Complete.
#[derive(Default)]
enum OwnedProducerDetach {
    #[default]
    NotStarted,
    Pending {
        worker: CleanupWorker,
        started: std::time::Instant,
        had_work: bool,
        progress: cleanup_worker::DetachPollPrinter,
    },
    Unproved,
    Complete,
}

/// Non-consuming reap progress: `Pending` keeps the SAME worker thread
/// and every original lease in place; only a joined receipt reaches
/// `Complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProducerDetachProgress {
    Pending,
    Complete,
}

impl OwnedProducerDetach {
    fn started(&self) -> bool {
        !matches!(self, Self::NotStarted)
    }

    /// Snapshot-only readiness. Attempted is not settled: only returned
    /// closes count, and this never moves a worker. Production reaps
    /// through `poll`; only tests still snapshot readiness.
    #[cfg(test)]
    fn ready_to_finish(&self) -> bool {
        match self {
            Self::Pending { worker, .. } => {
                let progress = worker.progress();
                !worker.running()
                    || progress
                        .released
                        .checked_add(progress.uncertain)
                        .is_some_and(|settled| settled >= progress.total)
            }
            Self::Complete => true,
            Self::NotStarted | Self::Unproved => false,
        }
    }

    fn drive(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        let prior = std::mem::replace(self, Self::Unproved);
        let Self::Pending {
            worker,
            started,
            had_work,
            ..
        } = prior
        else {
            if matches!(prior, Self::Complete) {
                *self = Self::Complete;
                return finish_producer_detach(detached, failures, Ok(()));
            }
            *detached = false;
            bail!("producer detach has no unsettled owned job; completion remains unproven");
        };
        // Empty workers still join honestly, without adding an empty-cleanup
        // notice to captures which owned no native producers.
        let mut quiet = std::io::sink();
        let output: &mut dyn std::io::Write = if had_work { out } else { &mut quiet };
        let exit = cleanup_worker::drive_cleanup_with_progress(
            worker,
            second_signal,
            output,
            std::time::Duration::from_secs(1),
            crate::run::capture_diagnostics_on(),
        );
        *wall_ms = record_detach_wall_ms(*wall_ms, had_work, detach_wall_ms_since(started));
        let complete =
            matches!(&exit, cleanup_worker::CleanupExit::Completed(receipt) if receipt.completed);
        let result = match cleanup_worker::settle_cleanup_exit(exit) {
            Ok(joined_failures) => {
                failures.extend(joined_failures);
                if !complete && failures.is_empty() {
                    failures
                        .push("joined producer cleanup did not prove complete settlement".into());
                }
                Ok(())
            }
            Err(interrupted) => Err(interrupted.into()),
        };
        let result = finish_producer_detach(detached, failures, result);
        if result.is_ok() {
            *self = Self::Complete;
        }
        result
    }

    /// Non-consuming reap: while the worker thread is still closing,
    /// `try_join` reports pending and the SAME worker stays in place
    /// with every original lease. Only a joined receipt settles, through
    /// the same `settle_cleanup_exit` + `finish_producer_detach` path as
    /// `drive`. Pending polls print the one-shot estimate and the ~1/s
    /// progress line through `out`, same text as the blocking `drive`,
    /// unless the diagnostics switch gates them.
    fn poll(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        out: &mut dyn std::io::Write,
    ) -> Result<ProducerDetachProgress> {
        self.poll_with_progress(
            failures,
            detached,
            wall_ms,
            out,
            crate::run::capture_diagnostics_on(),
        )
    }

    /// [`poll`](Self::poll) with an explicit progress switch, so tests
    /// pin the verbose and the default path without touching the
    /// process-global verbosity. Production reads the switch from the
    /// diagnostics gate.
    fn poll_with_progress(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        out: &mut dyn std::io::Write,
        show_progress: bool,
    ) -> Result<ProducerDetachProgress> {
        let Self::Pending {
            worker,
            started,
            had_work,
            progress,
        } = self
        else {
            if matches!(self, Self::Complete) {
                finish_producer_detach(detached, failures, Ok(()))?;
                return Ok(ProducerDetachProgress::Complete);
            }
            if matches!(self, Self::NotStarted) {
                bail!("owned producer detach not begun");
            }
            *detached = false;
            bail!("producer detach has no unsettled owned job; completion remains unproven")
        };
        let started = *started;
        let had_work = *had_work;
        let Some(receipt) = worker.try_join() else {
            progress.poll_pending(worker, had_work, out, show_progress);
            return Ok(ProducerDetachProgress::Pending);
        };
        *wall_ms = record_detach_wall_ms(*wall_ms, had_work, detach_wall_ms_since(started));
        let complete = receipt.completed;
        let result = match cleanup_worker::settle_cleanup_exit(
            cleanup_worker::CleanupExit::Completed(receipt),
        ) {
            Ok(joined_failures) => {
                failures.extend(joined_failures);
                if !complete && failures.is_empty() {
                    failures
                        .push("joined producer cleanup did not prove complete settlement".into());
                }
                Ok(())
            }
            Err(interrupted) => Err(interrupted.into()),
        };
        let result = finish_producer_detach(detached, failures, result);
        if result.is_ok() {
            *self = Self::Complete;
        } else {
            *self = Self::Unproved;
        }
        result?;
        Ok(ProducerDetachProgress::Complete)
    }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalProducerFamily {
    Registered,
    InstanceHooks,
}

/// The terminal submission boundary over the Session's original owner
/// registries. Tests replace native take I/O while using its actual worker.
fn submit_terminal_ownership(
    worker: &CleanupWorker,
    leases: cleanup_worker::FileLeases,
    mut take: impl FnMut(TerminalProducerFamily) -> Vec<Result<(OwnedLink, ProducerProgram)>>,
) -> Vec<String> {
    let mut owned = Vec::new();
    let mut failures = Vec::new();
    for family in [
        TerminalProducerFamily::Registered,
        TerminalProducerFamily::InstanceHooks,
    ] {
        for outcome in take(family) {
            match outcome {
                Ok(link) => owned.push(link),
                Err(error) => failures.push(format!("{error:#}")),
            }
        }
    }
    worker.note_transfer_failed(failures.len());
    worker.submit(owned, leases, DetachOrder);
    failures
}

/// The live-attach identity gate: every pinned object must still match
/// its pin right now (held-fd `fstat`). Shared by the session preflight
/// and the engine's scripted test session, so engine seams judge the same
/// gate production applies.
pub(crate) fn preflight_pinned_identity(objects: &PinnedObjects) -> Result<()> {
    if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
        bail!("a pinned provider object changed before live attachment");
    }
    Ok(())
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

/// What one detach failure quarantines (ruling JK-22a): only the failed
/// link's own attach unit refuses future attachment, with its reason;
/// unrelated targets keep admitting. Unattributed failures (terminal
/// transfer, worker drive, diagnostic/raw/btf links) quarantine globally
/// and keep the previous session-wide refusal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DetachQuarantine {
    /// A static slot whose detach failed; refuses only that slot index.
    Slot(u32),
    /// A dynamic hook whose detach failed; refuses only that identity.
    /// The key omits program/ABI by design, so entry/return (and a loader
    /// hook with an identical tuple) share it; over-refusal only,
    /// fail-closed, never a double attach.
    Dynamic {
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    },
    /// An unattributed failure; refuses every future attachment.
    Global,
}

impl DetachQuarantine {
    /// The attach units one detached link quarantines when its detach
    /// fails. Static links quarantine their slots; dynamic links their
    /// hook identity; links with neither quarantine globally.
    fn of_link(link: &RegisteredLink) -> Vec<DetachQuarantine> {
        match link {
            RegisteredLink::UProbe { slot, .. } => vec![DetachQuarantine::Slot(*slot)],
            RegisteredLink::MultiUProbe { slots, .. } => slots
                .iter()
                .map(|slot| DetachQuarantine::Slot(*slot))
                .collect(),
            RegisteredLink::DynamicUProbe {
                context,
                object,
                file_offset,
                cookie,
                ..
            } => vec![DetachQuarantine::Dynamic {
                context: context.get(),
                object: *object,
                file_offset: *file_offset,
                cookie: *cookie,
            }],
            RegisteredLink::RawTracePoint { .. }
            | RegisteredLink::BtfTracePoint { .. }
            | RegisteredLink::DiagnosticUProbe { .. } => vec![DetachQuarantine::Global],
        }
    }
}

/// What one attach entry point proposes to add, for quarantine admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProposedAttachment {
    /// No addition (idempotent no-op); always admitted.
    None,
    /// Static slot indices (preflight, attach).
    Slots(Vec<u32>),
    /// One dynamic hook identity (loader, export).
    Dynamic {
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    },
    /// A diagnostic probe.
    Diagnostic,
}

/// Per-target admission over the detach quarantine: a proposal is refused
/// only when it touches a quarantined unit, naming the unit and the
/// recorded detach reason; unrelated targets are admitted. A global
/// quarantine refuses every addition, as before.
pub(crate) fn attachment_admission_for(
    quarantine: &BTreeSet<DetachQuarantine>,
    reasons: &BTreeMap<DetachQuarantine, String>,
    proposed: &ProposedAttachment,
) -> Result<()> {
    if matches!(proposed, ProposedAttachment::None) {
        return Ok(());
    }
    if quarantine.contains(&DetachQuarantine::Global) {
        bail!(
            "new producer attachment is refused after a detach bookkeeping failure; start a new session"
        );
    }
    let reason_of = |key: &DetachQuarantine| {
        reasons
            .get(key)
            .map(|reason| crate::render::escape_controls(reason).into_owned())
            .unwrap_or_else(|| "unknown detach failure".to_string())
    };
    match proposed {
        ProposedAttachment::None => Ok(()),
        ProposedAttachment::Slots(proposed) => {
            let hit: Vec<u32> = proposed
                .iter()
                .copied()
                .filter(|slot| quarantine.contains(&DetachQuarantine::Slot(*slot)))
                .collect();
            if let Some(first) = hit.first() {
                let slots = hit
                    .iter()
                    .map(|slot| format!("slot {slot}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!(
                    "attachment refused: {slots} quarantined after detach failure: {}",
                    reason_of(&DetachQuarantine::Slot(*first))
                );
            }
            Ok(())
        }
        ProposedAttachment::Dynamic {
            context,
            object,
            file_offset,
            cookie,
        } => {
            let key = DetachQuarantine::Dynamic {
                context: *context,
                object: *object,
                file_offset: *file_offset,
                cookie: *cookie,
            };
            if quarantine.contains(&key) {
                bail!(
                    "attachment refused: dynamic hook (context {context}, object {}, \
                     offset {file_offset:#x}, cookie {cookie:#x}) quarantined after detach \
                     failure: {}",
                    object.0,
                    reason_of(&key)
                );
            }
            Ok(())
        }
        ProposedAttachment::Diagnostic => Ok(()),
    }
}

/// Quarantines attach units under one reason into owned collections (first
/// reason per unit wins). Shared by the record path and the unattributed
/// worker path; production `Session::quarantine_units` delegates here.
fn quarantine_units_into(
    quarantine: &mut BTreeSet<DetachQuarantine>,
    reasons: &mut BTreeMap<DetachQuarantine, String>,
    keys: Vec<DetachQuarantine>,
    reason: &str,
) {
    for key in keys {
        reasons
            .entry(key.clone())
            .or_insert_with(|| reason.to_string());
        quarantine.insert(key);
    }
}

/// Records one detach failure into owned quarantine collections: the message
/// plus the quarantined units. Production `Session::record_detach_failure`
/// delegates here; tests call this directly (no Session/BPF needed).
fn record_detach_quarantine(
    quarantine: &mut BTreeSet<DetachQuarantine>,
    reasons: &mut BTreeMap<DetachQuarantine, String>,
    failures: &mut Vec<String>,
    keys: Vec<DetachQuarantine>,
    message: String,
) {
    quarantine_units_into(quarantine, reasons, keys, &message);
    failures.push(message);
}

/// Partitions proposed slot indices by quarantine: quarantined indices are
/// returned separately for per-slot failure records while unrelated targets
/// proceed; a global quarantine refuses the whole batch, as before.
fn partition_slots(
    quarantine: &BTreeSet<DetachQuarantine>,
    reasons: &BTreeMap<DetachQuarantine, String>,
    proposed: &[u32],
) -> Result<(Vec<u32>, Vec<u32>)> {
    if proposed.is_empty() {
        attachment_admission_for(quarantine, reasons, &ProposedAttachment::None)?;
        return Ok((Vec::new(), Vec::new()));
    }
    if quarantine.contains(&DetachQuarantine::Global) {
        // Whole-batch, as before: reuse the exact global refusal.
        return attachment_admission_for(
            quarantine,
            reasons,
            &ProposedAttachment::Slots(proposed.to_vec()),
        )
        .map(|()| (Vec::new(), Vec::new()));
    }
    let mut admitted = Vec::new();
    let mut quarantined = Vec::new();
    for slot in proposed {
        if quarantine.contains(&DetachQuarantine::Slot(*slot)) {
            quarantined.push(*slot);
        } else {
            admitted.push(*slot);
        }
    }
    Ok((admitted, quarantined))
}

/// Whether the quarantine stops all future attachment: only a global
/// quarantine does (unattributed failures keep the session-wide refusal);
/// per-target Slot/Dynamic quarantines admit unrelated targets.
fn is_quarantine_stopped(quarantine: &BTreeSet<DetachQuarantine>) -> bool {
    quarantine.contains(&DetachQuarantine::Global)
}

/// Refuse fresh attachment once the Session is stopping or detached: a
/// post-terminal link would silently extend capture past the joined
/// detach a saved completion attests. Refusal (never silent invalidation)
/// is the codebase semantic — static attach inlines the same check, the
/// group rebuild re-checks it after its baseline read, and a new Session
/// is the recovery. Every path that adds a link past static attach
/// funnels through here before touching BPF; idempotent no-ops
/// (already-attached dedup) still succeed.
fn stopped_attachment_admission(mutation_stopped: bool, path: &str) -> Result<()> {
    if mutation_stopped {
        bail!("{path} attachment refused while Session is stopping or detached");
    }
    Ok(())
}

fn static_attachment_baseline_with<S>(
    state: &mut S,
    acquire: impl FnOnce(&mut S) -> Option<pid_continuity::AttachBaseline>,
    mutation_stopped: impl FnOnce(&S) -> bool,
) -> Result<Option<pid_continuity::AttachBaseline>> {
    let baseline = acquire(state);
    // The fresh read may have latched terminal poison after the caller's
    // earlier admission. Healthy unavailable proof still permits cold/global
    // attachment; explicit stop, terminal or detach state never does.
    if mutation_stopped(state) {
        bail!("static attachment refused while Session is stopping or detached");
    }
    Ok(baseline)
}

fn refused_group_rebuild(
    members: impl IntoIterator<Item = u32>,
    rebuilt_groups: u64,
    reason: &str,
) -> DetachOutcome {
    DetachOutcome {
        pending: None,
        recompleted: Vec::new(),
        rebuild_failures: members
            .into_iter()
            .map(|member| {
                (
                    member,
                    format!("slot {member} was not reattached: {reason}"),
                )
            })
            .collect(),
        rebuilt_groups,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttachPreflight {
    pub(crate) lifecycle: bool,
    pub(crate) scope: bool,
}

fn attach_lifecycle_with<S, T>(
    state: &mut S,
    mut attach: impl FnMut(&mut S, &'static str) -> Result<T>,
    mut detach: impl FnMut(&mut S, &'static str, T) -> Result<()>,
) -> Result<Vec<T>> {
    let mut links = Vec::new();
    for program in ["sched_process_exec", "sched_process_exit", "task_newtask"] {
        match attach(state, program) {
            Ok(link) => links.push((program, link)),
            Err(error) => {
                let mut rollback_errors = Vec::new();
                for (attached_program, link) in links.into_iter().rev() {
                    if let Err(rollback) = detach(state, attached_program, link) {
                        rollback_errors
                            .push(format!("rolling back {attached_program}: {rollback:#}"));
                    }
                }
                let error = error.context(format!("attaching required {program}"));
                return if rollback_errors.is_empty() {
                    Err(error)
                } else {
                    Err(error.context(format!(
                        "lifecycle rollback failures: {}",
                        rollback_errors.join("; ")
                    )))
                };
            }
        }
    }
    Ok(links.into_iter().map(|(_, link)| link).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProducerProgram {
    UProbe(&'static str),
    RawTracePoint(&'static str),
    BtfTracePoint(&'static str),
    InstanceHook(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ProbeSide {
    Return,
    Entry,
}

pub(crate) type StaticEndpoint = (u32, ProbeSide);

/// Strided form of the static-side membership test for one slot. Every
/// step costs at least one unit: a link skipped (not a wanted static
/// side, or no members left) costs one, and a wanted link costs one
/// per member slot compared. The walk stops early once both sides are
/// found, so a complete walk agrees with [`current_static_sides_from`].
fn static_sides_stride_from(
    links: &[RegisteredLink],
    slot: u32,
    walk: &mut crate::semantic_capture::SidesWalk,
    units: usize,
) -> crate::semantic_capture::SidesStep {
    use crate::semantic_capture::SidesStep;
    let mut left = units;
    loop {
        if walk.entry && walk.ret {
            return SidesStep::Found;
        }
        let Some(link) = links.get(walk.link) else {
            return SidesStep::Missing;
        };
        if left == 0 {
            return SidesStep::More;
        }
        let side = match link.producer() {
            ProducerProgram::UProbe(program) => static_probe_side(program),
            _ => None,
        };
        let wanted = match side {
            Some(ProbeSide::Entry) => !walk.entry,
            Some(ProbeSide::Return) => !walk.ret,
            None => false,
        };
        let members = link.slots();
        if !wanted || walk.offset >= members.len() {
            left -= 1;
            walk.link += 1;
            walk.offset = 0;
            continue;
        }
        let take = left.min(members.len() - walk.offset);
        let found = members[walk.offset..walk.offset + take].contains(&slot);
        left -= take;
        walk.offset += take;
        if found {
            match side {
                Some(ProbeSide::Entry) => walk.entry = true,
                Some(ProbeSide::Return) => walk.ret = true,
                None => {}
            }
        }
        if found || walk.offset >= members.len() {
            walk.link += 1;
            walk.offset = 0;
        }
    }
}

fn current_static_sides_from(links: &[RegisteredLink]) -> BTreeSet<StaticEndpoint> {
    links
        .iter()
        .flat_map(|link| {
            let side = match link.producer() {
                ProducerProgram::UProbe(program) => static_probe_side(program),
                _ => None,
            };
            link.slots()
                .iter()
                .filter_map(move |slot| side.map(|side| (*slot, side)))
        })
        .collect()
}

/// How one individually attached (dynamic loader/export, diagnostic)
/// hook is linked: a perf `uprobe` in aya's link table, or a raw
/// uprobe-multi link fd outside it. The program, hook identity and
/// registry handling are identical; only the link lifetime differs (aya
/// detach vs drop).
enum IndividualLinkId {
    Perf(UProbeLinkId),
    Multi(OwnedFd),
}

/// The Session's link registry with a revision that moves on every
/// mutable borrow. A resumable reader (the cadence receipt proof) keeps
/// its walk position only while the revision it started under still
/// holds; shared reads leave it alone. Any `&mut` access counts as a
/// change, so a borrow that only looked still restarts the reader
/// (conservative, never stale).
struct RevisedLinks {
    links: Vec<RegisteredLink>,
    revision: u64,
}
impl RevisedLinks {
    fn new() -> Self {
        Self {
            links: Vec::new(),
            revision: 0,
        }
    }
}
impl std::ops::Deref for RevisedLinks {
    type Target = Vec<RegisteredLink>;
    fn deref(&self) -> &Self::Target {
        &self.links
    }
}
impl std::ops::DerefMut for RevisedLinks {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.revision = self.revision.wrapping_add(1);
        &mut self.links
    }
}

/// One link whose lifetime this session owns. Static, loader/export, and
/// lifecycle links all remain in this one registry.
enum RegisteredLink {
    UProbe {
        program: &'static str,
        slot: u32,
        id: UProbeLinkId,
        registration: Option<pid_continuity::RegistrationId>,
    },
    /// One attached multi group side outside Aya's link table: the
    /// program, its member slots, and the live link fds (one per bisect
    /// leaf). Detach is drop: closing the fds detaches the links.
    MultiUProbe {
        program: &'static str,
        slots: Vec<u32>,
        fds: Vec<OwnedFd>,
        registration: Option<pid_continuity::RegistrationId>,
    },
    RawTracePoint {
        program: &'static str,
        id: RawTracePointLinkId,
    },
    BtfTracePoint {
        program: &'static str,
        id: BtfTracePointLinkId,
    },
    DiagnosticUProbe {
        program: &'static str,
        id: IndividualLinkId,
    },
    DynamicUProbe {
        program: &'static str,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        abi: Option<HookAbi>,
        id: IndividualLinkId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DynamicExportIdentity {
    pub(crate) object: PinnedObjectId,
    pub(crate) file_offset: u64,
    pub(crate) cookie: u64,
    pub(crate) abi: HookAbi,
}

fn dynamic_export_snapshot_with<T>(
    links: &[T],
    context: LoaderContextId,
    mut identity: impl FnMut(&T) -> (LoaderContextId, Option<DynamicExportIdentity>),
) -> Vec<DynamicExportIdentity> {
    let mut snapshot = Vec::new();
    for link in links {
        let (linked_context, export) = identity(link);
        if linked_context != context {
            continue;
        }
        if let Some(export) = export
            && !snapshot.contains(&export)
        {
            snapshot.push(export);
        }
    }
    snapshot
}

impl RegisteredLink {
    fn producer(&self) -> ProducerProgram {
        match self {
            Self::UProbe { program, .. }
            | Self::MultiUProbe { program, .. }
            | Self::DynamicUProbe { program, .. }
            | Self::DiagnosticUProbe { program, .. } => ProducerProgram::UProbe(program),
            Self::RawTracePoint { program, .. } => ProducerProgram::RawTracePoint(program),
            Self::BtfTracePoint { program, .. } => ProducerProgram::BtfTracePoint(program),
        }
    }

    fn slots(&self) -> &[u32] {
        match self {
            Self::UProbe { slot, .. } => std::slice::from_ref(slot),
            Self::MultiUProbe { slots, .. } => slots,
            Self::RawTracePoint { .. }
            | Self::BtfTracePoint { .. }
            | Self::DiagnosticUProbe { .. }
            | Self::DynamicUProbe { .. } => &[],
        }
    }

    fn context(&self) -> Option<LoaderContextId> {
        match self {
            Self::DynamicUProbe { context, .. } => Some(*context),
            Self::UProbe { .. }
            | Self::MultiUProbe { .. }
            | Self::RawTracePoint { .. }
            | Self::BtfTracePoint { .. }
            | Self::DiagnosticUProbe { .. } => None,
        }
    }
}

fn links_cover_slot(links: &[RegisteredLink], slot: u32) -> bool {
    links.iter().any(|link| link.slots().contains(&slot))
}

/// Retired slots whose probes are provably gone: `blocked` folds the
/// Multi-only, native-retirement and group-deferral gates (see
/// [`Session::revival_detached`]); a global detach quarantine clears
/// nothing, and the survivors need no covering link, no retained
/// static target and no per-slot quarantine. A quarantined slot never
/// re-clears: the next admission takes a fresh slot instead of looping
/// a refused re-attach.
fn revival_detached_from(
    links: &[RegisteredLink],
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    quarantine: &BTreeSet<DetachQuarantine>,
    blocked: bool,
    retired: &BTreeSet<usize>,
) -> BTreeSet<u32> {
    if blocked || quarantine.contains(&DetachQuarantine::Global) {
        return BTreeSet::new();
    }
    retired
        .iter()
        .filter_map(|position| {
            let slot = u32::try_from(*position).ok()?;
            if links_cover_slot(links, slot)
                || retained.contains_key(&slot)
                || quarantine.contains(&DetachQuarantine::Slot(slot))
            {
                return None;
            }
            Some(slot)
        })
        .collect()
}

/// Whether any START row names `slot`. Map or iteration failures read
/// as a match: finality needs proof, not absence of evidence.
fn start_rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
    let map = match ebpf.map("START") {
        Some(map) => map,
        None => return true,
    };
    let starts: HashMap<_, p11scope_ebpf_common::StartKey, p11scope_ebpf_common::CallStart> =
        match HashMap::try_from(map) {
            Ok(starts) => starts,
            Err(_) => return true,
        };
    starts.iter().any(|entry| match entry {
        Ok((key, _)) => key.slot == slot,
        Err(_) => true,
    })
}

/// Whether any OBJECT_START row names `slot`. Values are opaque bytes
/// to the scan; failures read as a match, as for START.
fn object_start_rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
    let map = match ebpf.map("OBJECT_START") {
        Some(map) => map,
        None => return true,
    };
    let starts: HashMap<
        _,
        p11scope_ebpf_common::StartKey,
        [u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
    > = match HashMap::try_from(map) {
        Ok(starts) => starts,
        Err(_) => return true,
    };
    starts.iter().any(|entry| match entry {
        Ok((key, _)) => key.slot == slot,
        Err(_) => true,
    })
}

/// The smallest requested slot that shares a multi group link with a
/// slot outside the request, if any. Group links are immutable: a
/// bundle drops only when every member is requested, so a partially
/// covered member triggers the explicit group rebuild while fully
/// covered bundles still detach outright.
fn find_partial_multi_member(links: &[RegisteredLink], slots: &BTreeSet<u32>) -> Option<u32> {
    slots.iter().copied().find(|slot| {
        links.iter().any(|link| {
            matches!(link, RegisteredLink::MultiUProbe { slots: members, .. }
                if members.contains(slot)
                    && members.iter().any(|member| !slots.contains(member)))
        })
    })
}

/// Every slot sharing a multi group link with `requested`, transitively:
/// partially covered bundles pull in their survivors, and bundles
/// overlapping those survivors join too (a return bundle widened by an
/// entry-refused member shares its sibling's entry bundle). Returns `None`
/// when no multi bundle is partially covered, i.e. the plain detach path
/// applies: whole bundles, singles, and unlinked slots.
/// True when every deferred group slot was terminally submitted.
/// The mint proves the deferred set against the submitted set; an empty
/// deferral proves vacuously.
fn deferred_slots_proven(deferred: &BTreeSet<u32>, submitted: &BTreeSet<u32>) -> bool {
    deferred.iter().all(|slot| submitted.contains(slot))
}

fn plan_group_rebuild(
    links: &[RegisteredLink],
    requested: &BTreeSet<u32>,
) -> Option<BTreeSet<u32>> {
    find_partial_multi_member(links, requested)?;
    let mut affected: BTreeSet<u32> = requested.clone();
    loop {
        let mut grown = false;
        for link in links {
            let RegisteredLink::MultiUProbe { slots: members, .. } = link else {
                continue;
            };
            if members.iter().any(|member| affected.contains(member))
                && members.iter().any(|member| !affected.contains(member))
            {
                affected.extend(members.iter().copied());
                grown = true;
            }
        }
        if !grown {
            break;
        }
    }
    Some(affected)
}

/// How many live multi groups one rebuild disturbs: bundles sharing a
/// member are sides of one group (a return bundle widened by refusals
/// still shares its sibling's entry bundle), disjoint bundles are
/// distinct groups. Each disturbed group is one published gap window.
fn affected_group_count(links: &[RegisteredLink], affected: &BTreeSet<u32>) -> u64 {
    let mut components: Vec<BTreeSet<u32>> = Vec::new();
    for link in links {
        let RegisteredLink::MultiUProbe { slots: members, .. } = link else {
            continue;
        };
        if !members.iter().any(|member| affected.contains(member)) {
            continue;
        }
        let mut merged: BTreeSet<u32> = members.iter().copied().collect();
        components.retain(|component| {
            if component.intersection(&merged).next().is_none() {
                true
            } else {
                merged.extend(component.iter().copied());
                false
            }
        });
        components.push(merged);
    }
    components.len() as u64
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CounterSnapshot {
    pub(crate) ring_loss: u64,
    pub(crate) export_state_failures: u64,
    pub(crate) export_bounded_read_failures: u64,
    pub(crate) loader_hits: u64,
    pub(crate) loader_state_read_failures: u64,
    pub(crate) abi_refusals: u64,
}

impl CounterSnapshot {
    pub(crate) fn replace_with(&mut self, next: Self) -> bool {
        let nondecreasing = next.ring_loss >= self.ring_loss
            && next.export_state_failures >= self.export_state_failures
            && next.export_bounded_read_failures >= self.export_bounded_read_failures
            && next.loader_hits >= self.loader_hits
            && next.loader_state_read_failures >= self.loader_state_read_failures
            && next.abi_refusals >= self.abi_refusals;
        if nondecreasing {
            *self = next;
        }
        nondecreasing
    }
}

fn counter_snapshot_with(
    mut read: impl FnMut(u32) -> Result<u64>,
    abi_refusals: u64,
) -> Result<CounterSnapshot> {
    Ok(CounterSnapshot {
        ring_loss: read(DISCOVERY_COUNTER_RING_LOSS)?,
        export_state_failures: read(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES)?,
        export_bounded_read_failures: read(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES)?,
        loader_hits: read(DISCOVERY_COUNTER_LOADER_HITS)?,
        loader_state_read_failures: read(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES)?,
        abi_refusals,
    })
}

/// Per-ring submitted totals from the `PRODUCED` map: the kernel half of
/// the ring cross-check. A separate snapshot from [`CounterSnapshot`],
/// whose failure-evidence cells keep their all-zero-healthy checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProducedSnapshot {
    pub(crate) discovery: u64,
    pub(crate) events: u64,
}

impl ProducedSnapshot {
    pub(crate) fn replace_with(&mut self, next: Self) -> bool {
        let nondecreasing = next.discovery >= self.discovery && next.events >= self.events;
        if nondecreasing {
            *self = next;
        }
        nondecreasing
    }
}

fn produced_snapshot_with(mut read: impl FnMut(u32) -> Result<u64>) -> Result<ProducedSnapshot> {
    Ok(ProducedSnapshot {
        discovery: read(PRODUCED_DISCOVERY)?,
        events: read(PRODUCED_EVENTS)?,
    })
}

/// Detaches each concrete registered link in producer order. A program can
/// own many links (one per static or dynamic slot), so ordering the producers
/// is not enough: every individual link must receive one best-effort attempt.
/// Detach order shared by the test helper below and the production
/// selective-detach loop: entries before returns, lifecycle hooks with
/// the entries, raw tracepoints and instance hooks last.
fn detach_producer_order(producer: &ProducerProgram) -> u8 {
    match producer {
        ProducerProgram::UProbe("p11_entry" | "p11_counter_bank_entry") => 0,
        ProducerProgram::UProbe("p11_entry_ia32") => 1,
        ProducerProgram::UProbe("p11_entry_template") => 2,
        ProducerProgram::UProbe("p11_entry_template_types") => 3,
        ProducerProgram::UProbe("p11_entry_template_pair") => 4,
        ProducerProgram::BtfTracePoint("task_newtask") => 5,
        ProducerProgram::UProbe("p11_return" | "p11_counter_bank_return") => 6,
        ProducerProgram::RawTracePoint(_) => 8,
        ProducerProgram::InstanceHook(_) => 9,
        _ => 7,
    }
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

#[derive(Default)]
struct DynamicAttachEvidence {
    perf: bool,
    multi: bool,
}

impl DynamicAttachEvidence {
    fn record<T, E>(
        &mut self,
        multi: bool,
        result: std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        if result.is_ok() {
            if multi {
                self.multi = true;
            } else {
                self.perf = true;
            }
        }
        result
    }

    fn perf_successful(&self) -> bool {
        self.perf
    }

    fn multi_successful(&self) -> bool {
        self.multi
    }
}

fn record_dynamic_attach_with<S, T, E>(
    state: &mut S,
    evidence: &mut DynamicAttachEvidence,
    multi: bool,
    attach: impl FnOnce(&mut S) -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    evidence.record(multi, attach(state))
}

fn attach_dynamic_export_with<S, T, E>(
    state: &mut S,
    evidence: &mut DynamicAttachEvidence,
    multi: bool,
    mut attach: impl FnMut(&mut S, bool) -> std::result::Result<T, E>,
    mut detach_return: impl FnMut(&mut S, T),
) -> std::result::Result<(T, T), E> {
    let return_id =
        record_dynamic_attach_with(state, evidence, multi, |state| attach(state, true))?;
    match record_dynamic_attach_with(state, evidence, multi, |state| attach(state, false)) {
        Ok(entry_id) => Ok((entry_id, return_id)),
        Err(error) => {
            detach_return(state, return_id);
            Err(error)
        }
    }
}

/// Renders `e` and every `.source()` beneath it, joined by `: `. Several
/// of aya's error variants (e.g. `ProgramError::SyscallError`) are
/// `#[error(transparent)]`, so `{e}` alone prints only the outer
/// message (`` `perf_event_open` failed ``) and silently drops the
/// actual OS error (`EPERM`/`EACCES`/...) that explains *why* — that
/// detail lives one level down in `.source()`. `anyhow`'s `{:#}` does
/// this same walk for an `anyhow::Error`; this is the equivalent for a
/// plain `std::error::Error` this code does not otherwise wrap, so the
/// per-slot attach failure text below is not silently missing the one
/// fact an operator needs (was it a permission error, and which one).
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut cur = e.source();
    while let Some(src) = cur {
        msg.push_str(": ");
        msg.push_str(&src.to_string());
        cur = src.source();
    }
    msg
}

fn entry_program(
    semantics: &SlotSemantics,
    policy: CapturePolicy,
    object_has_unsafe: bool,
    target_abi: ElfAbi,
) -> &'static str {
    if policy.uses_unsafe_decoders() && semantics.template1_arg != ARG_NONE {
        "p11_entry_template_pair"
    } else if policy.uses_unsafe_decoders()
        && semantics.semantic_flags & p11scope_ebpf_common::semantic_flags::TEMPLATE0_TYPES_ONLY
            != 0
    {
        "p11_entry_template_types"
    } else if policy.uses_unsafe_decoders() && semantics.template0_arg != ARG_NONE {
        "p11_entry_template"
    } else if object_has_unsafe && target_abi == ElfAbi::Ilp32 {
        "p11_entry_ia32"
    } else {
        "p11_entry"
    }
}

/// Journal-aware entry-program resolution for the in-place downgrade
/// (A′): a journal session's narrowed slot keeps `p11_entry_journal`,
/// never the plain program the non-journal resolver returns; every
/// other session resolves through the attach-time [`entry_program`].
/// Mirrors the attach-time grouping resolver.
#[allow(clippy::too_many_arguments)] // Same explicit grouping seam; the slot names join the descriptor for the length agreement.
fn downgrade_entry_program(
    journal: bool,
    semantics: &SlotSemantics,
    policy: CapturePolicy,
    object_has_unsafe: bool,
    target_abi: ElfAbi,
    descriptor: u32,
    names: &[String],
    key_sizes: bool,
) -> &'static str {
    if journal {
        // In-place narrowing keeps the link: a length slot narrowed
        // under `--key-sizes` keeps its length entry (whose adapter
        // refuses the narrowed descriptor, so the call still counts
        // without length evidence), like the base pair elsewhere.
        // The length pair needs name agreement, like attach time.
        journal::journal_entry_program_for_names(descriptor, names, key_sizes)
    } else {
        entry_program(semantics, policy, object_has_unsafe, target_abi)
    }
}

#[derive(Debug)]
pub(crate) struct AttachOutcome {
    successful: BTreeSet<StaticEndpoint>,
    failures: Vec<(u32, String)>,
    completed: Vec<SlotCompletion>,
    continuity_rounds: Vec<pid_continuity::AttachRound>,
    /// The run stopped early on fd exhaustion: members without a success
    /// or failure entry were never attempted. Fresh attach reports the one
    /// shared summary; the group rebuild records every remainder explicitly.
    exhausted: bool,
    /// Slots exhaustion left unfinished (fix6 A3): the summary slot plus
    /// every never-attempted remainder. The engine withholds exactly these
    /// for a next-tick retry; pre-exhaustion real failures are absent.
    exhausted_slots: BTreeSet<u32>,
    /// The exhaustion came from `ENFILE` (the system file table), not
    /// `EMFILE`: evidence names the full table from this.
    exhausted_enfile: bool,
}

/// The begin of one slot's attach in this call, for its first-attach
/// window: the first native attach call of the slot's own attach round
/// (its return side, before the entry that makes a call countable), the
/// earliest when it has several, else the call's entry instant.
fn slot_attach_began(
    rounds: &[pid_continuity::AttachRound],
    slot: u32,
    batch_began: Option<u64>,
) -> Option<u64> {
    rounds
        .iter()
        .filter(|round| round.slots.contains(&slot))
        .filter_map(|round| round.started_ns)
        .min()
        .or(batch_began)
}

type SlotCompletion = (u32, Option<u64>);
type TargetAttachResult = (Vec<u32>, Vec<SlotCompletion>);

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

/// The set state of one `SLOT_COUNT_ONLY` cell: userspace only ever
/// writes 0->1 while the slot's link is live, and the BPF programs
/// treat any nonzero cell as count-only.
const SLOT_COUNT_ONLY_SET: u32 = 1;

/// The cleared state of one `SLOT_COUNT_ONLY` cell: the sanctioned
/// detach+replace path writes it before the new link goes live, so a
/// downgraded slot index can return to semantic capture.
const SLOT_COUNT_ONLY_CLEARED: u32 = 0;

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

fn export_programs(abi: HookAbi) -> (&'static str, &'static str) {
    match abi {
        HookAbi::FunctionList => ("function_list_entry", "function_list_return"),
        HookAbi::InterfaceList => ("interface_list_entry", "interface_list_return"),
        HookAbi::Interface => ("interface_entry", "interface_return"),
    }
}

fn static_probe_side(program: &str) -> Option<ProbeSide> {
    match program {
        "p11_return"
        | "p11_counter_bank_return"
        | "p11_return_journal"
        | "p11_return_journal_length" => Some(ProbeSide::Return),
        "p11_entry"
        | "p11_entry_ia32"
        | "p11_entry_template"
        | "p11_entry_template_types"
        | "p11_entry_template_pair"
        | "p11_entry_journal"
        | "p11_entry_journal_length"
        | "p11_counter_bank_entry" => Some(ProbeSide::Entry),
        _ => None,
    }
}

fn static_endpoint(program: &str, slot: u32) -> Option<StaticEndpoint> {
    static_probe_side(program).map(|side| (slot, side))
}

/// One member of a static attach group: the slot plus its resolved
/// multi-link site (file offset + attach cookie).
#[derive(Debug, Clone)]
struct StaticGroupMember {
    slot: Slot,
    offset: u64,
    cookie: u64,
}

/// One multi-attach unit: all slots sharing an attach path AND an entry
/// program take one return link plus one entry link. Members are sorted
/// by slot so link order is deterministic.
#[derive(Debug)]
struct StaticGroup {
    path: PathBuf,
    entry_program: &'static str,
    return_program: &'static str,
    members: Vec<StaticGroupMember>,
}

/// One statically attached slot's exact reattach facts: the descriptor the
/// attach used plus the pinned path/ABI it resolved. Retained so a
/// multi-group rebuild can reattach surviving siblings without re-deriving
/// identity; facts survive exactly while a link does.
#[derive(Debug)]
pub(crate) struct RetainedStaticTarget {
    slot: Slot,
    path: PathBuf,
    abi: ElfAbi,
    held: Option<crate::discovery::identity::RetainedInventoryTarget>,
}

impl Clone for RetainedStaticTarget {
    fn clone(&self) -> Self {
        Self {
            slot: self.slot.clone(),
            path: self.path.clone(),
            abi: self.abi,
            held: self.held.as_ref().map(|target| target.share()),
        }
    }
}

impl RetainedStaticTarget {
    fn retirement_lease(&self) -> Option<Arc<std::fs::File>> {
        self.held.as_ref().map(|target| target.retirement_lease())
    }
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

/// Session-owned attachment authority. Fields and constructor stay private.
pub(crate) struct AttachedSemanticSet {
    domain: crate::attach::capture::NativeDomainId,
    subset: crate::inventory_semantics::AttestedSubset,
    generation: u64,
    /// Whether a journal producer is linked for this attachment: only a
    /// linked attachment may install key-operation (Joint) feeds. The
    /// production seal derives this from the actually loaded journal pair;
    /// the test sealer marks its attachments linked for the Joint suites.
    journal_linked: bool,
}

impl std::fmt::Debug for AttachedSemanticSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttachedSemanticSet(<retained>)")
    }
}

impl AttachedSemanticSet {
    /// The native identity domain this attachment was sealed under.
    pub(crate) fn domain(&self) -> crate::attach::capture::NativeDomainId {
        self.domain
    }

    /// The attachment's sealing generation: minted only by a
    /// successful sealing, observed (never supplied) by the journal's
    /// closure install, grant and audit.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether a journal producer is linked for this attachment. The
    /// attested start retains the sealed value on the Session, and the
    /// producers drain derives its linkage from that retained fact.
    pub(crate) fn journal_linked(&self) -> bool {
        self.journal_linked
    }
}

/// One Session's retained drain producers: its native identity
/// domain plus its retained EVENTS domain. Private fields:
/// production builds one only through [`Session::drain_producers`]
/// (which retains both); the drain grant mints through the pair, so
/// a spliced foreign admission refuses at mint instead of pairing.
#[derive(Clone)]
pub(crate) struct SessionDrainProducers {
    native: crate::attach::capture::NativeDomainId,
    events: events::EventsDomain,
    /// Whether a journal producer is linked for this lane: only a
    /// linked lane may install key-operation (Joint) feeds. The producers
    /// drain derives this from the Session's retained sealed fact. A
    /// capability, not identity: [`SessionDrainProducers::same_producers`]
    /// ignores it.
    journal_linked: bool,
}

/// Session-owned Q metadata. No constructor, Clone or Copy permits a caller
/// to manufacture quiescence from ring positions or a terminal summary.
/// This records producer bounds, not a clean prefix, completed drain, process
/// death, or permission to detach. Later reads must remain within the bounds.
pub(crate) struct CollectedFinishQ {
    producers: SessionDrainProducers,
    discovery: events::DiscoveryDomain,
    events: events::EventsConsumptionCut,
    discovery_positions: aya::maps::ring_buf::RingBufPositions,
    grant: Option<crate::semantics_objects::journal::SessionDrainGrant>,
}

#[cfg_attr(not(test), allow(dead_code))] // Staged Q API; no machine/terminal consumer is active.
impl CollectedFinishQ {
    pub(crate) fn matches_owner(
        &self,
        producers: &SessionDrainProducers,
        discovery: &events::DiscoveryDomain,
    ) -> bool {
        self.producers.same_producers(producers) && self.discovery.same_allocation(discovery)
    }

    #[cfg(test)]
    pub(crate) fn matches_discovery_drain<S: events::RecordSource>(
        &self,
        producers: &SessionDrainProducers,
        drain: &events::DiscoveryDrain<S>,
    ) -> bool {
        self.producers.same_producers(producers) && drain.same_domain(&self.discovery)
    }

    pub(crate) fn matches_retained_grant(
        &self,
        grant: &crate::semantics_objects::journal::SessionDrainGrant,
    ) -> bool {
        self.grant.as_ref().is_some_and(|retained| {
            retained == grant && retained.matches_producers(&self.producers)
        })
    }

    /// Observation metadata only: Q does not acquire a later admission grant.
    pub(crate) fn observed_without_grant(&self) -> bool {
        self.grant.is_none()
    }

    pub(crate) fn events_stop(&self) -> usize {
        self.events.producer_bound()
    }

    pub(crate) fn discovery_stop(&self) -> usize {
        self.discovery_positions.producer
    }

    pub(crate) fn covers_events_bounds(&self, cut: &events::EventsConsumptionCut) -> bool {
        cut.within_producer_bound(&self.events)
    }

    pub(crate) fn events_at_bound(&self, cut: &events::EventsConsumptionCut) -> bool {
        cut.at_producer_bound(&self.events)
    }
}

/// Private borrowed view. Production supplies only the owning Session's
/// retained fields; tests substitute the native read leaves beneath it.
struct CollectedFinishQOwner<'a> {
    gate: &'a StopGate,
    producers: &'a SessionDrainProducers,
    discovery: &'a events::DiscoveryDomain,
    detach: &'a OwnedProducerDetach,
}

fn validate_collected_finish_q_owner(
    owner: &CollectedFinishQOwner<'_>,
    expected: &SessionDrainProducers,
    grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
) -> Result<()> {
    anyhow::ensure!(
        owner.producers.same_producers(expected),
        "collected Finish Q requires the original Session producers"
    );
    anyhow::ensure!(
        matches!(owner.detach, OwnedProducerDetach::NotStarted),
        "collected Finish Q cannot follow producer detach"
    );
    anyhow::ensure!(
        grant.is_none_or(|retained| retained.matches_producers(owner.producers)),
        "collected Finish Q refuses a foreign retained drain grant"
    );
    Ok(())
}

fn observe_collected_finish_q_with(
    owner: CollectedFinishQOwner<'_>,
    expected: &SessionDrainProducers,
    grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    read_events: impl FnOnce() -> Result<events::EventsConsumptionCut>,
    read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
) -> Result<Option<CollectedFinishQ>> {
    validate_collected_finish_q_owner(&owner, expected, grant)?;
    if !owner.gate.quiescent() {
        return Ok(None);
    }
    let events = read_events()?;
    anyhow::ensure!(
        owner.producers.matches_events(events.events()),
        "collected Finish Q refuses another EVENTS allocation"
    );
    let discovery_positions = read_discovery()?;
    anyhow::ensure!(
        discovery_positions.consumer.is_multiple_of(8)
            && discovery_positions.producer.is_multiple_of(8)
            && discovery_positions.capacity != 0
            && discovery_positions.capacity.is_power_of_two()
            && discovery_positions.consumer != usize::MAX
            && discovery_positions.producer != usize::MAX
            && discovery_positions
                .producer
                .checked_sub(discovery_positions.consumer)
                .is_some_and(|unread| unread <= discovery_positions.capacity),
        "collected Finish Q refuses invalid DISCOVERY positions"
    );
    // Q must still hold after BOTH original ring observations. No dequeue,
    // callback, OBJECT_START scrub or lifecycle proof occurs in this observer.
    if !owner.gate.quiescent() {
        return Ok(None);
    }
    Ok(Some(CollectedFinishQ {
        producers: owner.producers.clone(),
        discovery: owner.discovery.clone(),
        events,
        discovery_positions,
        grant: grant.copied(),
    }))
}

impl SessionDrainProducers {
    pub(crate) fn same_producers(&self, other: &Self) -> bool {
        self.native == other.native && self.events.same_allocation(&other.events)
    }

    pub(crate) fn matches_events(&self, events: &events::EventsDomain) -> bool {
        self.events.same_allocation(events)
    }

    /// The retained native domain the admission is checked against.
    pub(crate) fn native_domain(&self) -> crate::attach::capture::NativeDomainId {
        self.native
    }

    /// The retained EVENTS-map identity the grant binds.
    pub(crate) fn events_id(&self) -> u64 {
        self.events.id()
    }

    /// Whether a journal producer is linked for this lane, as derived by
    /// the producers drain from the Session's retained sealed fact.
    pub(crate) fn journal_linked(&self) -> bool {
        self.journal_linked
    }

    /// Pair one scene's genuine test producers: its fixture's minted
    /// native domain plus its retained test EVENTS domain. The
    /// common-owner check still runs at mint — this pairs values, it
    /// never authorizes a splice. Linked, like the test sealer, so the
    /// Joint suites keep exercising the linked 0.6.0 world.
    #[cfg(test)]
    pub(crate) fn test_pair(
        native: crate::attach::capture::NativeDomainId,
        events: events::EventsDomain,
    ) -> Self {
        Self {
            native,
            events,
            journal_linked: true,
        }
    }

    /// Pair one scene's genuine test producers for the unlinked v0.5.0
    /// world: no journal producer, so the Joint birth path bars and the
    /// lane stays S1-only with one disclosure.
    #[cfg(test)]
    pub(crate) fn test_pair_unlinked(
        native: crate::attach::capture::NativeDomainId,
        events: events::EventsDomain,
    ) -> Self {
        Self {
            native,
            events,
            journal_linked: false,
        }
    }
}

/// Native-owned terminal completion: the joined proof that a Session's
/// terminal sequence actually ran — joined producer detach, proven Q, a
/// backlog-free bounded terminal EVENTS drain and a completed
/// OBJECT_START scrub. Only [`Session::mint_native_completion`] mints one
/// (tests adjudicate explicit evidence through `from_joined_evidence`);
/// there is no other constructor, so joint lanes consume but never
/// manufacture it.
///
/// Single-session consumption contract: the completion binds the
/// minting Session's retained EVENTS identity (`events_id`), not just
/// counts, so a well-formed completion from another session is
/// recognizable as foreign. The DR37 1C/1F joint promotion wiring must,
/// at consumption: (1) consume each completion at most once for its
/// minting Session; (2) refuse when
/// `!completion.binds_events(&session.events_domain())` — a foreign
/// session's completion never promotes here; (3) never persist or replay
/// a completion past its Session's lifetime — the retained FD pins the
/// kernel map ID against reuse only while that history survives, and
/// only within that lifetime is the binding meaningful.
#[allow(dead_code)] // The completion minter consumes the mint; per-field evidence reads stay test-pinned.
#[derive(Debug)]
pub(crate) struct SessionNativeCompletion {
    terminal_events: u64,
    terminal_malformed: u64,
    scrubbed_objects: usize,
    detach_wall_ms: u64,
    selected_terminal: bool,
    events_id: u64,
}

#[allow(dead_code)] // The completion minter consumes the mint; the evidence getters stay test-pinned.
impl SessionNativeCompletion {
    /// The join gates both ends of the mint enforce: the fail-fast at the
    /// top of [`Session::mint_native_completion`] (before the terminal
    /// poll, so a refused mint consumes nothing and no retry can mint
    /// over a split backlog) and the end adjudication here (defense in
    /// depth with the post-poll Q re-check). One shared check, so the two
    /// can never drift.
    fn join_gates(detach_complete: bool, quiescent: bool) -> Result<()> {
        anyhow::ensure!(
            detach_complete,
            "native completion requires joined producer detach"
        );
        anyhow::ensure!(quiescent, "native completion requires proven quiescence");
        Ok(())
    }

    /// Adjudicate observed native evidence into a completion. Every gate
    /// must hold: joined detach, proven quiescence, no terminal-drain
    /// backlog, no reserved-but-uncommitted EVENTS head. Counts ride along
    /// untouched; an empty scrub (nothing retained) or an ordinary session
    /// (no selection) still mints, since the completed scrub and the
    /// joined detach are the proof, not the counts. `events_id` is the
    /// minting Session's retained EVENTS identity the joint promotion
    /// lane re-checks at consumption (see the struct contract).
    /// (Too many arguments is the honest shape: every gate is injected,
    /// none supplied.)
    #[allow(clippy::too_many_arguments)]
    fn from_joined_evidence(
        detach_complete: bool,
        quiescent: bool,
        backlog: bool,
        head_pending: bool,
        terminal_events: u64,
        terminal_malformed: u64,
        scrubbed_objects: usize,
        detach_wall_ms: u64,
        selected_terminal: bool,
        events_id: u64,
    ) -> Result<Self> {
        Self::join_gates(detach_complete, quiescent)?;
        Self::refuse_drain_verdict(backlog, head_pending)?;
        Ok(Self {
            terminal_events,
            terminal_malformed,
            scrubbed_objects,
            detach_wall_ms,
            selected_terminal,
            events_id,
        })
    }

    /// EVENTS records the mint's own bounded terminal poll consumed:
    /// post-semantic-drain leftovers and post-Q arrivals, never the
    /// semantic lane's routed batches.
    pub(crate) fn terminal_events(&self) -> u64 {
        self.terminal_events
    }

    /// Malformed records met by the mint's own terminal poll.
    pub(crate) fn terminal_malformed(&self) -> u64 {
        self.terminal_malformed
    }

    /// OBJECT_START rows the mint's scrub zeroed and removed.
    pub(crate) fn scrubbed_objects(&self) -> usize {
        self.scrubbed_objects
    }

    /// Wall time the joined producer detach took, in whole milliseconds.
    pub(crate) fn detach_wall_ms(&self) -> u64 {
        self.detach_wall_ms
    }

    /// True only when a native selection existed and read back TERMINAL
    /// at mint. Ordinary sessions mint with false.
    pub(crate) fn selected_terminal(&self) -> bool {
        self.selected_terminal
    }

    /// The minting Session's retained EVENTS identity.
    pub(crate) fn events_id(&self) -> u64 {
        self.events_id
    }

    /// True only for the retained EVENTS domain this completion was minted
    /// from. The joint promotion lane checks this at consumption: a
    /// completion never promotes a foreign session (see the struct
    /// contract).
    pub(crate) fn binds_events(&self, domain: &events::EventsDomain) -> bool {
        self.events_id == domain.id()
    }

    /// Refuse a terminal poll verdict that already proves the mint
    /// cannot join: backlog past the bound, or a reserved-but-
    /// uncommitted EVENTS head. The pre-scrub fail-fast in
    /// [`Session::mint_native_completion`] and the end adjudication in
    /// `from_joined_evidence` share this one check, so the two can never
    /// drift — and a known-bad verdict refuses before the scrub, whose
    /// error can therefore neither run on doomed evidence nor preempt
    /// the by-name diagnostic.
    fn refuse_drain_verdict(backlog: bool, head_pending: bool) -> Result<()> {
        anyhow::ensure!(
            !backlog,
            "native completion refused: terminal drain left backlog past its bound"
        );
        anyhow::ensure!(
            !head_pending,
            "native completion refused: EVENTS head reserved but uncommitted"
        );
        Ok(())
    }
}

/// Sticky refusal for the native completion mint: once an attempt fails
/// after its terminal poll consumed records, the Session can never mint
/// again — a retry would drain only the leftover tail and mint over the
/// consumed prefix the refusal ate (65,537 queued: attempt 1 eats 65,536
/// and refuses for backlog; attempt 2 would mint terminal_events=1 over
/// the forgotten attempt 1). Pre-consumption refusals — the admission
/// and join gates, the selected gate, consumer setup — ate nothing and
/// leave the mint admissible.
#[derive(Default)]
struct NativeCompletionMint {
    failed_after_consumption: bool,
}

impl NativeCompletionMint {
    /// Fail-fast admission at the top of the mint, before the terminal
    /// poll: a Session poisoned by a destructive mint failure refuses
    /// without consuming anything further.
    fn admit(&self) -> Result<()> {
        anyhow::ensure!(
            !self.failed_after_consumption,
            "native completion refused: a prior mint attempt failed after consuming terminal evidence"
        );
        Ok(())
    }

    /// Record a failure after the terminal poll consumed: the mint is
    /// terminally refused for this Session.
    fn record_destructive_failure(&mut self) {
        self.failed_after_consumption = true;
    }
}

/// Bound on the completion minter's preserved first mint failure:
/// generous over one-line mint refusals, and the gap path reports
/// each preserved failure exactly once.
pub(crate) const COMPLETION_FIRST_FAILURE_MAX: usize = 512;

/// The production native completion minter (DR37 D4/A→B): owns
/// wound-down Sessions and mints one lifecycle completion per
/// genuinely disposed domain. Each poll attempts the held Session's
/// own terminal proof (joined detach, proven quiescence,
/// backlog-free terminal drain, object-start scrub); unmet gates
/// poll `None` and the namespace holds, never forced. A minted
/// Session is spent (its terminal evidence consumed) and drops with
/// its maps; a domain/Session pairing that disagrees drops closed
/// instead of retiring the wrong namespace. A failed mint polls
/// `None` too, but its cause is preserved (first failure, bounded)
/// for the driver's diagnostic take instead of vanishing.
#[derive(Default)]
pub(crate) struct NativeCompletionMinter {
    pending: std::collections::HashMap<capture::NativeDomainId, Session>,
    first_failure: Option<String>,
}

impl NativeCompletionMinter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Preserve a mint failure for the diagnostic take: first one
    /// wins, truncated to [`COMPLETION_FIRST_FAILURE_MAX`] on a
    /// character boundary. Later failures never displace it, so the
    /// reported cause is always the original refusal.
    fn record_first_failure(&mut self, mut failure: String) {
        if self.first_failure.is_some() {
            return;
        }
        if failure.len() > COMPLETION_FIRST_FAILURE_MAX {
            let mut end = COMPLETION_FIRST_FAILURE_MAX;
            while !failure.is_char_boundary(end) {
                end -= 1;
            }
            failure.truncate(end);
        }
        self.first_failure = Some(failure);
    }
}

impl crate::inventory_promotion::lifecycle::NativeCompletionSource for NativeCompletionMinter {
    fn poll_completion(
        &mut self,
        domain: capture::NativeDomainId,
    ) -> Option<crate::inventory_promotion::lifecycle::SessionNativeCompletion> {
        let session = self.pending.get_mut(&domain)?;
        if session.native_domain() != Some(domain) {
            // The driver mislabeled this pairing: drop the Session
            // closed rather than retire the wrong namespace. The
            // namespace holds, honestly unproven.
            self.pending.remove(&domain);
            return None;
        }
        if let Err(error) = session.mint_native_completion() {
            self.record_first_failure(format!("{error:#}"));
            return None;
        }
        self.pending.remove(&domain);
        Some(crate::inventory_promotion::lifecycle::SessionNativeCompletion::completed(domain))
    }

    fn note_wound_down(&mut self, domain: capture::NativeDomainId, session: Session) {
        self.pending.insert(domain, session);
    }

    fn take_first_failure(&mut self) -> Option<String> {
        self.first_failure.take()
    }
}

/// The completion mint's bounded terminal EVENTS poll over the retained
/// consumer: counts consumed records and the malformed delta, and reports
/// `backlog` when the poll stopped with records queued, plus a separate
/// `head_pending` when positions still show unread bytes after an empty
/// read (the head is reserved but uncommitted — the unbounded `poll` maps
/// that Pending head to `None`, so positions are the verdict, per
/// `events_head_pending`). Generic over the source so tests pin the exact
/// verdict the mint consumes.
struct TerminalPollVerdict {
    backlog: bool,
    head_pending: bool,
    terminal_events: u64,
    terminal_malformed: u64,
}

fn terminal_poll_verdict<S>(drain: &mut events::EventDrain<S>) -> TerminalPollVerdict
where
    S: events::RecordSource + events::BoundedRecordSource,
{
    let malformed_before = drain.malformed();
    let mut terminal_events = 0u64;
    let backlog = drain.poll(Some(events::TERMINAL_DRAIN_BOUND), |_| {
        terminal_events = terminal_events.saturating_add(1);
        std::ops::ControlFlow::Continue(())
    });
    TerminalPollVerdict {
        backlog,
        head_pending: events::events_head_pending(drain),
        terminal_events,
        terminal_malformed: drain.malformed().saturating_sub(malformed_before),
    }
}

/// Whether a loaded program inventory carries the actually linked journal
/// pair: BOTH journal roots present. The production seal derives its linkage
/// from the live loaded inventory through this predicate, so a missing root
/// (partial attach) seals unlinked; naming a missing root stays the inventory
/// seams' job.
fn journal_pair_present(programs: &BTreeSet<&str>) -> bool {
    journal::PROGRAMS.iter().all(|root| programs.contains(root))
}

/// Doctor-facing journal-pair availability, derived from the same
/// loaded-pair predicate and flavor contract the production seal
/// consumes — never from a build flag or a second inventory read.
/// Preflight only: this fact loads nothing, seals nothing and
/// authorizes nothing; it only names why the pair is or is not
/// available in this build's production journal object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JournalPairPreflight {
    /// Both journal roots are present and the object flavor is clean.
    Available,
    /// This build omits the production journal object entirely.
    UnavailableInBuild,
    /// The object parses but one or both journal roots are missing;
    /// the payload names the missing roots.
    PairMissing(String),
    /// The embedded bytes do not parse as a BPF object.
    LoadError(String),
    /// Both roots are present but the object is not a clean journal
    /// object (ordinary roots present, or a journal map mismatch).
    WrongDomain(String),
}

/// Pair availability for this build's production journal object: the
/// build gate resolves the embedded bytes, then the same parsed-object
/// derivation as the seal decides. Doctor renders this verbatim.
pub(crate) fn journal_pair_preflight() -> JournalPairPreflight {
    match (journal::JournalSpec { key_sizes: false }).prepare() {
        Ok(prepared) => journal_pair_preflight_from_bytes(prepared.object),
        // Preparation refuses only through the build gate today, so a
        // refusal here means the build omits the production object.
        Err(_) => JournalPairPreflight::UnavailableInBuild,
    }
}

/// Pair availability over candidate object bytes: unparseable bytes
/// are a load error, never a missing pair.
pub(crate) fn journal_pair_preflight_from_bytes(object: &[u8]) -> JournalPairPreflight {
    match aya_obj::Object::parse(object) {
        Ok(parsed) => journal_pair_preflight_from_parsed(&parsed),
        Err(_) => JournalPairPreflight::LoadError("journal object unparseable".into()),
    }
}

/// Pair availability over one parsed object: missing roots are named
/// through the seal's own pair predicate, and a present pair must
/// still pass the full journal flavor contract (no ordinary roots,
/// exact journal maps) before it reads as available.
pub(crate) fn journal_pair_preflight_from_parsed(parsed: &aya_obj::Object) -> JournalPairPreflight {
    let programs: BTreeSet<&str> = parsed.programs.keys().map(String::as_str).collect();
    if !journal_pair_present(&programs) {
        let missing: Vec<&str> = journal::PROGRAMS
            .iter()
            .copied()
            .filter(|root| !programs.contains(root))
            .collect();
        return JournalPairPreflight::PairMissing(missing.join(", "));
    }
    match journal::journal_flavor_from_parsed(parsed) {
        Ok(_) => JournalPairPreflight::Available,
        Err(error) => JournalPairPreflight::WrongDomain(format!("{error:#}")),
    }
}

/// Seal one operator-attested subset into Session-owned attachment
/// authority with a NATIVE mint: validates exactly like the test
/// sealer, then mints the generation from the mmapable attach cell
/// (BPF stamps exec'ing records from it as `exec_attach_gen`), so a
/// journal seal's generation always names a natively published
/// endpoint set. A failed native mint refuses the sealing. Production
/// seals here; the interim userspace counter never feeds production
/// authority.
/// The mint publishes closure only when the loaded object carries the
/// journal pair (the only journal loader is the `--key-operations`
/// lane): ordinary seals keep generation 0 with the attach cell
/// untouched, so marker hooks stop at the gated read. No production
/// consumer needs a nonzero ordinary closure — every generation check
/// is same-seal equality — and the kernel exec stamp needs no gate.
/// (Too many arguments is the honest shape: every seal input is
/// injected, none supplied.)
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_attached_subset_native(
    ebpf: &Ebpf,
    subset: crate::inventory_semantics::AttestedSubset,
    domain: crate::attach::capture::NativeDomainId,
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    owned_sides: &BTreeSet<StaticEndpoint>,
    watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
) -> std::result::Result<AttachedSemanticSet, crate::inventory_semantics::SemanticRefusal> {
    // Native reads for the seal core: the actually loaded program inventory
    // and the attach-cell mint. Derivation, validation and construction live
    // in the core, shared with the host twins' scripted inventory and mint.
    let programs: BTreeSet<&str> = ebpf.programs().map(|(name, _)| name).collect();
    let maps = instance::InstanceMaps { ebpf };
    // Closure publishes only under the loaded journal pair: ordinary
    // objects seal with generation 0 and never touch the attach cell.
    let journal_pair = journal_pair_present(&programs);
    seal_attached_subset_from_programs(
        subset,
        domain,
        policy,
        descriptors,
        retained,
        owned_sides,
        watched,
        &programs,
        || {
            if !journal_pair {
                return Ok(0);
            }
            maps.mint_attach_generation()
        },
    )
}

/// Production seal core over an already-read loaded program inventory with an
/// injected generation mint. The native wrapper reads the inventory from the
/// live object and mints from the attach cell; host twins substitute a
/// scripted inventory (parsed from the real embedded bytes) and a scripted
/// mint. Validation, linkage derivation and construction are production in
/// both cases; only the two native reads differ.
#[allow(clippy::too_many_arguments)]
fn seal_attached_subset_from_programs(
    subset: crate::inventory_semantics::AttestedSubset,
    domain: crate::attach::capture::NativeDomainId,
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    owned_sides: &BTreeSet<StaticEndpoint>,
    watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
    programs: &BTreeSet<&str>,
    mint: impl FnOnce() -> Result<u64>,
) -> std::result::Result<AttachedSemanticSet, crate::inventory_semantics::SemanticRefusal> {
    let mut attached = AttachedSemanticSet {
        domain,
        subset,
        generation: 0,
        // Derived from the actually loaded pair, never a literal or a
        // copied flag: only a session whose loaded object carries both
        // journal roots seals linked.
        journal_linked: journal_pair_present(programs),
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
    // complete validated endpoint set, never a refused one or a bare
    // counter value. Production mints from the attach cell; host twins
    // observe their scripted mint. A failed mint names its site.
    attached.generation = mint().map_err(|_| {
        crate::inventory_semantics::SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::SealMint,
        )
    })?;
    Ok(attached)
}

/// The seal refusal a key-operations start reports. A refused instance
/// tracking leaves no provider file watched, so the seal refuses with
/// `ProviderInstanceUnproven(SealWatchedMissing)`; that refusal then names
/// the typed instance cause (an unreadable kernel config, an LTO kernel, a
/// failed hook) instead, which is what the operator can act on. Every
/// other refusal (changed pins, a mismatched watched target, other
/// sites), and a missing watch while tracking runs, passes through.
fn seal_refusal_with_instance_cause(
    refusal: crate::inventory_semantics::SemanticRefusal,
    instance: Option<InstanceHooksCause>,
) -> crate::inventory_semantics::SemanticRefusal {
    use crate::inventory_semantics::SemanticRefusal;
    match (refusal, instance) {
        (
            SemanticRefusal::ProviderInstanceUnproven(
                crate::inventory_semantics::UnprovenSite::SealWatchedMissing,
            ),
            Some(cause),
        ) => SemanticRefusal::InstanceTracking(cause),
        (refusal, _) => refusal,
    }
}

/// Retain a successful seal's derived linkage in the Session's sealed cell:
/// only a successful attested seal retains; a refused seal keeps no linkage.
/// `Session::start_attested` retains through this; host twins retain the same
/// sealed fact through this.
fn retain_sealed_linkage(cell: &mut Option<bool>, attached: &AttachedSemanticSet) {
    *cell = Some(attached.journal_linked());
}

/// Derive producers-drain linkage from the Session's retained sealed fact: a
/// sealed attachment carries its derived linkage to the drain, while a
/// never-sealed session drains unlinked. `Session::drain_producers` derives
/// through this; host twins derive the same returned linkage through this.
fn drain_linkage_from_sealed(sealed: Option<bool>) -> bool {
    sealed.unwrap_or(false)
}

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

/// One receipt readback range `start..start + len`: the table must be
/// the canonical size, the policy allowlisted, and every entry read
/// must equal the canonical descriptor. One `read` per entry, each
/// started only while `open` holds: the entries compared, fewer than
/// `len` when `open` closed first (a partial prefix, not a refusal).
fn semantic_receipt_readback_range(
    policy: CapturePolicy,
    table_len: usize,
    start: u32,
    len: u32,
    mut open: impl FnMut() -> bool,
    mut read: impl FnMut(
        u32,
    ) -> std::result::Result<
        SlotSemantics,
        crate::semantic_capture::CurrentReceiptRefusal,
    >,
) -> std::result::Result<u32, crate::semantic_capture::CurrentReceiptRefusal> {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    let canonical = &*crate::kinds::DESCRIPTORS;
    if policy != CapturePolicy::Allowlisted || table_len != canonical.len() {
        return Err(Refusal::Attachment);
    }
    let end = start.checked_add(len).ok_or(Refusal::Attachment)?;
    if end as usize > canonical.len() {
        return Err(Refusal::Attachment);
    }
    for index in start..end {
        if !open() {
            return Ok(index - start);
        }
        if read(index)? != canonical[index as usize] {
            return Err(Refusal::Attachment);
        }
    }
    Ok(len)
}

fn semantic_receipt_query_refusal(
    error: image_query::ImageQueryRefusal,
) -> crate::semantic_capture::CurrentReceiptRefusal {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    match error {
        image_query::ImageQueryRefusal::Unknown | image_query::ImageQueryRefusal::Unstable => {
            Refusal::Epoch
        }
        image_query::ImageQueryRefusal::Deadline => Refusal::Deadline,
        image_query::ImageQueryRefusal::Custody => Refusal::Custody,
        _ => Refusal::Audit,
    }
}

#[allow(clippy::too_many_arguments)]
impl AttachedSemanticSet {
    fn validate_with(
        &self,
        domain: crate::attach::capture::NativeDomainId,
        policy: CapturePolicy,
        descriptors: Result<Vec<SlotSemantics>>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        owned_sides: &BTreeSet<StaticEndpoint>,
        watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
        switched: &BTreeSet<u32>,
    ) -> std::result::Result<(), crate::inventory_semantics::SemanticRefusal> {
        // `switched` names the slots whose `SLOT_COUNT_ONLY` cell reads
        // set: a retained slot narrowed to count-only on its live link
        // keeps validating exactly on those. Seal-time callers pass an
        // empty set (no downgrade could have committed before the seal).
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        use crate::inventory_semantics::UnprovenSite;
        if domain != self.domain || policy != CapturePolicy::Allowlisted {
            return Err(SemanticRefusal::Attachment(Site::SealDomainPolicy));
        }
        if descriptors.map_err(|_| SemanticRefusal::Descriptor)? != *crate::kinds::DESCRIPTORS {
            return Err(SemanticRefusal::Descriptor);
        }
        let plan = self.subset.plan();
        let pins = self.subset.pins();
        if plan.validate_slot_index().is_err() || self.subset.required().is_empty() {
            return Err(SemanticRefusal::IncompleteProvider);
        }
        if pins.check_unchanged() != Ok(true) {
            return Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::SealPinsChanged,
            ));
        }
        let mut checked = BTreeSet::new();
        for (provider, required) in self.subset.required() {
            if required.is_empty() {
                return Err(SemanticRefusal::IncompleteProvider);
            }
            for index in required {
                let slot = plan
                    .slots
                    .get(*index as usize)
                    .ok_or(SemanticRefusal::Attachment(Site::SealPlanSlot))?;
                let actual = retained
                    .get(index)
                    .ok_or(SemanticRefusal::Attachment(Site::SealRetained))?;
                // In-place downgrade (A′): a set switch with a
                // retained semantic descriptor is a userspace/BPF
                // disagreement (a failed read-back without rollback,
                // an inverted guard, or an outside writer) and
                // refuses. A retained slot narrowed to count-only on
                // its live link keeps validating while its
                // SLOT_COUNT_ONLY cell is set, compared on the ruled
                // fields only — attach key, object, object path, ABI
                // pin, descriptor 0, COUNT_ONLY — since the merger
                // keeps evolving names, owners, aliasing and
                // ambiguity flags past the stored replace output
                // (controller rulings 2026-11-16 07:43 REPLACE-INPLACE
                // I1 and 14:57 t3 B1/I3). Anything else still refuses.
                if switched.contains(index) && actual.slot.descriptor_index != 0 {
                    return Err(SemanticRefusal::Attachment(Site::SealCountOnly));
                }
                let downgraded = switched.contains(index)
                    && crate::plan::AttachKey::of(&actual.slot) == crate::plan::AttachKey::of(slot)
                    && actual.slot.object == slot.object
                    && actual.slot.object_path == slot.object_path
                    && actual.slot.descriptor_index == 0
                    && actual.slot.semantics == SlotSemantics::COUNT_ONLY;
                // One site per linkage clause: a refused seal names the
                // exact disagreement, never a bare attachment code.
                if !downgraded && actual.slot != *slot {
                    return Err(SemanticRefusal::Attachment(Site::SealSlot));
                }
                if !owned_sides.contains(&(*index, ProbeSide::Entry)) {
                    return Err(SemanticRefusal::Attachment(Site::SealEntrySide));
                }
                if !owned_sides.contains(&(*index, ProbeSide::Return)) {
                    return Err(SemanticRefusal::Attachment(Site::SealReturnSide));
                }
                if Some(actual.abi) != pins.abi_for(slot.object) {
                    return Err(SemanticRefusal::Attachment(Site::SealAbi));
                }
                if Some(&actual.path) != pins.attach_path_for(slot.object).as_ref().ok() {
                    return Err(SemanticRefusal::Attachment(Site::SealPath));
                }
                // One watched dependency image cannot establish the provider's
                // load instance. Equal digests/local IDs never replace held custody.
                let target = watched(slot.object).ok_or(
                    SemanticRefusal::ProviderInstanceUnproven(UnprovenSite::SealWatchedMissing),
                )?;
                if slot.object != *provider
                    || !target.same_object_as(pins, *provider)
                    || target.check_unchanged() != Ok(true)
                {
                    return Err(SemanticRefusal::ProviderInstanceUnproven(
                        UnprovenSite::SealTargetMismatch,
                    ));
                }
                checked.insert(*index);
            }
        }
        if checked.len() != plan.slots.len() {
            return Err(SemanticRefusal::IncompleteProvider);
        }
        Ok(())
    }

    /// Bind a frozen object table to this attested receipt: the publication
    /// domain must match, the receipt revalidates against fresh facts, and
    /// every required slot records its object eligibility plus retained ABI.
    /// Inactive in slice A.
    #[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
    fn freeze_object_table_with<S>(
        self,
        frozen: FrozenObjectDescriptors<S>,
        readback: SemanticAttachmentReadback<'_>,
        watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
    ) -> ObjectResult<FrozenObjectTable<S>> {
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        if frozen.domain != self.domain {
            return Err(SemanticRefusal::Attachment(Site::FreezeDomain));
        }
        // Freeze time (slice B/C): no production path builds this
        // yet; when one revalidates a live session it must thread the
        // session's switched set instead of this empty seal-time set.
        self.validate_with(
            readback.domain,
            readback.policy,
            readback.descriptors,
            readback.retained,
            readback.owned_sides,
            watched,
            &BTreeSet::new(),
        )?;
        let plan = self.subset.plan();
        let pins = self.subset.pins();
        let mut slots = BTreeMap::new();
        for indices in self.subset.required().values() {
            for index in indices {
                let slot = plan
                    .slots
                    .get(*index as usize)
                    .ok_or(SemanticRefusal::IncompleteProvider)?;
                let abi = pins
                    .abi_for(slot.object)
                    .ok_or(SemanticRefusal::IncompleteProvider)?;
                slots.insert(*index, (plan.object_slot_eligibility(*index), abi));
            }
        }
        Ok(FrozenObjectTable {
            descriptors: frozen,
            attached: self,
            slots,
        })
    }
}

/// An object table frozen against one attested receipt: the published rows,
/// the consumed receipt and per-required-slot eligibility plus retained ABI.
/// Inactive in slice A: no production path builds this yet.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C admit markers from this.
pub(crate) struct FrozenObjectTable<S> {
    descriptors: FrozenObjectDescriptors<S>,
    attached: AttachedSemanticSet,
    slots: BTreeMap<u32, (ObjectSlotEligibility, ElfAbi)>,
}

#[cfg_attr(not(test), allow(dead_code))] // Slice B/C admit markers from this.
impl<S> FrozenObjectTable<S> {
    /// Revalidate the receipt against fresh facts, then serve the stored
    /// eligibility: the frozen cookie plus retained ABI, or the recorded
    /// refusal. Slots outside the frozen binding refuse.
    fn eligible_slot_with(
        &self,
        slot: u32,
        readback: SemanticAttachmentReadback<'_>,
        watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
    ) -> ObjectResult<(u32, ElfAbi)> {
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        // Freeze time (slice B/C): no production path builds this
        // yet; when one revalidates a live session it must thread the
        // session's switched set instead of this empty seal-time set.
        self.attached.validate_with(
            readback.domain,
            readback.policy,
            readback.descriptors,
            readback.retained,
            readback.owned_sides,
            watched,
            &BTreeSet::new(),
        )?;
        match self.slots.get(&slot) {
            Some((ObjectSlotEligibility::Eligible { descriptor_index }, abi)) => {
                Ok((*descriptor_index, *abi))
            }
            Some((ObjectSlotEligibility::Refused { reason, .. }, _)) => Err(*reason),
            None => Err(SemanticRefusal::Attachment(Site::FrozenSlot)),
        }
    }

    /// The attested receipt this table is frozen against.
    pub(crate) fn semantic_set(&self) -> &AttachedSemanticSet {
        &self.attached
    }
}

#[cfg(test)]
#[path = "inventory/semantics_tests.rs"]
pub(crate) mod inventory_semantics_tests;

/// Retains exact reattach facts for every requested slot that gained a
/// link. Reattach overwrites: a replacement's new descriptor supersedes
/// the frozen one the rebuild pruned.
/// Retain the successfully attached static targets. Production and host
/// tests share this retention over their own attach outcomes.
pub(crate) fn retain_from_successful(
    retained: &mut BTreeMap<u32, RetainedStaticTarget>,
    targets: &[Slot],
    attach_targets: &BTreeMap<u32, (PathBuf, ElfAbi)>,
    successful: &BTreeSet<StaticEndpoint>,
) {
    let linked: BTreeSet<u32> = successful.iter().map(|(slot, _)| *slot).collect();
    for slot in targets {
        if !linked.contains(&slot.index) {
            continue;
        }
        let (path, abi) = attach_targets
            .get(&slot.index)
            .expect("every selected target has retained pinned facts");
        retained.insert(
            slot.index,
            RetainedStaticTarget {
                slot: slot.clone(),
                path: path.clone(),
                abi: *abi,
                held: None,
            },
        );
    }
}

/// Drops retained facts for slots with no remaining link. The rebuild
/// consults facts only for link-carrying survivors, so pruning is what
/// keeps a detached slot's descriptor from ever reattaching stale.
fn prune_linkless_retained(
    retained: &mut BTreeMap<u32, RetainedStaticTarget>,
    links: &[RegisteredLink],
) {
    retained.retain(|slot, _| links_cover_slot(links, *slot));
}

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

// An opened Linux FD has at most ten decimal digits. Include the CString NUL
// in the bound; only the original pinned /proc/self/fd path reaches Counts.
const COUNTER_ATTACH_PATH_BYTES: usize = b"/proc/self/fd/".len() + 10 + 1;
const COUNTER_GROUP_DIAGNOSTIC_BYTES: usize = 256;

fn counter_attach_path_is_valid(path: &Path) -> bool {
    path.as_os_str()
        .as_encoded_bytes()
        .strip_prefix(b"/proc/self/fd/")
        .is_some_and(|digits| {
            !digits.is_empty() && digits.len() <= 10 && digits.iter().all(u8::is_ascii_digit)
        })
}

#[allow(clippy::too_many_arguments)] // Same explicit grouping seam; the journal length flag joins the journal selection.
fn group_static_slots_with_roots(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    attach_targets: &BTreeMap<u32, (PathBuf, ElfAbi)>,
    roots: StaticRoots,
    expected_counter_mode: Option<CounterMode>,
    journal: bool,
    key_sizes: bool,
) -> Result<Vec<StaticGroup>> {
    if roots == StaticRoots::CounterBanks {
        if policy.counter_mode() != expected_counter_mode || object_has_unsafe {
            bail!(
                "private counter grouping requires the prepared mode's fixed aggregate-only roots"
            );
        }
        // The guard above pinned the policy and the prepared mode together;
        // name that mode in per-slot refusals (every mode reaches here).
        let mode_name = policy
            .counter_mode()
            .or(expected_counter_mode)
            .map_or("counter", CounterMode::name);
        for slot in slots {
            let (path, abi) = attach_targets.get(&slot.index).with_context(|| {
                format!("private {mode_name} target facts missing before grouping")
            })?;
            if *abi != ElfAbi::Lp64 || !counter_attach_path_is_valid(path) {
                bail!("private {mode_name} grouping requires an LP64 retained-FD attach path");
            }
        }
    }
    // Journal sessions reuse Detailed roots with the pair swapped: the
    // journal build carries no unsafe/ia32 entry variants. With
    // `--key-sizes`, length endpoints resolve the length entry and
    // split into their own groups per path (Multi +G/+G); every other
    // slot resolves the single journal entry program. A counter/journal
    // combination is refused at preparation; journal takes precedence here.
    let return_program = if journal {
        "p11_return_journal"
    } else if roots == StaticRoots::CounterBanks {
        "p11_counter_bank_return"
    } else {
        "p11_return"
    };
    let mut by_key: BTreeMap<(PathBuf, &'static str), Vec<StaticGroupMember>> = BTreeMap::new();
    for slot in slots {
        let (path, abi) = attach_targets
            .get(&slot.index)
            .expect("every selected target has retained pinned facts");
        let UProbeAttachPoint {
            location: UProbeAttachLocation::AbsoluteOffset(offset),
            cookie: Some(cookie),
        } = slot_attach_point(slot)
        else {
            unreachable!("static attach points are absolute with cookies");
        };
        let program = if journal {
            journal::journal_entry_program_for_names(slot.descriptor_index, &slot.names, key_sizes)
        } else if roots == StaticRoots::CounterBanks {
            "p11_counter_bank_entry"
        } else {
            entry_program(&slot.semantics, policy, object_has_unsafe, *abi)
        };
        by_key
            .entry((path.clone(), program))
            .or_default()
            .push(StaticGroupMember {
                slot: slot.clone(),
                offset,
                cookie,
            });
    }
    // Per-group returns (spec §8.6): each journal group names its own
    // return program alongside its entry program, and a mixed pair is
    // refused loudly (it would strand the stash). Iteration order is
    // the map's key order, as before.
    let mut groups = Vec::with_capacity(by_key.len());
    for ((path, entry_program), mut members) in by_key {
        members.sort_by_key(|member| member.slot.index);
        let return_program = if journal {
            journal::journal_return_program(entry_program)
        } else {
            return_program
        };
        if journal {
            journal::validate_journal_group_pair(entry_program, return_program)?;
        }
        groups.push(StaticGroup {
            path,
            entry_program,
            return_program,
            members,
        });
    }
    Ok(groups)
}

fn reserve_counter_multi_link_capacity(
    links: &mut Vec<RegisteredLink>,
    fresh_len: usize,
) -> std::result::Result<(), counter_banks::BankRefusal> {
    let extra = fresh_len
        .checked_mul(2)
        .ok_or(counter_banks::BankRefusal::Budget)?;
    links
        .len()
        .checked_add(extra)
        .ok_or(counter_banks::BankRefusal::Budget)?;
    links
        .try_reserve_exact(extra)
        .map_err(|_| counter_banks::BankRefusal::Budget)
}

fn retain_counter_multi_leaf(
    links: &mut Vec<RegisteredLink>,
    pairs: &mut pid_continuity::PairBook,
    program: &'static str,
    sites: &[(u64, u64)],
    slots_by_cookie: &BTreeMap<u64, u32>,
    attach: impl FnOnce() -> io::Result<OwnedFd>,
) -> io::Result<()> {
    if sites.is_empty()
        || !matches!(
            program,
            "p11_counter_bank_entry" | "p11_counter_bank_return"
        )
    {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    if links.len() == links.capacity() {
        return Err(io::Error::from_raw_os_error(libc::ENOMEM));
    }
    let mut slots = Vec::new();
    slots
        .try_reserve_exact(sites.len())
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
    for &(_, cookie) in sites {
        let slot = slots_by_cookie
            .get(&cookie)
            .copied()
            .filter(|slot| *slot == p11scope_ebpf_common::cookie_slot(cookie))
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        if slots.last().is_some_and(|old| *old >= slot) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        slots.push(slot);
    }
    let mut fds = Vec::new();
    fds.try_reserve_exact(1)
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
    // All fallible allocation/validation precedes acquisition. The acquired
    // FD enters this already-paid registry before a later bisect can fail.
    let fd = attach()?;
    fds.push(fd);
    links.push(RegisteredLink::MultiUProbe {
        program,
        slots,
        fds,
        registration: pairs.register(),
    });
    Ok(())
}

fn validate_counter_group_retirement(
    links: &[RegisteredLink],
    requested: &BTreeSet<u32>,
) -> Result<()> {
    if let Some(slot) = find_partial_multi_member(links, requested) {
        bail!(
            "private Counts slot {slot} requires whole-group retirement; published groups cannot rebuild"
        );
    }
    Ok(())
}

fn group_site_failure(
    program: &'static str,
    path: &Path,
    offset: u64,
    error: &io::Error,
) -> String {
    if matches!(
        program,
        "p11_counter_bank_entry" | "p11_counter_bank_return"
    ) {
        use std::fmt::Write as _;
        let shown = if counter_attach_path_is_valid(path) {
            path
        } else {
            Path::new("<invalid FD path>")
        };
        // At most 23 ASCII program bytes, 24 FD-path bytes, 18 offset bytes,
        // 11 errno bytes and 13 separators: 89 UTF-8 bytes total. The fallback
        // path/error labels are shorter. No intermediate String is allocated.
        let mut message = String::with_capacity(COUNTER_GROUP_DIAGNOSTIC_BYTES);
        write!(message, "{program} at {}+{offset:#x}: ", shown.display())
            .expect("String formatting");
        match error.raw_os_error() {
            Some(errno) => write!(message, "errno {errno}"),
            None => write!(message, "errno unavailable"),
        }
        .expect("String formatting");
        message
    } else {
        format!(
            "{program} at {}+{offset:#x}: {}",
            path.display(),
            error_chain(error)
        )
    }
}

/// One attached group side: the program, its member slots, and the live
/// links (one per bisect leaf). Generic over the link handle so the
/// orchestration unit-tests without fds; production uses `OwnedFd`.
#[derive(Debug)]
struct MultiLinkBundle<T> {
    program: &'static str,
    slots: Vec<u32>,
    links: Vec<T>,
}

/// Publish the kept bundles through the same registry path used by initial
/// attachment and survivor rebuilds. Retained facts follow live links.
fn publish_kept_multi_bundles(
    links: &mut Vec<RegisteredLink>,
    retained: &mut BTreeMap<u32, RetainedStaticTarget>,
    bundles: Vec<MultiLinkBundle<OwnedFd>>,
    targets: &[RetainedStaticTarget],
    pairs: &mut pid_continuity::PairBook,
) {
    for bundle in bundles {
        links.push(RegisteredLink::MultiUProbe {
            program: bundle.program,
            slots: bundle.slots,
            fds: bundle.links,
            registration: pairs.register(),
        });
    }
    for target in targets {
        if links_cover_slot(links, target.slot.index) {
            retained.insert(target.slot.index, target.clone());
        }
    }
    prune_linkless_retained(retained, links);
}

/// Invalidate selected registration facts before taking ownership out of the
/// live registry. The native detach callback cannot see an old valid stamp.
fn extract_selected_links(
    links: &mut Vec<RegisteredLink>,
    pairs: &mut pid_continuity::PairBook,
    mut select: impl FnMut(&RegisteredLink) -> bool,
) -> Vec<RegisteredLink> {
    let selected: Vec<_> = links.iter().map(&mut select).collect();
    let affected = links
        .iter()
        .zip(&selected)
        .filter(|(_, selected)| **selected)
        .flat_map(|(link, _)| link.slots().iter().copied())
        .collect();
    pairs.invalidate(&affected);
    let mut taken = Vec::new();
    let mut retained = Vec::new();
    for (link, selected) in std::mem::take(links).into_iter().zip(selected) {
        if selected {
            taken.push(link);
        } else {
            retained.push(link);
        }
    }
    *links = retained;
    taken
}

/// The exhaustion remedy tail: the process-limit raise for `EMFILE`
/// (byte-identical to the historical wording), the system-table note
/// for `ENFILE` — which must never misdirect to `ulimit`.
fn exhaustion_remedy(enfile: bool) -> &'static str {
    if enfile {
        "the system file table is full (ENFILE)"
    } else {
        "raise RLIMIT_NOFILE (ulimit -n) and retry"
    }
}

/// Explicit failure for a slot left without a completed pair when fd exhaustion
/// stops attachment. Callers detach and deactivate exactly the failed indices,
/// so an unlisted slot would stay link-less or keep an entry-less return link.
fn unfinished_after_exhaustion(slot: u32, enfile: bool) -> (u32, String) {
    (
        slot,
        format!(
            "fd table exhausted before slot {slot} was fully attached; {}",
            exhaustion_remedy(enfile)
        ),
    )
}

fn exhausted_multi(slot: u32, endpoints: usize, links: usize, enfile: bool) -> (u32, String) {
    (
        slot,
        format!(
            "fd table exhausted attaching slot {slot} ({endpoints} endpoints across {links} links); {}",
            exhaustion_remedy(enfile)
        ),
    )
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

fn attach_target_groups_observed_with<T>(
    groups: &[StaticGroup],
    completed_at: impl FnMut(&Slot) -> Option<u64>,
    attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
) -> Result<(Vec<MultiLinkBundle<T>>, AttachOutcome), BackendFallbackRequired> {
    let (bundles, mut outcome) = attach_target_groups_unsettled(groups, completed_at, attach_link)?;
    if outcome.exhausted {
        // As for singles: after the summary, every member without a completed
        // pair fails explicitly. Groups attach whole, so each kept bundle then
        // belongs entirely to completed or entirely to failed members.
        let mut settled: BTreeSet<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
        settled.extend(outcome.completed.iter().map(|(slot, _)| *slot));
        let enfile = outcome.exhausted_enfile;
        for member in groups.iter().flat_map(|group| &group.members) {
            if settled.insert(member.slot.index) {
                outcome
                    .failures
                    .push(unfinished_after_exhaustion(member.slot.index, enfile));
                outcome.exhausted_slots.insert(member.slot.index);
            }
        }
    }
    Ok((bundles, outcome))
}

/// [`attach_target_groups_with`] without settling unfinished members after
/// exhaustion: the rebuild path records its own `was not reattached` remainder.
fn attach_target_groups_unsettled<T>(
    groups: &[StaticGroup],
    mut completed_at: impl FnMut(&Slot) -> Option<u64>,
    mut attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
) -> Result<(Vec<MultiLinkBundle<T>>, AttachOutcome), BackendFallbackRequired> {
    let mut successful = BTreeSet::new();
    let mut failures = Vec::new();
    let mut completed = Vec::new();
    let mut continuity_rounds = Vec::new();
    let mut bundles = Vec::new();
    let mut links_attached = 0usize;
    for group in groups {
        let mut timing = pid_continuity::RoundClock::default();
        let sites: Vec<(u64, u64)> = group
            .members
            .iter()
            .map(|member| (member.offset, member.cookie))
            .collect();
        let (return_links, return_refused) = match bisect_attach(
            &mut |slice| {
                let attempt = attach_link(group.return_program, &group.path, slice, true);
                timing.observe_call(attempt.started_ns);
                attempt.result
            },
            &sites,
        ) {
            Ok(ok) => ok,
            Err(GroupHalt::Unsupported(error)) => {
                return Err(BackendFallbackRequired::unsupported(error));
            }
            Err(GroupHalt::Exhausted(error)) => {
                let first = group.members.first().expect("groups are never empty");
                let enfile = error.raw_os_error() == Some(libc::ENFILE);
                failures.push(exhausted_multi(
                    first.slot.index,
                    successful.len(),
                    links_attached,
                    enfile,
                ));
                return Ok((
                    bundles,
                    AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted: true,
                        exhausted_slots: BTreeSet::from([first.slot.index]),
                        exhausted_enfile: enfile,
                    },
                ));
            }
        };
        links_attached += return_links.len();
        let refused: BTreeSet<usize> = return_refused.iter().map(|site| site.index).collect();
        for site in &return_refused {
            let member = &group.members[site.index];
            failures.push((
                member.slot.index,
                group_site_failure(
                    group.return_program,
                    &group.path,
                    member.offset,
                    &site.error,
                ),
            ));
        }
        let paired: Vec<&StaticGroupMember> = group
            .members
            .iter()
            .enumerate()
            .filter(|(index, _)| !refused.contains(index))
            .map(|(_, member)| member)
            .collect();
        for member in &paired {
            successful.insert(
                static_endpoint(group.return_program, member.slot.index)
                    .expect("selected return program is a static endpoint"),
            );
        }
        if !return_links.is_empty() {
            bundles.push(MultiLinkBundle {
                program: group.return_program,
                slots: paired.iter().map(|member| member.slot.index).collect(),
                links: return_links,
            });
        }
        if paired.is_empty() {
            continue;
        }
        let entry_sites: Vec<(u64, u64)> = paired
            .iter()
            .map(|member| (member.offset, member.cookie))
            .collect();
        let (entry_links, entry_refused) = match bisect_attach(
            &mut |slice| {
                let attempt = attach_link(group.entry_program, &group.path, slice, false);
                timing.observe_call(attempt.started_ns);
                attempt.result
            },
            &entry_sites,
        ) {
            Ok(ok) => ok,
            Err(GroupHalt::Unsupported(error)) => {
                return Err(BackendFallbackRequired::unsupported(error));
            }
            Err(GroupHalt::Exhausted(error)) => {
                let enfile = error.raw_os_error() == Some(libc::ENFILE);
                failures.push(exhausted_multi(
                    paired[0].slot.index,
                    successful.len(),
                    links_attached,
                    enfile,
                ));
                return Ok((
                    bundles,
                    AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted: true,
                        exhausted_slots: BTreeSet::from([paired[0].slot.index]),
                        exhausted_enfile: enfile,
                    },
                ));
            }
        };
        links_attached += entry_links.len();
        let refused: BTreeSet<usize> = entry_refused.iter().map(|site| site.index).collect();
        for site in &entry_refused {
            let member = paired[site.index];
            failures.push((
                member.slot.index,
                group_site_failure(group.entry_program, &group.path, member.offset, &site.error),
            ));
        }
        let mut entry_slots = Vec::new();
        for (index, member) in paired.iter().enumerate() {
            if refused.contains(&index) {
                continue;
            }
            successful.insert(
                static_endpoint(group.entry_program, member.slot.index)
                    .expect("selected entry program is a static endpoint"),
            );
            completed.push((member.slot.index, completed_at(&member.slot)));
            entry_slots.push(member.slot.index);
        }
        if !entry_links.is_empty() {
            continuity_rounds.push(timing.finish(entry_slots.clone()));
            bundles.push(MultiLinkBundle {
                program: group.entry_program,
                slots: entry_slots,
                links: entry_links,
            });
        }
    }
    Ok((
        bundles,
        AttachOutcome {
            successful,
            failures,
            completed,
            continuity_rounds,
            exhausted: false,
            exhausted_slots: BTreeSet::new(),
            exhausted_enfile: false,
        },
    ))
}

/// Records every survivor a halted rebuild never attempted. A silent
/// link-less survivor would violate the rebuild's exact-evidence rule,
/// so each one carries the halt reason explicitly.
fn fail_unreattached(
    failures: &mut Vec<(u32, String)>,
    slots: impl IntoIterator<Item = u32>,
    reason: &str,
) {
    for slot in slots {
        failures.push((slot, format!("slot {slot} was not reattached: {reason}")));
    }
}

/// Drops one dirty round's bundles entries-first, mirroring the detach
/// order [`detach_selected_with`] applies to live links: no return outlives
/// the entry it pairs with.
fn detach_rebuild_round<T>(
    detach_bundles: &mut impl FnMut(Vec<MultiLinkBundle<T>>),
    mut bundles: Vec<MultiLinkBundle<T>>,
) {
    bundles.sort_by_key(|bundle| match static_probe_side(bundle.program) {
        Some(ProbeSide::Entry) => 0,
        Some(ProbeSide::Return) => 1,
        None => 2,
    });
    detach_bundles(bundles);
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

fn reattach_rebuilt_groups_observed_with<T>(
    groups: &[StaticGroup],
    mut completed_at: impl FnMut(&Slot) -> Option<u64>,
    mut attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
    mut detach_bundles: impl FnMut(Vec<MultiLinkBundle<T>>),
) -> (Vec<MultiLinkBundle<T>>, AttachOutcome) {
    let mut kept = Vec::new();
    let mut successful = BTreeSet::new();
    let mut failures = Vec::new();
    let mut completed = Vec::new();
    let mut continuity_rounds = Vec::new();
    let mut exhausted = false;
    let mut exhausted_slots = BTreeSet::new();
    let mut exhausted_enfile = false;
    for (position, group) in groups.iter().enumerate() {
        let later = || {
            groups[position + 1..]
                .iter()
                .flat_map(|later| later.members.iter().map(|member| member.slot.index))
        };
        let mut remaining: Vec<StaticGroupMember> = group.members.clone();
        while !remaining.is_empty() {
            let round = StaticGroup {
                path: group.path.clone(),
                entry_program: group.entry_program,
                return_program: group.return_program,
                members: std::mem::take(&mut remaining),
            };
            let (bundles, outcome) = match attach_target_groups_unsettled(
                std::slice::from_ref(&round),
                &mut completed_at,
                &mut attach_link,
            ) {
                Ok(ok) => ok,
                Err(sentinel) => {
                    fail_unreattached(
                        &mut failures,
                        round
                            .members
                            .iter()
                            .map(|member| member.slot.index)
                            .chain(later()),
                        &format!("{sentinel:#}"),
                    );
                    return (
                        kept,
                        AttachOutcome {
                            successful,
                            failures,
                            completed,
                            continuity_rounds,
                            exhausted,
                            exhausted_slots,
                            exhausted_enfile,
                        },
                    );
                }
            };
            if outcome.exhausted {
                // The fd table is full: nothing more can attach. The round's
                // bundles drop — a kept return without its entry would strand
                // a partial link — and every member without an entry is
                // recorded explicitly instead of staying silently link-less.
                exhausted = true;
                exhausted_enfile = outcome.exhausted_enfile;
                let failed: BTreeSet<u32> =
                    outcome.failures.iter().map(|(slot, _)| *slot).collect();
                failures.extend(outcome.failures);
                exhausted_slots.extend(outcome.exhausted_slots);
                detach_rebuild_round(&mut detach_bundles, bundles);
                let unattached: Vec<u32> = round
                    .members
                    .iter()
                    .map(|member| member.slot.index)
                    .filter(|slot| !failed.contains(slot))
                    .chain(later())
                    .collect();
                let reason = if exhausted_enfile {
                    "fd table exhausted; the system file table is full (ENFILE)"
                } else {
                    "fd table exhausted; raise RLIMIT_NOFILE (ulimit -n) and retry"
                };
                fail_unreattached(&mut failures, unattached.iter().copied(), reason);
                exhausted_slots.extend(unattached);
                return (
                    kept,
                    AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted,
                        exhausted_slots,
                        exhausted_enfile,
                    },
                );
            }
            let partials: BTreeSet<u32> = round
                .members
                .iter()
                .map(|member| member.slot.index)
                .filter(|slot| {
                    outcome.successful.contains(&(*slot, ProbeSide::Return))
                        && !outcome.successful.contains(&(*slot, ProbeSide::Entry))
                })
                .collect();
            // A member refused this round (its return, or its entry beside
            // a partial) already carries its failure: it is not re-rounded,
            // so the refusal is recorded once (F-45).
            let refused: BTreeSet<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
            failures.extend(outcome.failures);
            if partials.is_empty() {
                successful.extend(outcome.successful);
                completed.extend(outcome.completed);
                continuity_rounds.extend(outcome.continuity_rounds);
                kept.extend(bundles);
            } else {
                // The round's links all drop, so none of its successes or
                // completions describe a kept link; the remainder re-rounds
                // and re-completes with its final reactivation time.
                detach_rebuild_round(&mut detach_bundles, bundles);
                remaining = round
                    .members
                    .into_iter()
                    .filter(|member| {
                        !partials.contains(&member.slot.index)
                            && !refused.contains(&member.slot.index)
                    })
                    .collect();
            }
        }
    }
    (
        kept,
        AttachOutcome {
            successful,
            failures,
            completed,
            continuity_rounds,
            exhausted,
            exhausted_slots,
            exhausted_enfile,
        },
    )
}

/// Raw fd of a loaded static twin for the multi `link_create` leaf:
/// resolved once per program before the first group link so a missing
/// program fails fast instead of bisecting into per-slot refusals. The
/// fd stays owned by `ebpf` for the whole attach.
fn multi_prog_fd(ebpf: &mut Ebpf, program: &'static str) -> Result<RawFd> {
    let probe: &mut UProbe = ebpf
        .program_mut(program)
        .with_context(|| format!("program {program} missing from object"))?
        .try_into()?;
    let fd = probe
        .fd()
        .with_context(|| format!("program {program} has no loaded fd"))?;
    Ok(fd.as_fd().as_raw_fd())
}

/// One dynamic (loader/export) hook through an uprobe-multi link: the
/// target pid filters the link (exact only where [`dynamic_multi_links`]
/// said the filter is proven), one offset, the hook cookie. The program
/// must have loaded with the multi flag; preparation and every dynamic
/// attach read the same `dynamic_multi` decision, so they cannot disagree.
/// The pid must be non-zero (both callers refuse zero first, as the perf
/// path always has); `attach_group` asserts it.
fn dynamic_multi_attach(
    ebpf: &mut Ebpf,
    program: &'static str,
    pid: u32,
    path: &Path,
    file_offset: u64,
    cookie: u64,
    is_return: bool,
) -> Result<OwnedFd> {
    let prog_fd = multi_prog_fd(ebpf, program)?;
    Ok(attach_group(
        prog_fd,
        pid,
        path,
        std::slice::from_ref(&file_offset),
        std::slice::from_ref(&cookie),
        is_return,
    )?)
}

/// PID filter for a uprobe-multi `link_create` (DR-CLASSIC-PID0): the
/// target under PID scope, which [`select_session_backend`] allows only
/// where the functional probe proved the kernel filter covers every thread
/// of the named process and excludes every other process (and so a later
/// process reusing the PID); 0 (all processes) under cgroup and system
/// scope, which the in-BPF scope gate enforces. The in-BPF PID_FILTER tgid
/// guard every static probe consults via `scope_auth` stays under PID
/// scope as defence in depth.
pub(crate) fn multi_link_pid(scope: UProbeScope) -> u32 {
    match scope {
        UProbeScope::OneProcess(pid) => pid.get(),
        // Never widen to pid 0 for a scope that names one process.
        UProbeScope::CallingProcess => std::process::id(),
        UProbeScope::AllProcesses => 0,
    }
}

pub(crate) fn monotonic_ns() -> Option<u64> {
    let mut timestamp = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `clock_gettime` initializes `timestamp` on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, timestamp.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the successful call above initialized `timestamp`.
    let timestamp = unsafe { timestamp.assume_init() };
    let seconds = u64::try_from(timestamp.tv_sec).ok()?;
    let nanos = u64::try_from(timestamp.tv_nsec).ok()?;
    seconds.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// Keeps the static return-then-entry ordering intact while making the one
/// per-slot dependency explicit: no entry link exists unless its return link
/// was created first. The closures are the existing Aya lifecycle seam and
/// make the failure policy testable without a privileged attachment.
fn slot_attach_point(slot: &Slot) -> UProbeAttachPoint<'static> {
    UProbeAttachPoint {
        location: UProbeAttachLocation::AbsoluteOffset(slot.file_offset),
        cookie: Some(attach_cookie(slot.index, slot.descriptor_index)),
    }
}

/// True when the attach error chain bottoms out at handle exhaustion
/// ([`is_handle_exhaustion_errno`](crate::fd_budget::is_handle_exhaustion_errno)):
/// the fd table is full, so every further link would fail identically.
pub(crate) fn is_fd_exhaustion(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<io::Error>(),
            Some(io)
                if io
                    .raw_os_error()
                    .is_some_and(crate::fd_budget::is_handle_exhaustion_errno)
        )
    })
}

/// The first open(2)-family errno in the attach error chain, if any: the
/// exhaustion summaries name the full table from it (`ENFILE` is the
/// system table, not the process limit). `None` only when no io cause
/// exists — impossible beside a true [`is_fd_exhaustion`].
fn attach_chain_errno(error: &anyhow::Error) -> Option<i32> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>()?.raw_os_error())
}

fn static_attach_error(
    program: &str,
    slot: &Slot,
    error: aya::programs::ProgramError,
) -> anyhow::Error {
    anyhow::Error::new(error).context(format!(
        "{program} at {}+{:#x}",
        slot.object_path, slot.file_offset
    ))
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

/// Ordinary/counter attach scheduling over injected link I/O, without a
/// journal selection: every caller through this entry stays on ordinary
/// roots. Production singles sessions and journal tests call
/// [`attach_targets_observed_with_roots_journal`] with the session's
/// journal selection instead.
#[allow(clippy::too_many_arguments)] // Same explicit seam as the journal entry below.
fn attach_targets_observed_with_roots(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    roots: StaticRoots,
    expected_counter_mode: Option<CounterMode>,
    abi_for: impl FnMut(&Slot) -> Result<ElfAbi>,
    attach: impl FnMut(
        &'static str,
        &Slot,
        UProbeAttachPoint<'static>,
    ) -> pid_continuity::NativeAttempt<(), anyhow::Error>,
    completed_at: impl FnMut(&Slot) -> Option<u64>,
) -> Result<AttachOutcome> {
    attach_targets_observed_with_roots_journal(
        slots,
        policy,
        object_has_unsafe,
        roots,
        expected_counter_mode,
        false,
        false,
        abi_for,
        attach,
        completed_at,
    )
}

#[allow(clippy::too_many_arguments)]
// The prepared counter mode joins the existing explicit attach seam; bundling would churn both ends for no gain.
/// Singles journal link plan (spec §8.6): the (entry, return)
/// program pair per slot index. With the flag on, length endpoints
/// substitute the length pair at their already-linked sites (+0/+0
/// links); every other slot keeps the base pair in both modes. The
/// singles attach below consumes this plan; entry and return always
/// pair (a mixed plan is refused at grouping time for Multi and by
/// construction here).
pub(crate) fn singles_journal_link_plan(
    slots: &[Slot],
    key_sizes: bool,
) -> Vec<(u32, &'static str, &'static str)> {
    slots
        .iter()
        .map(|slot| {
            let entry = journal::journal_entry_program_for_names(
                slot.descriptor_index,
                &slot.names,
                key_sizes,
            );
            (slot.index, entry, journal::journal_return_program(entry))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)] // Same explicit seam as the non-journal entry above.
fn attach_targets_observed_with_roots_journal(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    roots: StaticRoots,
    expected_counter_mode: Option<CounterMode>,
    journal: bool,
    key_sizes: bool,
    mut abi_for: impl FnMut(&Slot) -> Result<ElfAbi>,
    mut attach: impl FnMut(
        &'static str,
        &Slot,
        UProbeAttachPoint<'static>,
    ) -> pid_continuity::NativeAttempt<(), anyhow::Error>,
    mut completed_at: impl FnMut(&Slot) -> Option<u64>,
) -> Result<AttachOutcome> {
    // Resolve every retained target ABI before the first return attachment.
    // This keeps each return/entry pair bound to the same pinned object fact.
    let targets = slots
        .iter()
        .map(|slot| abi_for(slot).map(|abi| (slot, abi)))
        .collect::<Result<Vec<_>>>()?;
    if roots == StaticRoots::CounterBanks
        && (policy.counter_mode() != expected_counter_mode
            || object_has_unsafe
            || targets.iter().any(|(_, abi)| *abi != ElfAbi::Lp64))
    {
        bail!("private counter bank attachment requires the LP64 aggregate-only fixed pair");
    }
    let return_program = if roots == StaticRoots::CounterBanks {
        "p11_counter_bank_return"
    } else {
        "p11_return"
    };
    // Journal sessions reuse Detailed roots with the pair swapped: the
    // journal return overrides the pinned ordinary selection above. A
    // counter/journal combination is refused at preparation. With
    // `--key-sizes`, length slots substitute the length pair per slot
    // (spec §8.6); the plan below carries the per-slot pairs and both
    // loops consult it, so entry and return never mix.
    let return_program = if journal {
        "p11_return_journal"
    } else {
        return_program
    };
    let journal_plan: BTreeMap<u32, (&'static str, &'static str)> = if journal {
        singles_journal_link_plan(slots, key_sizes)
            .into_iter()
            .map(|(index, entry, ret)| (index, (entry, ret)))
            .collect()
    } else {
        BTreeMap::new()
    };
    let journal_slot = |slot: &Slot| -> (&'static str, &'static str) {
        journal_plan
            .get(&slot.index)
            .copied()
            .expect("every journal slot is planned")
    };
    let mut successful = BTreeSet::new();
    let mut failures = Vec::new();
    let mut completed = Vec::new();
    let mut continuity_rounds = Vec::new();
    let mut timings = BTreeMap::<u32, pid_continuity::RoundClock>::new();
    let mut return_attached = BTreeSet::new();
    // Exhaustion ends the run with one summary: links are retained, so no
    // later slot could succeed once the table is full.
    let exhausted =
        |slot: &Slot, successful: &BTreeSet<(u32, ProbeSide)>, error: &anyhow::Error| {
            let enfile = attach_chain_errno(error) == Some(libc::ENFILE);
            (
                slot.index,
                format!(
                    "fd table exhausted attaching slot {} ({} links attached); {}: {error:#}",
                    slot.index,
                    successful.len(),
                    exhaustion_remedy(enfile)
                ),
            )
        };
    // After the summary, fail every slot without a completed pair explicitly:
    // callers detach and deactivate exactly the failed indices, so an
    // unlisted slot would stay link-less or keep a return that can never pair.
    // Every such slot also joins the exhausted set for a next-tick retry.
    let fail_unfinished = |failures: &mut Vec<(u32, String)>,
                           completed: &[(u32, Option<u64>)],
                           exhausted_slots: &mut BTreeSet<u32>,
                           enfile: bool| {
        let mut settled: BTreeSet<u32> = failures.iter().map(|(slot, _)| *slot).collect();
        settled.extend(completed.iter().map(|(slot, _)| *slot));
        for (slot, _) in &targets {
            if settled.insert(slot.index) {
                failures.push(unfinished_after_exhaustion(slot.index, enfile));
                exhausted_slots.insert(slot.index);
            }
        }
    };
    for (slot, _) in &targets {
        let slot_return = if journal {
            journal_slot(slot).1
        } else {
            return_program
        };
        let attempt = attach(slot_return, slot, slot_attach_point(slot));
        timings
            .entry(slot.index)
            .or_default()
            .observe_call(attempt.started_ns);
        match attempt.result {
            Ok(()) => {
                successful.insert(
                    static_endpoint(slot_return, slot.index)
                        .expect("selected return program is a static endpoint"),
                );
                return_attached.insert(slot.index);
            }
            Err(error) => {
                if is_fd_exhaustion(&error) {
                    let enfile = attach_chain_errno(&error) == Some(libc::ENFILE);
                    failures.push(exhausted(slot, &successful, &error));
                    let mut exhausted_slots = BTreeSet::from([slot.index]);
                    fail_unfinished(&mut failures, &completed, &mut exhausted_slots, enfile);
                    return Ok(AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted: true,
                        exhausted_slots,
                        exhausted_enfile: enfile,
                    });
                }
                failures.push((slot.index, format!("{error:#}")));
            }
        }
    }

    let entry_programs: &[&str] = if journal {
        if key_sizes {
            &["p11_entry_journal", "p11_entry_journal_length"]
        } else {
            &["p11_entry_journal"]
        }
    } else if roots == StaticRoots::CounterBanks {
        &["p11_counter_bank_entry"]
    } else if object_has_unsafe {
        &[
            "p11_entry",
            "p11_entry_ia32",
            "p11_entry_template",
            "p11_entry_template_types",
            "p11_entry_template_pair",
        ]
    } else {
        &["p11_entry"]
    };
    for program in entry_programs {
        for (slot, abi) in &targets {
            if !return_attached.contains(&slot.index)
                || (!journal
                    && roots == StaticRoots::Detailed
                    && entry_program(&slot.semantics, policy, object_has_unsafe, *abi) != *program)
                || (journal && journal_slot(slot).0 != *program)
            {
                continue;
            }
            let attempt = attach(program, slot, slot_attach_point(slot));
            timings
                .entry(slot.index)
                .or_default()
                .observe_call(attempt.started_ns);
            match attempt.result {
                Ok(()) => {
                    successful.insert(
                        static_endpoint(program, slot.index)
                            .expect("selected entry program is a static endpoint"),
                    );
                    completed.push((slot.index, completed_at(slot)));
                    continuity_rounds.push(
                        timings
                            .remove(&slot.index)
                            .expect("return timing exists")
                            .finish(vec![slot.index]),
                    );
                }
                Err(error) => {
                    if is_fd_exhaustion(&error) {
                        let enfile = attach_chain_errno(&error) == Some(libc::ENFILE);
                        failures.push(exhausted(slot, &successful, &error));
                        let mut exhausted_slots = BTreeSet::from([slot.index]);
                        fail_unfinished(&mut failures, &completed, &mut exhausted_slots, enfile);
                        return Ok(AttachOutcome {
                            successful,
                            failures,
                            completed,
                            continuity_rounds,
                            exhausted: true,
                            exhausted_slots,
                            exhausted_enfile: enfile,
                        });
                    }
                    failures.push((slot.index, format!("{error:#}")));
                }
            }
        }
    }
    Ok(AttachOutcome {
        successful,
        failures,
        completed,
        continuity_rounds,
        exhausted: false,
        exhausted_slots: BTreeSet::new(),
        exhausted_enfile: false,
    })
}

fn standard_async_catalog() -> Result<BTreeMap<FunctionNameKey, u32>> {
    let fields = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS);
    let mut catalog = BTreeMap::new();
    for (id, field) in fields.enumerate() {
        if field.name.len() > FUNCTION_NAME_MAX_BYTES {
            bail!("standard function name is too long: {}", field.name);
        }
        let mut snapshot = [0u8; FUNCTION_NAME_MAX_BYTES + 1];
        snapshot[..field.name.len()].copy_from_slice(field.name.as_bytes());
        let key = FunctionNameKey::from_bytes(&snapshot[..=field.name.len()])
            .with_context(|| format!("invalid standard function name {}", field.name))?;
        if let Some(previous) = catalog.insert(key, id as u32) {
            bail!(
                "duplicate standard function name {} at ids {previous} and {id}",
                field.name
            );
        }
    }
    Ok(catalog)
}

/// Exact bytes of one frozen object descriptor row for map publication.
/// `ObjectDescriptorWire` is 16 bytes of plain data with no padding; the
/// encoding spells every field so a layout drift fails loudly here rather
/// than in the kernel.
fn object_descriptor_row_bytes(row: &ObjectDescriptorWire) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&row.function.to_le_bytes());
    bytes[4..6].copy_from_slice(&row.input_args);
    bytes[6..8].copy_from_slice(&row.result_args);
    bytes[8..12].copy_from_slice(&row.template_args);
    bytes[12] = row.find_capacity_arg;
    bytes[13] = row.find_count_arg;
    bytes[14] = row.action;
    bytes[15] = row.guard;
    bytes
}

/// Publish the subordinate-custody maps before links: every canonical
/// object descriptor row with exact readback, the zero template verified
/// clean, and the side table capacity tied to START (no cap increase).
/// Freezing stays with the standard freeze machinery through
/// BASE_POLICY_MAPS.
fn publish_object_custody_maps(ebpf: &mut Ebpf) -> Result<()> {
    let expected = publish_object_descriptors();
    let mut table: Array<_, [u8; 16]> = Array::try_from(
        ebpf.map_mut("OBJECT_DESCRIPTORS")
            .context("OBJECT_DESCRIPTORS map")?,
    )?;
    for (index, row) in expected.iter().enumerate() {
        table
            .set(index as u32, object_descriptor_row_bytes(row), 0)
            .with_context(|| format!("publishing OBJECT_DESCRIPTORS row {index}"))?;
    }
    for (index, row) in expected.iter().enumerate() {
        let actual: [u8; 16] = table
            .get(&(index as u32), 0)
            .with_context(|| format!("reading OBJECT_DESCRIPTORS row {index}"))?;
        if actual != object_descriptor_row_bytes(row) {
            bail!("OBJECT_DESCRIPTORS exact readback differs at row {index}");
        }
    }
    let zero: Array<_, [u8; 432]> =
        Array::try_from(ebpf.map("OBJECT_ZERO").context("OBJECT_ZERO map")?)?;
    let template: [u8; 432] = zero.get(&0, 0).context("reading OBJECT_ZERO row 0")?;
    if template != [0u8; 432] {
        bail!("OBJECT_ZERO row 0 is not clean");
    }
    let start_max = {
        let map = ebpf.map("START").context("START map")?;
        let Map::HashMap(data) = map else {
            bail!("unexpected START map variant");
        };
        read_map_metadata("START", data)?.max_entries
    };
    let map = ebpf.map("OBJECT_START").context("OBJECT_START map")?;
    let Map::HashMap(data) = map else {
        bail!("unexpected OBJECT_START map variant");
    };
    validate_map_metadata(
        "OBJECT_START",
        data,
        map_metadata(MapType::Hash, 16, 432, start_max, 0),
    )?;
    Ok(())
}

fn publish_descriptors<S>(
    state: &mut S,
    mut set: impl FnMut(&mut S, u32, SlotSemantics) -> Result<()>,
    readback: impl FnOnce(&mut S) -> Result<Vec<SlotSemantics>>,
) -> Result<()> {
    let expected = crate::kinds::DESCRIPTORS.to_vec();
    for (index, value) in expected.iter().copied().enumerate() {
        set(state, index as u32, value)?;
    }
    let actual = readback(state)?;
    if actual != expected {
        bail!("DESCRIPTORS exact readback differs from the fixed inventory");
    }
    Ok(())
}

type ObjectRows = [ObjectDescriptorWire; MAX_DESCRIPTORS as usize];
type ObjectResult<T> = std::result::Result<T, crate::inventory_semantics::SemanticRefusal>;

/// Verified frozen object descriptor rows. Ordinary consumers may validate the
/// producer's full record before discarding its tail; only start_attested places
/// a table in Session::object_decode for the semantic admission lane.
pub(crate) struct ObjectDecodeTable {
    rows: Arc<ObjectRows>,
}

impl ObjectDecodeTable {
    pub(crate) fn rows(&self) -> &ObjectRows {
        &self.rows
    }
}

/// Select wire decoding independently of attested semantic eligibility. A
/// producer-enabled ordinary session requires its own verified map readback;
/// an attested session can share its already verified immutable rows.
pub(crate) fn object_transport_rows_with(
    policy: CapturePolicy,
    attested: Option<&Arc<ObjectRows>>,
    readback: impl FnOnce() -> Result<Arc<ObjectRows>>,
) -> Result<Option<Arc<ObjectRows>>> {
    match policy {
        CapturePolicy::Allowlisted => match attested {
            Some(rows) => Ok(Some(Arc::clone(rows))),
            None => readback().map(Some),
        },
        CapturePolicy::AggregateOnly
        | CapturePolicy::UnsafeUnvalidatedMetadata
        | CapturePolicy::Counter(_) => Ok(None),
    }
}

/// Verify the frozen transport rows: read back every live
/// OBJECT_DESCRIPTORS row and require the exact canonical table the
/// loader published and froze. Any absence or disagreement refuses the
/// session rather than decoding tails against wrong rows. This verification
/// does not itself attest an attachment or authorize semantic admission.
fn freeze_object_decode_table(ebpf: &Ebpf) -> Result<ObjectDecodeTable> {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let expected = publish_object_descriptors();
    let table: Array<_, [u8; 16]> = Array::try_from(
        ebpf.map("OBJECT_DESCRIPTORS")
            .context("OBJECT_DESCRIPTORS map")?,
    )?;
    for (index, row) in expected.iter().enumerate() {
        let actual: [u8; 16] = table
            .get(&(index as u32), 0)
            .with_context(|| format!("reading OBJECT_DESCRIPTORS row {index}"))?;
        if actual != object_descriptor_row_bytes(row) {
            bail!("OBJECT_DESCRIPTORS transport readback differs at row {index}");
        }
    }
    Ok(ObjectDecodeTable {
        rows: Arc::new(expected),
    })
}

/// Exact inputs for one attested-receipt validation, bundled so the object
/// freeze and later eligibility checks revalidate against the same facts.
/// Inactive in slice A.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
struct SemanticAttachmentReadback<'a> {
    domain: capture::NativeDomainId,
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
    retained: &'a BTreeMap<u32, RetainedStaticTarget>,
    owned_sides: &'a BTreeSet<StaticEndpoint>,
}

/// Object rows published, read back and frozen on one state for one domain.
/// Inactive in slice A: no production map exists yet.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
struct FrozenObjectDescriptors<S> {
    state: S,
    domain: capture::NativeDomainId,
    rows: ObjectRows,
}

/// Publish the canonical 105 rows in order, require an exact readback,
/// freeze the same resource, then require an exact post-freeze readback.
/// Any I/O failure or inexact table refuses; only a proven table freezes.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
fn publish_and_freeze_object_descriptors_with<S>(
    state: S,
    domain: capture::NativeDomainId,
    mut set: impl FnMut(&mut S, u32, ObjectDescriptorWire) -> Result<()>,
    mut readback: impl FnMut(&mut S) -> Result<Vec<ObjectDescriptorWire>>,
    freeze: impl FnOnce(&mut S) -> Result<()>,
) -> ObjectResult<FrozenObjectDescriptors<S>> {
    use crate::inventory_semantics::SemanticRefusal;
    let expected = publish_object_descriptors();
    let mut state = state;
    for (index, row) in expected.iter().copied().enumerate() {
        set(&mut state, index as u32, row).map_err(|_| SemanticRefusal::Descriptor)?;
    }
    let actual = readback(&mut state).map_err(|_| SemanticRefusal::Descriptor)?;
    if actual.as_slice() != expected.as_slice() {
        return Err(SemanticRefusal::Descriptor);
    }
    freeze(&mut state).map_err(|_| SemanticRefusal::Descriptor)?;
    let recheck = readback(&mut state).map_err(|_| SemanticRefusal::Descriptor)?;
    if recheck.as_slice() != expected.as_slice() {
        return Err(SemanticRefusal::Descriptor);
    }
    Ok(FrozenObjectDescriptors {
        state,
        domain,
        rows: expected,
    })
}

fn publish_async_catalog(ebpf: &mut Ebpf) -> Result<()> {
    let expected = standard_async_catalog()?;
    let mut functions: HashMap<_, FunctionNameKey, u32> = HashMap::try_from(
        ebpf.map_mut("ASYNC_FUNCTIONS")
            .context("ASYNC_FUNCTIONS map")?,
    )?;
    for (&key, &id) in &expected {
        functions.insert(key, id, 0)?;
    }
    let functions: HashMap<_, FunctionNameKey, u32> =
        HashMap::try_from(ebpf.map("ASYNC_FUNCTIONS").context("ASYNC_FUNCTIONS map")?)?;
    let actual = functions.iter().collect::<Result<BTreeMap<_, _>, _>>()?;
    if actual != expected {
        bail!("ASYNC_FUNCTIONS exact readback differs from the standard catalog");
    }
    Ok(())
}

fn publish_attribute_catalog(ebpf: &mut Ebpf, enabled: bool) -> Result<()> {
    let Some(_) = ebpf.map("ATTR_BOOL_BITS") else {
        if enabled {
            bail!("ATTR_BOOL_BITS is missing from the diagnostic eBPF object");
        }
        return Ok(());
    };
    let expected = if enabled {
        p11scope_ebpf_common::attr_bool::TYPES_AND_BITS
            .into_iter()
            .map(|(attribute, bit)| (attribute, 1u32 << bit))
            .collect::<BTreeMap<_, _>>()
    } else {
        BTreeMap::new()
    };
    let mut bits: HashMap<_, u32, u32> = HashMap::try_from(
        ebpf.map_mut("ATTR_BOOL_BITS")
            .context("ATTR_BOOL_BITS map")?,
    )?;
    for (&attribute, &mask) in &expected {
        bits.insert(attribute, mask, 0)?;
    }
    let bits: HashMap<_, u32, u32> =
        HashMap::try_from(ebpf.map("ATTR_BOOL_BITS").context("ATTR_BOOL_BITS map")?)?;
    let actual = bits.iter().collect::<Result<BTreeMap<_, _>, _>>()?;
    if actual != expected {
        bail!("ATTR_BOOL_BITS exact readback differs from the selected policy");
    }
    Ok(())
}

/// Whether freezing this map must wait until the programs are loaded.
///
/// The verifier constant-folds a constant-offset read from a map that is both
/// `BPF_F_RDONLY_PROG` and frozen, and `array_map_direct_value_addr()` opens
/// with `if (map->max_entries != 1) return -ENOTSUPP;`. That internal errno
/// leaves the kernel unchanged, so `BPF_PROG_LOAD` fails with a bare
/// `os error 524` and a verifier log that simply stops at the offending load.
/// Every kernel takes that path -- the check is unchanged from 5.5 through 7.0,
/// and the defect reproduced on 6.8, 6.17 and 7.0 alike, so this is not a
/// version-gated workaround. Freezing after the load avoids it, and
/// every freeze still precedes attachment, so no probe can observe mutable
/// policy. `TAIL_CALLS` and `PAIR_CALLS` are deferred for their own reason:
/// they are populated with program fds that do not exist until the programs
/// load.
fn defers_freeze_until_loaded(name: &str, meta: &ExactMapMetadata) -> bool {
    name == TAIL_POLICY_MAP
        || name == PAIR_POLICY_MAP
        || (matches!(meta.map_type, MapType::Array)
            && meta.flags & BPF_F_RDONLY_PROG != 0
            && meta.max_entries != 1)
}

fn freeze_published_maps(ebpf: &Ebpf) -> Result<()> {
    for (name, meta) in BASE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) {
            continue;
        }
        let map = ebpf.map(name).with_context(|| format!("{name} map"))?;
        if name == STACK_GUARD_MAP {
            require_empty_stack_guard(map)?;
        }
        freeze_map(name, map)?;
    }
    for (name, meta) in FEATURE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) {
            continue;
        }
        if let Some(map) = ebpf.map(name) {
            freeze_map(name, map)?;
        }
    }
    Ok(())
}

/// STACK_GUARD only exists to be referenced: its one slot must stay empty so
/// the endpoint programs' opt-out tail call can never jump.
pub(crate) fn require_empty_stack_guard(map: &Map) -> Result<()> {
    match program_array_id(STACK_GUARD_MAP, map, 0)? {
        None => Ok(()),
        Some(id) => bail!("{STACK_GUARD_MAP} must stay empty but slot 0 holds program {id}"),
    }
}

/// PAIR_CALLS under a safe policy is never populated: its one slot must read
/// back empty before the freeze, so the never-attached pair continuation
/// cannot be armed later.
fn require_empty_pair_calls(map: &Map) -> Result<()> {
    match program_array_id(PAIR_POLICY_MAP, map, PAIR_CALLS_SECOND_SLOT)? {
        None => Ok(()),
        Some(id) => {
            bail!(
                "{PAIR_POLICY_MAP} must stay empty under a safe policy but slot holds program {id}"
            )
        }
    }
}

fn validate_runtime_map(
    ebpf: &Ebpf,
    name: &str,
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> Result<()> {
    let map = ebpf.map(name).with_context(|| format!("{name} map"))?;
    let data = match map {
        Map::HashMap(map) | Map::PerCpuArray(map) | Map::RingBuf(map) => map,
        other => bail!("refusing unexpected {name} runtime map variant {other:?}"),
    };
    validate_map_metadata(
        name,
        data,
        map_metadata(map_type, key_size, value_size, max_entries, 0),
    )
}

/// DISCOVERY ring bytes for a cgroup or system capture (RB-2). Every exec
/// and thread-group-leader exit in scope produces one 920-byte discovery
/// record; 2 MiB holds about 2,260 of them, the margin a busy host needs
/// between drains, for 2 MiB of locked kernel memory per capture. The
/// compiled ring is the same size, so a named process loads it too.
/// `--ring-bytes` still sizes only EVENTS.
pub(crate) const SHARED_SCOPE_DISCOVERY_BYTES: u32 = 2 * 1024 * 1024;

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

fn embedded_adapter_symbol_matches(symbol: &str, helper: &str) -> bool {
    let Some(path) = symbol.strip_prefix("_RNvC") else {
        return false;
    };
    let path = if let Some(disambiguated) = path.strip_prefix('s') {
        let Some((base62, path)) = disambiguated.split_once('_') else {
            return false;
        };
        if base62.is_empty() || !base62.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return false;
        }
        path
    } else {
        path
    };
    path == format!("13p11scope_ebpf{}{helper}", helper.len())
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

/// Flavor of the embedded Detailed BPF object, probed from its bytes rather
/// than from the Cargo features the observer was built with. `stubbed` is
/// true when object-attribute capture is stubbed (P0); `unsafe_present` is
/// true when the unsafe-unvalidated-metadata decoders are compiled in.
/// Output and policy report the bytes: a stale or mismatched embedded object
/// must never let output claim P0 while the loaded program does FULL reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EmbeddedFlavor {
    pub stubbed: bool,
    pub unsafe_present: bool,
}

/// Why the embedded flavor could not be determined: the object does not
/// parse, or its capture evidence is missing, ambiguous or half-wired.
/// A production refusal, never a panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FlavorProbeError {
    reason: String,
}

impl FlavorProbeError {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    pub(crate) fn reason(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Display for FlavorProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl std::error::Error for FlavorProbeError {}

/// Production byte probe: link the entry root and locate the request
/// reader. The test-only `embedded_object_capture_entry` delegates here;
/// every missing or ambiguous input is an error (a refusal), never a panic.
fn probed_capture_entry(
    mut parsed: aya_obj::Object,
) -> Result<(aya_obj::Function, u32), FlavorProbeError> {
    let reader = "p11_request_cell";
    let mut matches = parsed
        .functions
        .values()
        .filter(|function| function.name == reader);
    let function = matches
        .next()
        .ok_or_else(|| FlavorProbeError::new("embedded Detailed object lacks request reader"))?;
    if matches.next().is_some() {
        return Err(FlavorProbeError::new("ambiguous embedded request reader"));
    }
    let reader_id = parsed
        .btf
        .as_ref()
        .ok_or_else(|| FlavorProbeError::new("embedded object needs original BTF"))?
        .id_by_type_name_kind(reader, aya_obj::btf::BtfKind::Func)
        .map_err(|_| FlavorProbeError::new("embedded request reader needs original BTF FUNC"))?;
    if function.func_info.func_info.len() != 1 {
        return Err(FlavorProbeError::new("ambiguous request function info"));
    }
    if function.func_info.func_info[0].type_id != reader_id {
        return Err(FlavorProbeError::new(
            "request reader function info must bind its original BTF FUNC",
        ));
    }
    let entry = parsed
        .programs
        .get("p11_entry")
        .ok_or_else(|| FlavorProbeError::new("embedded Detailed object lacks entry"))?;
    let key = entry.function_key();
    if parsed
        .functions
        .values()
        .filter(|function| function.name == "p11_entry")
        .count()
        != 1
    {
        return Err(FlavorProbeError::new("ambiguous embedded entry function"));
    }
    if parsed
        .functions
        .get(&key)
        .is_none_or(|function| function.name != "p11_entry")
    {
        return Err(FlavorProbeError::new("ambiguous embedded entry function"));
    }
    let text_sections = parsed
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    // Link only the entry root. Inspect return size independently, so changing
    // a return body cannot fabricate entry-reader reachability.
    parsed.programs.retain(|name, _| name == "p11_entry");
    parsed.relocate_calls(&text_sections).map_err(|error| {
        FlavorProbeError::new(format!("embedded entry calls do not relocate: {error}"))
    })?;
    let entry = parsed
        .functions
        .remove(&key)
        .ok_or_else(|| FlavorProbeError::new("linked entry went missing after relocation"))?;
    Ok((entry, reader_id))
}

/// Production byte probe: link the return root and locate the stable
/// reader. Mirrors `probed_capture_entry`: every missing or ambiguous
/// input is an error (a refusal), never a panic.
fn probed_capture_return(
    mut parsed: aya_obj::Object,
) -> Result<(aya_obj::Function, u32), FlavorProbeError> {
    let reader = "p11_stable_cell";
    let mut matches = parsed
        .functions
        .values()
        .filter(|function| function.name == reader);
    let function = matches
        .next()
        .ok_or_else(|| FlavorProbeError::new("embedded Detailed object lacks stable reader"))?;
    if matches.next().is_some() {
        return Err(FlavorProbeError::new("ambiguous embedded stable reader"));
    }
    let reader_id = parsed
        .btf
        .as_ref()
        .ok_or_else(|| FlavorProbeError::new("embedded object needs original BTF"))?
        .id_by_type_name_kind(reader, aya_obj::btf::BtfKind::Func)
        .map_err(|_| FlavorProbeError::new("embedded stable reader needs original BTF FUNC"))?;
    if function.func_info.func_info.len() != 1 {
        return Err(FlavorProbeError::new("ambiguous stable function info"));
    }
    if function.func_info.func_info[0].type_id != reader_id {
        return Err(FlavorProbeError::new(
            "stable reader function info must bind its original BTF FUNC",
        ));
    }
    let entry = parsed
        .programs
        .get("p11_return")
        .ok_or_else(|| FlavorProbeError::new("embedded Detailed object lacks return"))?;
    let key = entry.function_key();
    if parsed
        .functions
        .values()
        .filter(|function| function.name == "p11_return")
        .count()
        != 1
    {
        return Err(FlavorProbeError::new("ambiguous embedded return function"));
    }
    if parsed
        .functions
        .get(&key)
        .is_none_or(|function| function.name != "p11_return")
    {
        return Err(FlavorProbeError::new("ambiguous embedded return function"));
    }
    let text_sections = parsed
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    // Link only the return root. Inspect entry size independently, so changing
    // an entry body cannot fabricate return-reader reachability.
    parsed.programs.retain(|name, _| name == "p11_return");
    parsed.relocate_calls(&text_sections).map_err(|error| {
        FlavorProbeError::new(format!("embedded return calls do not relocate: {error}"))
    })?;
    let entry = parsed
        .functions
        .remove(&key)
        .ok_or_else(|| FlavorProbeError::new("linked return went missing after relocation"))?;
    Ok((entry, reader_id))
}

/// Production byte probe: whether the linked root reaches its reader
/// through real calls. The entry side links the entry root against the
/// request reader and the return side links the return root against the
/// stable reader; the test-only `embedded_entry_reaches_reader` delegates
/// here: malformed function info is an error, never a panic.
fn probed_entry_reaches_reader(
    entry: &aya_obj::Function,
    reader_id: u32,
) -> Result<bool, FlavorProbeError> {
    use std::ops::Bound::{Excluded, Unbounded};
    let functions: BTreeMap<_, _> = entry
        .func_info
        .func_info
        .iter()
        .map(|info| (info.insn_off as usize, info.type_id))
        .collect();
    if functions.len() != entry.func_info.func_info.len() {
        return Err(FlavorProbeError::new("ambiguous linked function info"));
    }
    if functions.first_key_value().map(|(start, _)| *start) != Some(0) {
        return Err(FlavorProbeError::new(
            "linked entry function info must start at 0",
        ));
    }
    if !functions
        .keys()
        .all(|start| *start < entry.instructions.len())
    {
        return Err(FlavorProbeError::new(
            "linked entry function info out of range",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut pending = vec![0];
    while let Some(start) = pending.pop() {
        if !seen.insert(start) {
            continue;
        }
        let end = functions
            .range((Excluded(start), Unbounded))
            .next()
            .map_or(entry.instructions.len(), |(end, _)| *end);
        for (at, instruction) in entry.instructions.iter().enumerate().take(end).skip(start) {
            if instruction.code == 0x85 && instruction.src_reg() == 1 {
                let target = (at + 1)
                    .checked_add_signed(instruction.imm as isize)
                    .ok_or_else(|| {
                        FlavorProbeError::new("linked entry call target is out of range")
                    })?;
                if !functions.contains_key(&target) {
                    return Err(FlavorProbeError::new(
                        "linked entry call lacks exact function info",
                    ));
                }
                pending.push(target);
            }
        }
    }
    Ok(seen.iter().any(|start| functions[start] == reader_id))
}

/// Production byte probe: stubbed vs wired attribute capture from parsed
/// bytes. The test-only `embedded_object_capture_is_stubbed` delegates
/// here: the return adapter must match exactly, and be stubbed exactly
/// when the entry root does not reach the request reader. A return
/// adapter is stubbed only when it is small (under 300 instructions)
/// and blind (its root never reaches the stable reader): outlining for
/// verifier headroom shrinks wired adapters without unwiring them.
/// Missing, ambiguous or half-wired evidence is an error (a refusal),
/// never a panic.
fn probed_capture_is_stubbed(parsed: aya_obj::Object) -> Result<bool, FlavorProbeError> {
    let mut matches = parsed.functions.values().filter(|function| {
        embedded_adapter_symbol_matches(&function.name, "object_emit_get_attributes")
    });
    let emit = matches
        .next()
        .ok_or_else(|| {
            FlavorProbeError::new("embedded Detailed object has no exact return adapter")
        })?
        .instructions
        .len();
    if matches.next().is_some() {
        return Err(FlavorProbeError::new(
            "embedded Detailed object has several exact return adapters",
        ));
    }
    let (entry, reader_id) = probed_capture_entry(parsed.clone())?;
    let entry_stub = !probed_entry_reaches_reader(&entry, reader_id)?;
    // Big adapters are wired without further evidence (the historical
    // rule); small ones must also prove blindness before they count as
    // stubbed, so an outlined-but-wired adapter cannot misclassify.
    let emit_stub = if emit < 300 {
        let (ret, stable_id) = probed_capture_return(parsed)?;
        !probed_entry_reaches_reader(&ret, stable_id)?
    } else {
        false
    };
    if entry_stub != emit_stub {
        return Err(FlavorProbeError::new(
            "half-wired embedded object: the entry program and the return adapter disagree about attribute capture",
        ));
    }
    Ok(entry_stub)
}

/// Production byte probe: whether the unsafe-unvalidated-metadata decoders
/// are present. Present means every unsafe entry program and every
/// unsafe-only policy map is in the object; absent means none is. Any
/// mixture is half-wired evidence and an error, never a guess.
fn probed_unsafe_is_present(parsed: &aya_obj::Object) -> Result<bool, FlavorProbeError> {
    let mut present = Vec::new();
    let mut absent = Vec::new();
    for name in UNSAFE_PROGRAMS {
        if parsed.programs.contains_key(name) {
            present.push(name);
        } else {
            absent.push(name);
        }
    }
    for (name, _) in FEATURE_POLICY_MAPS {
        if parsed.maps.contains_key(name) {
            present.push(name);
        } else {
            absent.push(name);
        }
    }
    if absent.is_empty() {
        Ok(true)
    } else if present.is_empty() {
        Ok(false)
    } else {
        Err(FlavorProbeError::new(format!(
            "half-wired embedded object (unsafe markers present: {}, absent: {})",
            present.join(","),
            absent.join(",")
        )))
    }
}

/// Probe the flavor of one Detailed object's bytes: parse, then derive
/// stubbed-vs-wired capture and unsafe-decoder presence from the bytes.
/// Unparseable bytes and missing, ambiguous or half-wired evidence are
/// errors (a refusal), never a panic.
pub(crate) fn embedded_flavor_from_bytes(
    object: &[u8],
) -> Result<EmbeddedFlavor, FlavorProbeError> {
    let parsed = aya_obj::Object::parse(object).map_err(|error| {
        FlavorProbeError::new(format!("embedded Detailed object does not parse: {error}"))
    })?;
    let unsafe_present = probed_unsafe_is_present(&parsed)?;
    let stubbed = probed_capture_is_stubbed(parsed)?;
    Ok(EmbeddedFlavor {
        stubbed,
        unsafe_present,
    })
}

static EMBEDDED_FLAVOR: OnceLock<Result<EmbeddedFlavor, FlavorProbeError>> = OnceLock::new();

/// The embedded Detailed object's flavor, parsed once per process and cached.
/// Test builds honor a held override first (see
/// [`hold_embedded_flavor_for_test`]); every other read shares the cache.
pub(crate) fn embedded_flavor() -> Result<EmbeddedFlavor, FlavorProbeError> {
    #[cfg(test)]
    if let Some(overridden) = test_flavor_override() {
        return overridden;
    }
    EMBEDDED_FLAVOR
        .get_or_init(|| embedded_flavor_from_bytes(crate::EBPF_OBJECT))
        .clone()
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

/// The probed flavor must match the build features: a stale or mismatched
/// embedded object refuses with one plain message naming both values.
/// Pure over its argument so tests plant flavors without touching bytes.
pub(crate) fn check_flavor_against_build(probed: EmbeddedFlavor) -> Result<EmbeddedFlavor> {
    let expect_stubbed = cfg!(feature = "stub-object-attributes");
    if probed.stubbed != expect_stubbed {
        let (expected, actual) = if expect_stubbed {
            ("stubbed (P0)", "wired (FULL)")
        } else {
            ("FULL", "stubbed (P0)")
        };
        bail!(
            "embedded BPF object flavor mismatch: build expects {expected} object-attribute capture, embedded bytes are {actual} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)"
        );
    }
    let expect_unsafe = cfg!(feature = "unsafe-unvalidated-metadata");
    if probed.unsafe_present != expect_unsafe {
        let (expected, actual) = if expect_unsafe {
            ("with", "lack")
        } else {
            ("without", "contain")
        };
        bail!(
            "embedded BPF object flavor mismatch: build was compiled {expected} unsafe-unvalidated-metadata, embedded bytes {actual} its decoders (stale or mismatched embedded object; rebuild p11scope from a clean target directory)"
        );
    }
    Ok(probed)
}

/// The cached probed flavor, refused unless it matches the build features.
/// Missing, ambiguous or half-wired evidence refuses here, before any
/// attach or load.
pub(crate) fn checked_embedded_flavor() -> Result<EmbeddedFlavor> {
    match embedded_flavor() {
        Ok(probed) => check_flavor_against_build(probed),
        Err(error) => bail!(
            "cannot determine embedded BPF object flavor: {} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)",
            error.reason()
        ),
    }
}

/// Flavor of one embedded counter bank object, from its parsed bytes.
/// Counter flavors never take the stub or unsafe features, so unsafe
/// decoders present (or half-wired evidence) refuse with the mode named.
/// Only the unsafe dimension is probed — the Detailed stub probe needs
/// the return adapter, which bank objects do not carry — while FULL is
/// the build-construction fact (counter objects are identical across
/// FULL, P0 and unsafe builds) and counter sessions never publish
/// object facts.
pub(crate) fn counter_flavor_from_parsed(
    mode: CounterMode,
    parsed: &aya_obj::Object,
) -> Result<EmbeddedFlavor> {
    match probed_unsafe_is_present(parsed) {
        Ok(false) => Ok(EmbeddedFlavor {
            stubbed: false,
            unsafe_present: false,
        }),
        Ok(true) => bail!(
            "counter BPF object flavor mismatch for --counter-mode {}: embedded bytes contain unsafe-unvalidated-metadata decoders, which counter objects never take (stale or mismatched embedded object; rebuild p11scope from a clean target directory)",
            mode.name()
        ),
        Err(error) => bail!(
            "cannot determine counter BPF object flavor for --counter-mode {}: {} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)",
            mode.name(),
            error.reason()
        ),
    }
}

/// Flavor of one embedded counter bank object, from its bytes: parse,
/// then [`counter_flavor_from_parsed`]. Unparseable bytes refuse with
/// the mode named.
pub(crate) fn checked_counter_flavor(mode: CounterMode, object: &[u8]) -> Result<EmbeddedFlavor> {
    let parsed = aya_obj::Object::parse(object).map_err(|error| {
        anyhow!(
            "cannot determine counter BPF object flavor for --counter-mode {}: {error:#} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)",
            mode.name()
        )
    })?;
    counter_flavor_from_parsed(mode, &parsed)
}

/// Whether a raw errno is the kernel verifier's budget refusal: E2BIG is
/// what BPF_PROG_LOAD returns when the program exceeds the complexity
/// limit. Every other errno keeps its own meaning.
pub(crate) fn is_verifier_budget_errno(errno: Option<i32>) -> bool {
    errno == Some(libc::E2BIG)
}

/// Load-refusal detector for doctor/diagnostics: true only for a genuine
/// BPF program-load refusal on verifier budget (E2BIG from BPF_PROG_LOAD,
/// or ENOSPC when the verifier log fills before the complexity limit).
/// Permission, map-policy, identity and malformed-object failures — and
/// every non-load error — return false and keep their own errors.
pub(crate) fn is_verifier_budget_refusal(error: &aya::programs::ProgramError) -> bool {
    match error {
        aya::programs::ProgramError::LoadError { io_error, .. } => {
            // ENOSPC joins E2BIG only here, at the attach/doctor seam: a
            // too-complex program whose verbose log fills the load buffer
            // first. The shared errno predicate above stays E2BIG-only so
            // the counter mapping keeps rewriting genuine E2BIG alone.
            matches!(io_error.raw_os_error(), Some(libc::E2BIG | libc::ENOSPC))
        }
        _ => false,
    }
}

/// The errno name a verifier-budget load refusal carries for hint text:
/// E2BIG when the program exceeds the complexity limit, ENOSPC when
/// verbose verification logging fills the load log buffer first
/// (observed on 5.15 for an over-budget worker: the same refusal
/// through a different errno). `None` unless
/// `is_verifier_budget_refusal` holds — the one routing — so hints
/// name the real errno without re-classifying.
pub(crate) fn verifier_budget_refusal_errno_name(
    error: &aya::programs::ProgramError,
) -> Option<&'static str> {
    if !is_verifier_budget_refusal(error) {
        return None;
    }
    match error {
        aya::programs::ProgramError::LoadError { io_error, .. } => {
            match io_error.raw_os_error() {
                Some(libc::ENOSPC) => Some("ENOSPC"),
                // The routing above holds, so any other load errno here is E2BIG.
                _ => Some("E2BIG"),
            }
        }
        // Unreachable: non-load errors never classify; stay total anyway.
        _ => None,
    }
}

/// Upper bound for a user-visible native-preparation reason: far below the
/// 16,384-byte `inventory diff` per-string limit.
pub(crate) const NATIVE_PREPARATION_REASON_MAX_BYTES: usize = 1024;

/// Upper bound for a program-load refusal on stderr: the hint plus the
/// fixed `main`/`run` wrappers must still fit the 1024-byte stderr bound
/// (see `stderr_bound_leaves_room_for_hint_and_wrappers`).
pub(crate) const STDERR_LOAD_REFUSAL_MAX_BYTES: usize = 512;

/// Truncate to at most `max` bytes on a char boundary.
pub(crate) fn truncate_to_char_boundary(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// The program a preparation context names, if any:
/// `preparing Inventory: LoadProgram("NAME", MODE)`,
/// `Inventory program NAME`, or a Detailed/counter `loading ...` stage.
/// Bounded and line-local; never a log excerpt.
pub(crate) fn program_name_in_preparation_context(context: &str) -> Option<String> {
    for prefix in ["LoadProgram(\"", "Inventory program "] {
        if let Some(rest) = context.split_once(prefix).map(|(_, rest)| rest) {
            let end = rest
                .find(|c: char| c == '"' || c.is_whitespace() || c.is_control())
                .unwrap_or(rest.len());
            let name = rest[..end].trim();
            if !name.is_empty() && name.len() <= 128 {
                return Some(name.to_string());
            }
        }
    }
    // Detailed and counter loads name the program in `loading ...` stages
    // (`loading {prog}`, `loading {prog} for multi attach`,
    // `loading required raw|typed {prog}`,
    // `loading private counter root {prog}`); only those shapes qualify,
    // so a BTF or object stage never yields a program name.
    if let Some(rest) = context.split_once("loading ").map(|(_, rest)| rest) {
        let line = rest.lines().next().unwrap_or_default();
        let candidate = line.strip_suffix(" for multi attach").unwrap_or(line);
        let candidate = candidate
            .strip_prefix("required raw ")
            .or_else(|| candidate.strip_prefix("required typed "))
            .or_else(|| candidate.strip_prefix("private counter root "))
            .unwrap_or(candidate);
        if !candidate.is_empty()
            && candidate.len() <= 64
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Some(candidate.to_string());
        }
    }
    None
}

/// Short errno name for a load refusal; unknown errnos stay numeric.
pub(crate) fn load_refusal_errno_name(errno: i32) -> Option<&'static str> {
    match errno {
        libc::E2BIG => Some("E2BIG"),
        libc::EACCES => Some("EACCES"),
        libc::EINVAL => Some("EINVAL"),
        libc::EPERM => Some("EPERM"),
        libc::ENOSPC => Some("ENOSPC"),
        libc::EAGAIN => Some("EAGAIN"),
        libc::ENOMEM => Some("ENOMEM"),
        libc::EBUSY => Some("EBUSY"),
        libc::ENOENT => Some("ENOENT"),
        _ => None,
    }
}

/// The verifier's `processed N insns (limit M)` summary, scanned from the
/// log tail where the kernel prints it. Pure parsing: the log itself is
/// never copied into the reason.
pub(crate) fn verifier_processed_counts(log: &str) -> Option<(u64, u64)> {
    let rest = log
        .rfind("processed ")
        .map(|at| &log[at + "processed ".len()..])?;
    let processed: u64 = rest.split_whitespace().next()?.parse().ok()?;
    let limit_key = "insns (limit ";
    let limit_rest = rest
        .find(limit_key)
        .map(|at| &rest[at + limit_key.len()..])?;
    let limit: u64 = limit_rest
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    (processed > 0 && limit > 0).then_some((processed, limit))
}

/// The first program-load refusal in the chain, scanning outermost first:
/// the program a preparation context names, the load errno, and the raw
/// verifier log. `None` when no chain link is a program-load failure.
pub(crate) fn find_program_load_refusal(
    error: &anyhow::Error,
) -> Option<(Option<String>, Option<i32>, String)> {
    let mut program: Option<String> = None;
    let mut refusal: Option<(Option<i32>, String)> = None;
    for cause in error.chain() {
        if let Some(load) = cause.downcast_ref::<aya::programs::ProgramError>() {
            if let aya::programs::ProgramError::LoadError {
                io_error,
                verifier_log,
            } = load
            {
                refusal.get_or_insert((io_error.raw_os_error(), verifier_log.to_string()));
            }
            continue;
        }
        if program.is_none() {
            program = program_name_in_preparation_context(&cause.to_string());
        }
    }
    refusal.map(|(errno, log)| (program, errno, log))
}

/// Named summary of a BPF program-load refusal: the stage, program, errno,
/// and processed count when known, plus a pointer at doctor. The raw log
/// is never embedded; its withheld size is named instead.
pub(crate) fn summarize_program_load_refusal(
    error: &anyhow::Error,
    program: Option<String>,
    errno: Option<i32>,
    log: &str,
) -> String {
    let stage =
        truncate_to_char_boundary(error.to_string().lines().next().unwrap_or_default(), 256);
    let program = program.as_deref().unwrap_or("unknown program");
    let errno_text = match errno {
        Some(errno) => match load_refusal_errno_name(errno) {
            Some(name) => format!("{name} (os error {errno})"),
            None => format!("os error {errno}"),
        },
        None => "unknown errno".to_string(),
    };
    let counts = verifier_processed_counts(log).map_or(String::new(), |(processed, limit)| {
        format!("; verifier processed {processed} insns (limit {limit})")
    });
    let summary = format!(
        "{stage}: program \"{program}\" refused: BPF_PROG_LOAD failed with {errno_text}{counts}; \
         run `p11scope doctor` to diagnose this host ({} verifier-log bytes withheld)",
        log.len()
    );
    truncate_to_char_boundary(&summary, NATIVE_PREPARATION_REASON_MAX_BYTES)
}

/// Bounded, named summary of a native-lane preparation failure for the
/// user-visible gap reason, stderr line, and native-mode error.
///
/// A program-load refusal carries the kernel verifier's full log inside
/// [`aya::programs::ProgramError::LoadError`]; formatting the chain with
/// `{error:#}` once embedded a 267 KiB dump in the gap reason and broke
/// `inventory diff`. This summary names the refusing program, the errno,
/// and the processed count when the chain carries them, points at
/// `p11scope doctor`, and never embeds the raw log. Short failures without
/// a load refusal pass through verbatim.
pub(crate) fn summarize_native_preparation_error(error: &anyhow::Error) -> String {
    match find_program_load_refusal(error) {
        Some((program, errno, log)) => summarize_program_load_refusal(error, program, errno, &log),
        None => {
            let full = format!("{error:#}");
            if full.len() <= NATIVE_PREPARATION_REASON_MAX_BYTES {
                full
            } else {
                let head = truncate_to_char_boundary(
                    full.lines().next().unwrap_or_default(),
                    NATIVE_PREPARATION_REASON_MAX_BYTES / 2,
                );
                format!(
                    "{head} ...({} bytes withheld; run `p11scope doctor` to diagnose this host)",
                    full.len()
                )
            }
        }
    }
}

/// Bounded summary of a program-load refusal for stderr: the stage,
/// program, errno, processed count when known, and a short tail of the
/// verifier log, with the truncation named by the log's original byte
/// count. `None` when the chain carries no program-load refusal, in
/// which case the caller keeps the error untouched.
///
/// The accompanying hint always points at `p11scope doctor`, so this
/// summary spends its budget on the failure itself. Component budgets
/// (stage 64, program 64, errno 29, counts 64, tail 128, naming 56, fixed
/// template 69) keep it within [`STDERR_LOAD_REFUSAL_MAX_BYTES`] by
/// construction; the final truncation is unreachable defense.
pub(crate) fn summarize_load_refusal_for_stderr(error: &anyhow::Error) -> Option<String> {
    let (program, errno, log) = find_program_load_refusal(error)?;
    let stage = truncate_to_char_boundary(error.to_string().lines().next().unwrap_or_default(), 64);
    let program = program.map(|name| truncate_to_char_boundary(&name, 64));
    let program = program.as_deref().unwrap_or("unknown program");
    let errno_text = match errno {
        Some(errno) => match load_refusal_errno_name(errno) {
            Some(name) => format!("{name} (os error {errno})"),
            None => format!("os error {errno}"),
        },
        None => "unknown errno".to_string(),
    };
    let counts = verifier_processed_counts(&log)
        .map(|(processed, limit)| format!("; verifier processed {processed} insns (limit {limit})"))
        .filter(|clause| clause.len() <= 64)
        .unwrap_or_default();
    // The last bytes of the log, escaped to one line: the kernel prints
    // the decisive refusal at the end.
    let mut tail = log.as_str();
    if tail.len() > 128 {
        let mut start = tail.len() - 128;
        while !tail.is_char_boundary(start) {
            start += 1;
        }
        tail = &tail[start..];
    }
    let escaped = crate::render::escape_controls(tail);
    let tail = truncate_to_char_boundary(&escaped, 128);
    let tail_clause = if tail.is_empty() {
        String::new()
    } else {
        format!("; verifier tail: {tail}")
    };
    let naming = if log.len() <= 128 {
        format!("{} verifier-log bytes total", log.len())
    } else {
        format!("{} verifier-log bytes total, tail shown", log.len())
    };
    let summary = format!(
        "{stage}: program \"{program}\" refused: BPF_PROG_LOAD failed with {errno_text}{counts}{tail_clause}; ({naming})"
    );
    Some(truncate_to_char_boundary(
        &summary,
        STDERR_LOAD_REFUSAL_MAX_BYTES,
    ))
}

/// STATS entries the loader creates for this session: a Detailed session
/// loads the plan's sized ceiling (even when it equals the compiled
/// default, a no-op override); counter sessions keep their own fixed
/// STATS, and Inventory plans never reach the Detailed loader.
fn stats_map_slots(policy: crate::plan::AdmissionPolicy, counter_session: bool) -> Option<u32> {
    if counter_session {
        return None;
    }
    match policy {
        crate::plan::AdmissionPolicy::Detailed(budget) => Some(budget.slots()),
        _ => None,
    }
}

/// Host-sized STATS entries for plan-less diagnostic loads, `None` (the
/// compiled ceiling, today's behavior) when the host is unreadable.
fn host_stats_slots() -> Option<u32> {
    crate::capacity::sizing_for_host()
        .map(|sizing| sizing.effective_slots)
        .ok()
}

/// The DISCOVERY ring size this scope loads with.
/// The one loader configuration of the capture object, shared by capture
/// sessions and the uretprobe-hazard self-probe (J-DOSSIER#28): vmlinux BTF
/// for the typed task storage, unsupported map types allowed, and the EVENTS
/// and DISCOVERY rings sized at load.
pub(crate) fn load_capture_object(
    btf: &Btf,
    events_bytes: u32,
    discovery_bytes: u32,
) -> std::result::Result<Ebpf, aya::EbpfError> {
    // The self-probe sizes STATS exactly as a capture does; an unreadable
    // host falls back to the compiled ceiling (a transient diagnostic load).
    let stats_slots = host_stats_slots();
    load_capture_object_with_images(btf, events_bytes, discovery_bytes, false, stats_slots)
}

fn load_capture_object_with_images(
    btf: &Btf,
    events_bytes: u32,
    discovery_bytes: u32,
    full_images: bool,
    stats_slots: Option<u32>,
) -> std::result::Result<Ebpf, aya::EbpfError> {
    load_capture_object_bytes_with_images(
        btf,
        events_bytes,
        discovery_bytes,
        full_images,
        crate::EBPF_OBJECT,
        stats_slots,
        None,
    )
}

fn load_capture_object_bytes_with_images(
    btf: &Btf,
    events_bytes: u32,
    discovery_bytes: u32,
    full_images: bool,
    object: &[u8],
    stats_slots: Option<u32>,
    evidence_start_entries: Option<u32>,
) -> std::result::Result<Ebpf, aya::EbpfError> {
    let full_image_maps = IMAGE_IDENTITY_TICKET_LIMIT as u32;
    let image_maps = if full_images { full_image_maps } else { 1 };
    let mut loader = EbpfLoader::new();
    loader
        .btf(Some(btf))
        .allow_unsupported_maps()
        .map_max_entries("EVENTS", events_bytes)
        .map_max_entries("DISCOVERY", discovery_bytes)
        .map_max_entries("IMAGE_CONTINUITY", image_maps)
        .map_max_entries("IMAGE_TGID_INDEX", image_maps)
        .map_max_entries("IMAGE_QUERY_REQUESTS", if full_images { 1_024 } else { 1 });
    if let Some(slots) = stats_slots {
        loader.map_max_entries("STATS", slots);
        loader.map_max_entries("SLOT_COUNT_ONLY", slots);
    }
    // Journal sessions size the length stash by flag (spec §8.2);
    // objects without the map ignore the override.
    if let Some(entries) = evidence_start_entries {
        loader.map_max_entries("EVIDENCE_START", entries);
    }
    loader.load(object)
}

pub(crate) fn discovery_ring_bytes(scope: &Scope) -> u32 {
    match scope {
        Scope::Pid(_) => p11scope_ebpf_common::DISCOVERY_BYTES,
        Scope::Cgroup { .. } | Scope::System => {
            SHARED_SCOPE_DISCOVERY_BYTES.max(p11scope_ebpf_common::DISCOVERY_BYTES)
        }
    }
}

/// DISCOVERY items moved out of the kernel ring but not yet applied (RB-2).
/// Discovery is *applied* on frames and pause cycles, but the ring is
/// emptied into this FIFO on every capture tick and between startup phases,
/// so a slow frame or a long startup no longer overflows it. Every consumer
/// dequeues through the session, which serves this FIFO first: ring order
/// is preserved and no item is ever dropped here. Staging stops at the
/// shared allowance; beyond it records wait in the kernel ring, where
/// overflow is counted by the producer as ring loss.
#[derive(Default)]
pub(crate) struct DiscoveryStage {
    items: std::collections::VecDeque<events::DiscoveryItem>,
}

/// What one staging call moved: how many items entered the FIFO, and
/// whether staging stopped at the shared allowance with the quantum
/// unspent (the ring still holds whatever it holds; only the next drain
/// settles the FIFO and frees the allowance).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiscoveryStageOutcome {
    pub(crate) staged: usize,
    pub(crate) capacity_blocked: bool,
}

impl DiscoveryStage {
    /// About 3.7 MiB of 920-byte records, more than one full shared-scope
    /// ring.
    pub(crate) const CAPACITY: usize = 4096;

    /// Moves up to `quantum` items from `next` into the FIFO without
    /// letting the FIFO exceed `shared_cap` — the shared 4,096-item
    /// allowance minus whatever the Engine already holds, computed by the
    /// caller. The cap is enforced here, structurally: no caller quantum
    /// can stage past it, and the outcome reports whether the allowance
    /// (rather than the quantum or an empty ring) stopped the move.
    pub(crate) fn stage(
        &mut self,
        quantum: usize,
        shared_cap: usize,
        mut next: impl FnMut() -> Option<events::DiscoveryItem>,
    ) -> DiscoveryStageOutcome {
        let mut staged = 0;
        while staged < quantum && self.items.len() < shared_cap.min(Self::CAPACITY) {
            let Some(item) = next() else {
                return DiscoveryStageOutcome {
                    staged,
                    capacity_blocked: false,
                };
            };
            self.items.push_back(item);
            staged += 1;
        }
        let capacity_blocked =
            staged < quantum && self.items.len() >= shared_cap.min(Self::CAPACITY);
        DiscoveryStageOutcome {
            staged,
            capacity_blocked,
        }
    }

    /// Whether the idle wait polls DISCOVERY beside EVENTS: only while
    /// the staged FIFO plus what the Engine still holds leaves room under
    /// the shared allowance. A snapshot per call: staging past the call
    /// flips the next decision, never the returned set.
    pub(crate) fn poll_discovery(staged_len: usize, engine_held: usize) -> bool {
        staged_len.saturating_add(engine_held) < Self::CAPACITY
    }

    pub(crate) fn pop(&mut self) -> Option<events::DiscoveryItem> {
        self.items.pop_front()
    }

    pub(crate) fn take(&mut self) -> Vec<events::DiscoveryItem> {
        self.items.drain(..).collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }
}

/// Both lazy Session routes create and wire the one retained consumer here.
pub(crate) fn ensure_pid_discovery_consumer_with<S: events::RecordSource>(
    consumer: &mut Option<events::DiscoveryDrain<S>>,
    tap: Option<&PidLifecycleTap>,
    create: impl FnOnce() -> Result<events::DiscoveryDrain<S>>,
) -> Result<bool> {
    let created = consumer.is_none();
    if created {
        let mut drain = create().inspect_err(|_| {
            if let Some(tap) = tap {
                tap.observe_failure();
            }
        })?;
        if let Some(tap) = tap {
            drain
                .attach_pid_lifecycle_tap(tap.clone())
                .map_err(|reason| anyhow!("PID lifecycle consumer: {reason:?}"))?;
        }
        *consumer = Some(drain);
    } else if let Some(tap) = tap {
        consumer
            .as_mut()
            .expect("checked consumer")
            .attach_pid_lifecycle_tap(tap.clone())
            .map_err(|reason| anyhow!("PID lifecycle consumer: {reason:?}"))?;
    }
    Ok(created)
}

fn invalidate_pid_session(pairs: &mut pid_continuity::PairBook, tap: Option<&PidLifecycleTap>) {
    pairs.invalidate_all();
    if let Some(tap) = tap {
        tap.invalidate_terminal();
    }
}

/// The terminal collection's staged branch must refuse continuity before its
/// early return, just as the raw bounded poll does before touching the ring.
pub(crate) fn collect_staged_discovery_to_position<S: events::BoundedRecordSource>(
    staged: &mut DiscoveryStage,
    consumer: &mut events::DiscoveryDrain<S>,
    stop: usize,
    quantum: usize,
) -> Result<(Vec<p11scope_ebpf_common::DiscoveryRecord>, u64, bool, bool)> {
    consumer.invalidate_pid_lifecycle_terminal();
    let mut records = Vec::new();
    let mut malformed = 0u64;
    let mut left = quantum;
    while left > 0 {
        let Some(item) = staged.pop() else {
            break;
        };
        match item {
            events::DiscoveryItem::Record(record) => records.push(record),
            events::DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
        }
        left -= 1;
    }
    if left == 0 {
        return Ok((records, malformed, false, true));
    }
    let (post_q_record, backlog) =
        events::poll_discovery_to_position(consumer, stop, Some(left), |item| {
            match item {
                events::DiscoveryItem::Record(record) => records.push(record),
                events::DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
            }
            std::ops::ControlFlow::Continue(())
        })?;
    Ok((records, malformed, post_q_record, backlog))
}

fn validate_runtime_maps(ebpf: &Ebpf, discovery_bytes: u32) -> Result<()> {
    validate_runtime_map(ebpf, "DISCOVERY", MapType::RingBuf, 0, 0, discovery_bytes)?;
    validate_runtime_map(ebpf, "DISCOVERY_STATE", MapType::Hash, 24, 24, 64)?;
    validate_runtime_map(
        ebpf,
        "COUNTERS",
        MapType::PerCpuArray,
        4,
        8,
        p11scope_ebpf_common::DISCOVERY_COUNTER_CELLS,
    )?;
    validate_runtime_map(
        ebpf,
        "PRODUCED",
        MapType::PerCpuArray,
        4,
        8,
        p11scope_ebpf_common::PRODUCED_CELLS,
    )?;
    validate_runtime_map(ebpf, "PAUSE_PIDS", MapType::Hash, 16, 8, 1)
}

fn expected_programs(unsafe_enabled: bool) -> BTreeSet<&'static str> {
    DEFAULT_PROGRAMS
        .into_iter()
        .chain(
            unsafe_enabled
                .then_some(UNSAFE_PROGRAMS)
                .into_iter()
                .flatten(),
        )
        .collect()
}

fn validate_program_inventory(ebpf: &Ebpf, unsafe_enabled: bool) -> Result<()> {
    validate_program_inventory_with_roots(ebpf, unsafe_enabled, StaticRoots::Detailed)
}

fn validate_program_inventory_with_roots(
    ebpf: &Ebpf,
    unsafe_enabled: bool,
    roots: StaticRoots,
) -> Result<()> {
    let mut expected = expected_programs(unsafe_enabled);
    // The continuity hooks are present in every Detailed object but load
    // before deferred freezes, optionally (`InstanceTracking::prepare`).
    // Both variants of each hook slot are present; one loads per kernel.
    expected.extend(INSTANCE_PROGRAMS.iter().map(|(program, _)| *program));
    expected.insert(instance::COPY_VMA_RET_PROGRAM);
    expected.insert(instance::EXEC_RELEASE_MMAP_PROGRAM);
    expected.insert("p11_image_query");
    expected.extend(selected_detailed::PROGRAMS);
    if roots == StaticRoots::CounterBanks {
        expected.extend(counter_banks::PROGRAMS);
    }
    let actual: BTreeSet<_> = ebpf.programs().map(|(name, _)| name).collect();
    if actual != expected {
        bail!("eBPF program inventory {actual:?} differs from {expected:?}");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionPreparation {
    ValidatePolicy,
    ValidateRuntime,
    ValidateStopGate,
    ValidatePrograms,
    PublishScope,
    PrepareIdentity,
    PublishDescriptors,
    PublishAsync,
    PublishShapes,
    PublishAttributes,
    PublishObjects,
    PublishJournalClasses,
    FreezePublished,
    SelectScope,
    LoadProgram(&'static str),
    LoadImagePrograms,
    LoadCounterPrograms,
    FreezeDeferred(&'static str),
    PublishTailCalls,
    PrepareEventsDomain,
}

// BTF and object creation are prerequisites. This is the single loaded-object
// preparation order used by startup; activation cannot bypass a preparation failure.
fn prepare_session_with(
    object_has_unsafe: bool,
    roots: StaticRoots,
    journal: bool,
    key_sizes: bool,
    mut operation: impl FnMut(SessionPreparation) -> Result<()>,
) -> Result<()> {
    use SessionPreparation::*;
    for step in [
        ValidatePolicy,
        ValidateRuntime,
        ValidateStopGate,
        ValidatePrograms,
        PublishScope,
        PrepareIdentity,
        PublishDescriptors,
        PublishAsync,
        PublishShapes,
        PublishAttributes,
        PublishObjects,
        FreezePublished,
        SelectScope,
    ] {
        // The journal class array is RDONLY_PROG like DESCRIPTORS: userspace
        // fill runs before the published freeze, and only for journal roots.
        if journal && step == FreezePublished {
            operation(PublishJournalClasses)?;
        }
        operation(step)?;
    }
    if journal {
        for name in journal::journal_load_programs(key_sizes) {
            operation(LoadProgram(name))?;
        }
    } else {
        for name in expected_programs(object_has_unsafe) {
            operation(LoadProgram(name))?;
        }
    }
    operation(LoadImagePrograms)?;
    if roots == StaticRoots::CounterBanks {
        operation(LoadCounterPrograms)?;
    }
    for (name, meta) in BASE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) && name != TAIL_POLICY_MAP {
            operation(FreezeDeferred(name))?;
        }
    }
    if journal {
        operation(FreezeDeferred("JOURNAL_CLASSES"))?;
    }
    operation(PublishTailCalls)?;
    operation(PrepareEventsDomain)?;
    Ok(())
}

fn activate_after_preparation_with<T>(
    preparation: Result<()>,
    activate: impl FnOnce() -> Result<T>,
) -> Result<T> {
    preparation?;
    activate()
}

fn publish_tail_calls_with<S>(
    state: &mut S,
    worker_id: u32,
    mut write: impl FnMut(&mut S, u32) -> Result<()>,
    mut read: impl FnMut(&mut S, u32) -> Result<Option<u32>>,
    freeze: impl FnOnce(&mut S) -> Result<()>,
) -> Result<()> {
    write(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;
    let actual_worker = read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;
    if actual_worker != Some(worker_id) {
        bail!(
            "TAIL_CALLS worker exact readback id {actual_worker:?} differs from loaded program {worker_id}"
        );
    }
    let actual_retired = read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;
    if actual_retired.is_some() {
        bail!(
            "TAIL_CALLS retired template-second slot reads back {actual_retired:?}, must stay empty"
        );
    }
    freeze(state)
}

fn publish_pair_calls_with<S>(
    state: &mut S,
    second_id: u32,
    mut write: impl FnMut(&mut S, u32) -> Result<()>,
    mut read: impl FnMut(&mut S, u32) -> Result<Option<u32>>,
    freeze: impl FnOnce(&mut S) -> Result<()>,
) -> Result<()> {
    write(state, PAIR_CALLS_SECOND_SLOT)?;
    let actual_second = read(state, PAIR_CALLS_SECOND_SLOT)?;
    if actual_second != Some(second_id) {
        bail!(
            "PAIR_CALLS template-second exact readback id {actual_second:?} differs from loaded program {second_id}"
        );
    }
    freeze(state)
}

fn publish_and_freeze_tail_calls(ebpf: &mut Ebpf, enabled: bool) -> Result<()> {
    let (worker_fd, worker_id) = {
        let worker: &UProbe = ebpf
            .program("interface_list_worker")
            .context("program interface_list_worker missing from object")?
            .try_into()?;
        (worker.fd()?.try_clone()?, worker.info()?.id())
    };
    publish_tail_calls_with(
        ebpf,
        worker_id,
        |ebpf, slot| {
            let mut tails: ProgramArray<_> =
                ProgramArray::try_from(ebpf.map_mut(TAIL_POLICY_MAP).context("TAIL_CALLS map")?)?;
            tails.set(slot, &worker_fd, 0)?;
            Ok(())
        },
        |ebpf, slot| {
            let map = ebpf.map(TAIL_POLICY_MAP).context("TAIL_CALLS map")?;
            program_array_id(TAIL_POLICY_MAP, map, slot)
        },
        |ebpf| {
            let map = ebpf.map(TAIL_POLICY_MAP).context("TAIL_CALLS map")?;
            freeze_map(TAIL_POLICY_MAP, map)
        },
    )?;
    if !enabled {
        // The unsafe object under a safe policy still carries PAIR_CALLS:
        // prove it empty and freeze it so the never-attached pair
        // continuation cannot be armed later. Default and Inventory objects
        // have no such map (validate_policy_maps proved it absent).
        if let Some(map) = ebpf.map(PAIR_POLICY_MAP) {
            require_empty_pair_calls(map)?;
            freeze_map(PAIR_POLICY_MAP, map)?;
        }
        return Ok(());
    }
    let (second_fd, second_id) = {
        let second: &UProbe = ebpf
            .program("p11_entry_template_second")
            .context("program p11_entry_template_second missing from object")?
            .try_into()?;
        (second.fd()?.try_clone()?, second.info()?.id())
    };
    publish_pair_calls_with(
        ebpf,
        second_id,
        |ebpf, slot| {
            let mut pairs: ProgramArray<_> =
                ProgramArray::try_from(ebpf.map_mut(PAIR_POLICY_MAP).context("PAIR_CALLS map")?)?;
            pairs.set(slot, &second_fd, 0)?;
            Ok(())
        },
        |ebpf, slot| {
            let map = ebpf.map(PAIR_POLICY_MAP).context("PAIR_CALLS map")?;
            program_array_id(PAIR_POLICY_MAP, map, slot)
        },
        |ebpf| {
            let map = ebpf.map(PAIR_POLICY_MAP).context("PAIR_CALLS map")?;
            freeze_map(PAIR_POLICY_MAP, map)
        },
    )
}

/// A pinned provider object changed (its bytes, or the file was replaced
/// or deleted) between the pin and the attach. Typed so the
/// unsupported-environment hint below never dresses it up as a missing
/// privilege: the environment is fine, the provider file moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PinnedProviderChanged;

impl std::fmt::Display for PinnedProviderChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "a pinned provider object changed before attach; refusing to observe changed bytes",
        )
    }
}

impl std::error::Error for PinnedProviderChanged {}

/// The same cause seen by the post-attach recheck: the provider changed
/// while its probes were being attached. Typed like
/// [`PinnedProviderChanged`] so it never gains the environment hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PinnedProviderChangedWhileAttaching;

impl std::fmt::Display for PinnedProviderChangedWhileAttaching {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "a pinned provider object changed while attaching; refusing to observe changed bytes",
        )
    }
}

impl std::error::Error for PinnedProviderChangedWhileAttaching {}

/// Whether one error chain carries a typed changed-provider cause
/// (before or while attaching).
pub(crate) fn is_pinned_provider_changed(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<PinnedProviderChanged>().is_some()
            || cause
                .downcast_ref::<PinnedProviderChangedWhileAttaching>()
                .is_some()
    })
}

/// A kernel/environment that cannot load or attach BPF programs at all
/// fails somewhere in `start_inner` below (map creation, program load,
/// or the mechanism registry step never reaches that far) — never at
/// the per-slot attach loop, which is reached only after those succeed.
/// Every realistic cause at that point is an unsupported-environment
/// one, so every early failure gets an actionable hint appended, naming
/// the concrete things to check instead of leaving a bare syscall error
/// for the operator to diagnose alone. A verifier-budget refusal (E2BIG
/// from a program load, or ENOSPC when the verifier log fills first) is
/// the one exception: it gets the verifier hint, since privileges are
/// not the cause.
pub(crate) const UNSUPPORTED_ENV_HINT: &str = "hint: this usually means the environment cannot load or \
attach BPF programs at all - missing capabilities from the minimal live-capture set \
(CAP_BPF, CAP_CHECKPOINT_RESTORE, CAP_DAC_READ_SEARCH, CAP_PERFMON, CAP_SYS_PTRACE), \
kernel lockdown, an LSM policy or container seccomp profile, missing BPF features \
or BTF (/sys/kernel/btf/vmlinux), or a strict kernel.perf_event_paranoid sysctl. \
See docs/notes/phase5-unsupported.md; `p11scope doctor` names the cause.";

pub(crate) const VERIFIER_BUDGET_HINT: &str = "hint: the kernel's verifier found a p11scope program too \
complex and refused it (E2BIG) - this is a p11scope bug on this kernel, not a privilege \
problem. Report it with the `p11scope doctor` output.";

pub(crate) const VERIFIER_BUDGET_HINT_LOG_EXHAUSTION: &str = "hint: the verifier log filled during a very long check, \
so the load was refused (ENOSPC) - usually the complexity limit; this is a \
p11scope bug on this kernel, not a privilege problem. Report it with the `p11scope doctor` output.";

fn unsupported_environment_context(error: anyhow::Error) -> anyhow::Error {
    // A changed provider file is its own named cause, never an
    // environment that cannot load BPF: no hint.
    if is_pinned_provider_changed(&error) {
        return error;
    }
    let budget_errno = error.chain().find_map(|cause| {
        cause
            .downcast_ref::<aya::programs::ProgramError>()
            .and_then(verifier_budget_refusal_errno_name)
    });
    // A program-load refusal carries the kernel's whole verifier log; the
    // bounded summary replaces the chain before the hint is added, so
    // stderr never dumps the raw log. Any other failure keeps its chain.
    let error = match summarize_load_refusal_for_stderr(&error) {
        Some(summary) => anyhow::anyhow!("{summary}"),
        None => error,
    };
    match budget_errno {
        Some("ENOSPC") => error.context(VERIFIER_BUDGET_HINT_LOG_EXHAUSTION),
        Some(_) => error.context(VERIFIER_BUDGET_HINT),
        None => error.context(UNSUPPORTED_ENV_HINT),
    }
}

fn read_pid_health_with(
    ebpf: &Ebpf,
    health: &mut pid_continuity::OwnerHealth,
    prepared_owner_limit: u64,
    tap: &PidLifecycleTap,
) -> std::result::Result<u64, PidContinuityRefusal> {
    let owner = (|| -> Result<ThreadOwnerControl> {
        let control: Array<_, ThreadOwnerControl> =
            Array::try_from(ebpf.map("OWNER_CTL").context("OWNER_CTL map")?)?;
        Ok(control.get(&0, 0)?)
    })()
    .map_err(|_| PidContinuityRefusal::Unavailable);
    let loss = (|| -> Result<u64> {
        let counters: PerCpuArray<_, u64> =
            PerCpuArray::try_from(ebpf.map("COUNTERS").context("COUNTERS map")?)?;
        pid_continuity::checked_discovery_loss(
            counters
                .get(&DISCOVERY_COUNTER_RING_LOSS, 0)?
                .iter()
                .copied(),
        )
        .map_err(|reason| anyhow!("PID continuity loss: {reason:?}"))
    })()
    .map_err(|_| PidContinuityRefusal::Loss);
    health.check(owner, loss, prepared_owner_limit, tap)
}

/// Clear every replaced slot's count-only cell and read it back:
/// only an exact cleared state lets the new link go live. Returns
/// one named refusal per slot that did not clear; those slots must
/// not attach. Objects without the switch (Inventory, counter) or
/// with an unreadable shape clear nothing and refuse nothing: the
/// BPF cell read fails open (unset, so the probes run the cookie
/// descriptor), matching the attach gate.
fn clear_count_only_switches(ebpf: &mut Ebpf, slots: &[Slot]) -> Vec<(u32, String)> {
    let Some(map) = ebpf.map_mut("SLOT_COUNT_ONLY") else {
        return Vec::new();
    };
    let Ok(mut switch) = Array::<_, u32>::try_from(map) else {
        return Vec::new();
    };
    let mut failed = Vec::new();
    for slot in slots {
        let cleared = (|| -> Result<()> {
            switch.set(slot.index, SLOT_COUNT_ONLY_CLEARED, 0)?;
            let read: u32 = switch.get(&slot.index, 0)?;
            anyhow::ensure!(
                read == SLOT_COUNT_ONLY_CLEARED,
                "read back {read}, expected cleared"
            );
            Ok(())
        })();
        if let Err(error) = cleared {
            failed.push((
                slot.index,
                format!(
                    "slot {} refused: cannot clear its count-only switch: {error:#}",
                    slot.index
                ),
            ));
        }
    }
    failed
}

/// A refused attested start, by stage: the journal preparation, the
/// shared session factory (host probe, load, attach), the
/// object-decode freeze, the native domain read, or the seal itself.
/// A seal refusal keeps its inner site; every other stage maps to
/// its own attachment site. Display keeps the underlying chain for
/// the journal gate's finite build reason.
#[derive(Debug)]
pub(crate) enum StartAttestedError {
    JournalPrepare(anyhow::Error),
    SessionFactory(anyhow::Error),
    ObjectDecode(anyhow::Error),
    NativeDomain(anyhow::Error),
    Seal(crate::inventory_semantics::SemanticRefusal),
}

impl std::fmt::Display for StartAttestedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::JournalPrepare(error) => write!(f, "journal prepare refused: {error:#}"),
            Self::SessionFactory(error) => write!(f, "session factory refused: {error:#}"),
            Self::ObjectDecode(error) => write!(f, "object decode refused: {error:#}"),
            Self::NativeDomain(error) => write!(f, "native domain refused: {error:#}"),
            Self::Seal(refusal) => write!(f, "attested semantic attachment refused: {refusal}"),
        }
    }
}

impl std::error::Error for StartAttestedError {}

impl StartAttestedError {
    /// The finite refusal for the lane: the seal's own refusal with
    /// its site, or the failed stage's attachment site.
    pub(crate) fn refusal(&self) -> crate::inventory_semantics::SemanticRefusal {
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        match self {
            Self::JournalPrepare(_) => SemanticRefusal::Attachment(Site::SessionJournalPrepare),
            Self::SessionFactory(_) => SemanticRefusal::Attachment(Site::SessionFactory),
            Self::ObjectDecode(_) => SemanticRefusal::Attachment(Site::SessionObjectDecode),
            Self::NativeDomain(_) => SemanticRefusal::Attachment(Site::SessionNativeDomain),
            Self::Seal(refusal) => *refusal,
        }
    }
}

impl Session {
    fn require_return_probe_admission(&mut self) -> Result<()> {
        crate::uretprobe_hazard::ensure_admission(&mut self.return_probe_admission)
            .map_err(crate::uretprobe_hazard::refusal_error)
    }

    #[cfg(feature = "h6-reexec-diagnostic")]
    pub(crate) fn reexec_diagnostic(&self) -> Option<reexec_diagnostic::Diagnostic> {
        self.reexec_diagnostic.clone()
    }

    pub(crate) const fn capture_policy(&self) -> CapturePolicy {
        self.policy
    }

    #[allow(dead_code)] // Staged for the Session-bound complete counter reader.
    pub(crate) const fn counter_collection_generation(&self) -> NonZeroU64 {
        self.counter_collection_generation
    }

    /// The session's stop-gate mapping.
    pub(crate) fn stop_gate(&self) -> &StopGate {
        &self.stop_gate
    }

    /// Observe this Session's actual producer Q without consuming either
    /// retained ring. A pending result retains all Session ownership.
    #[allow(dead_code)] // No machine/terminal activation in this slice.
    pub(crate) fn observe_collected_finish_q(
        &mut self,
        expected: &SessionDrainProducers,
        grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    ) -> Result<Option<CollectedFinishQ>> {
        let producers = self
            .drain_producers()
            .context("collected Finish Q has no retained native domain")?;
        {
            let owner = CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            };
            validate_collected_finish_q_owner(&owner, expected, grant)?;
            if !owner.gate.quiescent() {
                return Ok(None);
            }
        }
        self.ensure_events_consumer()?;
        self.ensure_discovery_consumer()?;
        let events = self
            .events_consumer
            .as_ref()
            .context("retained EVENTS consumer vanished during Q observation")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("retained DISCOVERY consumer vanished during Q observation")?;
        observe_collected_finish_q_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            expected,
            grant,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected Finish EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
        )
    }

    /// Same retained Session and current native Q only. This is not evidence
    /// of completed drain, clean prefix, process death or detach permission.
    #[allow(dead_code)] // Pending-at-Q forwarding remains inactive in the ordinary driver.
    pub(crate) fn matches_collected_finish_q(&self, q: &CollectedFinishQ) -> bool {
        matches!(self.producer_detach, OwnedProducerDetach::NotStarted)
            && self.stop_gate.quiescent()
            && self
                .drain_producers()
                .as_ref()
                .is_some_and(|producers| q.matches_owner(producers, &self.discovery_domain))
    }

    /// Stamps attach completion with one CLOCK_MONOTONIC read (T2, G-14).
    /// Called once at loop entry, when the session is fully attached; later
    /// discovery-driven attaches do not re-stamp it.
    pub(crate) fn note_attach_complete(&mut self) {
        self.attach_mono_ns = monotonic_ns();
    }

    /// The attach-completion stamp, if the session reached its loop.
    pub(crate) fn attach_mono_ns(&self) -> Option<u64> {
        self.attach_mono_ns
    }

    #[allow(clippy::too_many_arguments)]
    // The attested start threads the shared factory directly now (it
    // carries the journal request `start` pins to `None`); only tests
    // keep the direct constructor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn start(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            None,
            None,
            false,
            false,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
    }

    /// Test-only armed start: like [`Session::start`], but the session
    /// arms in-place count-only narrowing at load, so downgrade tests
    /// exercise the production gate. Production constructors stay
    /// unarmed: downgrade has no production writer yet.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_armed(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            None,
            None,
            false,
            true,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
    }

    /// Direct counter start with default return-probe admission. The Engine
    /// shares `start_for_capture` so it can retain its CLI admission.
    #[allow(dead_code)] // Retain the direct constructor; Engine uses start_for_capture.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_counter(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
        counter: &counter_banks::CounterSpec,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            Some(counter),
            None,
            false,
            false,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
    }

    /// The Engine passes only the authority already warned and recorded by
    /// its CLI preflight. Other factories continue to request default safety.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_for_capture(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
        counter: Option<&counter_banks::CounterSpec>,
        admission: Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
        track_short_lived: bool,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            counter,
            None,
            track_short_lived,
            false,
            require_multi_capable_host(),
            || match admission {
                Some(admission) => Ok(admission),
                None => crate::uretprobe_hazard::admit(None, false),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_selected(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        host: MultiHostVerdict,
        admission: impl FnOnce() -> std::result::Result<
            crate::uretprobe_hazard::ReturnProbeAdmission,
            crate::uretprobe_hazard::Action,
        >,
    ) -> Result<Self> {
        // 6.14 Option B: no factory path starts a counter session
        // with the exe-identity read armed (Detailed objects only).
        if track_short_lived && !policy.allows_track_short_lived() {
            bail!(
                "--track-short-lived arms Detailed captures only; refusing it for counter mode {}",
                policy
                    .counter_mode()
                    .expect("non-Detailed policy here is a counter policy")
                    .name()
            );
        }
        // Count-only arming rides Detailed objects only: counter
        // objects carry no switch cell to gate.
        if count_only_armed && !policy.allows_count_only_armed() {
            bail!(
                "count-only arming needs a Detailed object; refusing it for counter mode {}",
                policy
                    .counter_mode()
                    .expect("non-Detailed policy here is a counter policy")
                    .name()
            );
        }
        let pause_key = pause_key_for(scope, pause_generation.as_ref())?;
        let _host = host?;
        let admission = admission().map_err(crate::uretprobe_hazard::refusal_error)?;
        // Raise before the first link: every return/entry pair burns fds
        // against RLIMIT_NOFILE, and no tracker (the previous raise site)
        // exists yet at attach time. A 1024 soft limit dies near slot 256.
        let _ = crate::process::raise_nofile();
        let SessionBackend { backend, fallback } = select_session_backend(
            selection,
            matches!(scope, Scope::Pid(_)) || selected.is_some(),
            multi_functional_probe,
            kernel_multi_pid_filter,
        )?;
        let started = match Self::start_on_backend(
            plan,
            scope,
            objects,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            &admission,
        ) {
            Ok(session) => Ok((session, fallback)),
            Err(error)
                if selection == BackendSelection::Auto
                    && backend == AttachBackend::Multi
                    && error.downcast_ref::<BackendFallbackRequired>().is_some() =>
            {
                // 48-loaded programs cannot single-attach, so an auto multi
                // attempt the kernel refuses is rebuilt on singles at
                // session granularity; the dropped session detaches every
                // probe it created. Forced multi surfaces the refusal.
                // Only the kernel's refusal, never the context chain (which
                // names the provider path).
                let refusal = error
                    .downcast_ref::<BackendFallbackRequired>()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                let reason = format!("the uprobe-multi attach failed: {refusal}");
                Self::start_on_backend(
                    plan,
                    scope,
                    objects,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    AttachBackend::Singles,
                    selected,
                    counter,
                    journal,
                    track_short_lived,
                    count_only_armed,
                    &admission,
                )
                .map(|session| (session, Some(reason)))
            }
            Err(error) => Err(error),
        };
        let (mut session, fallback) = started?;
        session.selection = selection;
        session.backend_fallback = fallback;
        #[cfg(feature = "h6-reexec-diagnostic")]
        {
            session.reexec_diagnostic = reexec_diagnostic::Diagnostic::selected(
                matches!(scope, Scope::Pid(_)),
                selection == BackendSelection::Singles,
            );
        }
        Ok(session)
    }

    /// The receipt is minted from this new Session's maps and retained links;
    /// the caller supplies only the coordinator's move-only accepted subset.
    /// Every stage maps to the typed error: a refused seal keeps its inner
    /// refusal (with its site) instead of collapsing to a bare code.
    pub(crate) fn start_attested(
        subset: crate::inventory_semantics::AttestedSubset,
        scope: &Scope,
        selection: BackendSelection,
        journal: Option<&journal::JournalSpec>,
    ) -> std::result::Result<(Self, AttachedSemanticSet), StartAttestedError> {
        // Gate the journal request before any host probe or load:
        // builds that omit the production object refuse here with the
        // finite build reason. (The preparation re-resolves the same
        // bytes; resolution is side-effect-free.)
        if let Some(spec) = journal {
            spec.prepare()
                .map(|_| ())
                .map_err(StartAttestedError::JournalPrepare)?;
        }
        // Thread through the shared factory directly: `Self::start`
        // pins the journal request to `None`, which would silently
        // drop the opt-in. Defaults match `Self::start` exactly.
        let mut session = Self::start_with_selected(
            subset.plan(),
            scope,
            subset.pins(),
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            selection,
            None,
            None,
            journal,
            false,
            false,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
        .map_err(StartAttestedError::SessionFactory)?;
        // H7 slice D: freeze the receipt-bound object rows before minting
        // the receipt. A readback disagreement refuses the attested
        // session; without verified rows no 608-byte record decodes.
        session.object_decode = Some(
            freeze_object_decode_table(&session.ebpf).map_err(StartAttestedError::ObjectDecode)?,
        );
        let domain = session
            .native_domain()
            .context("Detailed image domain unavailable")
            .map_err(StartAttestedError::NativeDomain)?;
        let attached = seal_attached_subset_native(
            &session.ebpf,
            subset,
            domain,
            session.policy,
            session.semantic_descriptors(),
            &session.retained_static,
            &session.current_static_sides(),
            |object| {
                session
                    .instance
                    .watched(object)
                    .map(|watched| watched.retained_target())
            },
        )
        .map_err(|refusal| {
            StartAttestedError::Seal(seal_refusal_with_instance_cause(
                refusal,
                session.instance.refused_cause(),
            ))
        })?;
        // Only a successful seal retains: the producers drain derives its
        // linkage from this sealed fact. A refused seal keeps no linkage.
        retain_sealed_linkage(&mut session.sealed_journal_linked, &attached);
        Ok((session, attached))
    }

    fn semantic_descriptors(&self) -> Result<Vec<SlotSemantics>> {
        let descriptors: Array<_, SlotSemantics> =
            Array::try_from(self.ebpf.map("DESCRIPTORS").context("DESCRIPTORS map")?)?;
        descriptors
            .iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(anyhow::Error::from)
    }

    fn current_static_sides(&self) -> BTreeSet<StaticEndpoint> {
        current_static_sides_from(&self.links)
    }

    /// Required slots whose `SLOT_COUNT_ONLY` cell reads set: the
    /// attested revalidation admits a retained slot narrowed to
    /// count-only exactly on these. Only slots whose retained entry
    /// differs from the plan slot pay the cell read: the sole
    /// in-tree writer always updates the retained entry with the
    /// switch, so no committed downgrade hides behind an identical
    /// entry. A set switch under an identical retained entry is also
    /// reachable through `downgrade_in_place`'s own refused commit —
    /// the write landed, the read-back failed or disagreed, and the
    /// retained entry stayed semantic — so refused slots are tracked
    /// in `count_only_disputed` and unioned below with zero extra
    /// cell reads; a retry reads already-set and stays disputed.
    /// Pure out-of-band writes (no in-session downgrade observed
    /// them) remain Packet 2 scope with the never-cleared switch. A
    /// missing/unreadable map reads as none set — no downgrade could
    /// have committed without it — and an unreadable cell keeps its
    /// strict equality check.
    fn count_only_switched(&self, attached: &AttachedSemanticSet) -> BTreeSet<u32> {
        let mut switched = BTreeSet::new();
        let gate: Option<Array<_, u32>> = self
            .ebpf
            .map("SLOT_COUNT_ONLY")
            .and_then(|map| Array::try_from(map).ok());
        let Some(gate) = gate else {
            return switched;
        };
        let plan = attached.subset.plan();
        for required in attached.subset.required().values() {
            for index in required {
                let (Some(retained), Some(slot)) = (
                    self.retained_static.get(index),
                    plan.slots.get(*index as usize),
                ) else {
                    continue;
                };
                if retained.slot == *slot {
                    continue;
                }
                if gate.get(index, 0).is_ok_and(|cell| cell != 0) {
                    switched.insert(*index);
                }
            }
        }
        // Refused commits and observed set cells dispute attestation
        // without another map read: the identical-entry fast path
        // above never names them, but the I3 guard must still see
        // them.
        switched.extend(self.count_only_disputed.iter().copied());
        switched
    }

    pub(crate) fn validate_semantic_set(&self, attached: &AttachedSemanticSet) -> Result<()> {
        let domain = self
            .native_domain()
            .context("Detailed image domain unavailable")?;
        let switched = self.count_only_switched(attached);
        attached
            .validate_with(
                domain,
                self.policy,
                self.semantic_descriptors(),
                &self.retained_static,
                &self.current_static_sides(),
                |object| {
                    self.instance
                        .watched(object)
                        .map(|watched| watched.retained_target())
                },
                &switched,
            )
            .map_err(|reason| anyhow!("attested semantic attachment refused: {reason}"))
    }

    /// `p11scope: timing: startup …` load/attach split (startup T1):
    /// `-v`-only. Counter sessions skip the static attach (`n/a`).
    fn startup_session_split_line(load_ms: Option<u64>, static_attach_ms: Option<u64>) -> String {
        fn ms(value: Option<u64>) -> String {
            match value {
                Some(ms) => format!("{ms}ms"),
                None => "n/a".to_string(),
            }
        }
        format!(
            "p11scope: timing: startup session_load={} static_attach={}",
            ms(load_ms),
            ms(static_attach_ms)
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_on_backend(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        admission: &crate::uretprobe_hazard::ReturnProbeAdmission,
    ) -> Result<Self> {
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChanged.into());
        }
        // The loaded STATS map follows the plan's sized Detailed ceiling,
        // so admission and the kernel table cannot disagree.
        let stats_slots = stats_map_slots(plan.admission_policy(), counter.is_some());
        let ms = |start: Option<u64>, end: Option<u64>| match (start, end) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        let load_start = monotonic_ns();
        let mut session = Self::start_inner(
            scope,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            stats_slots,
        )
        .map_err(|error| {
            if counter.is_some() {
                counter_banks::map_counter_start_error(error)
            } else {
                unsupported_environment_context(error)
            }
        })?;
        let load_end = monotonic_ns();
        session.return_probe_admission = Some(admission.clone());
        #[cfg(test)]
        crate::first_use_probe::discovery_loss(
            crate::first_use_probe::DiscoveryStage::LifecycleActive,
            &session,
        );
        // Counter sessions stage banks through the Engine after start; the
        // bank guard refuses Detailed slot attach once banks exist.
        let static_attach_ms = if policy.counter_mode().is_none() {
            let attach_start = monotonic_ns();
            session
                // Watches cannot have ended before the initial attach (ends
                // happen at capture end or on detected change, both after
                // start), so the start path enforces an empty ended set.
                .attach_plan(plan, objects, &BTreeSet::new())
                .map_err(unsupported_environment_context)?;
            ms(attach_start, monotonic_ns())
        } else {
            None
        };
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_session_split_line(ms(load_start, load_end), static_attach_ms)
            );
        }
        // The lifecycle producers ran through the whole static attach: stage
        // what they produced before the Engine's per-view phases (RB-2).
        // The Engine holds nothing yet; whatever does not fit waits in the
        // kernel ring for the next staging call after the first batch.
        session.stage_discovery(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM, 0)?;
        // The error path drops `session`, which detaches every probe.
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChangedWhileAttaching.into());
        }
        #[cfg(test)]
        crate::first_use_probe::discovery_loss(
            crate::first_use_probe::DiscoveryStage::StaticAttached,
            &session,
        );
        Ok(session)
    }

    /// Exercises the real embedded object, policy maps, program inventory,
    /// requested scope, process-creation boundary, and exec/exit links. Dropping the local
    /// session detaches every link before this finite result is returned.
    pub(crate) fn preflight(scope: &Scope) -> Result<AttachPreflight> {
        let session = Self::start_inner(
            scope,
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            AttachBackend::Singles,
            None,
            None,
            None,
            false,
            false,
            host_stats_slots(),
        )?;
        Ok(AttachPreflight {
            lifecycle: session.lifecycle_tracking_unavailable.is_none(),
            scope: session.process_creation_tracking_unavailable.is_none(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
    ) -> Result<Self> {
        let (mut session, prepared_instance) = Self::prepare_inner_unlinked(
            scope,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            stats_slots,
        )?;
        *session.links = activate_after_preparation_with(Ok(()), || {
            attach_lifecycle_with(
                &mut session.ebpf,
                Self::attach_lifecycle_program,
                |ebpf, _, link| detach_registered_link(ebpf, link),
            )
        })?;
        // Preserve ordinary activation order: mandatory lifecycle first,
        // then image continuity, and endpoint attachment only afterwards.
        session.trace_coverage =
            detailed_identity::TraceCoverage::after_activation(scope, monotonic_ns());
        session.instance = InstanceTracking::start(
            &mut session.ebpf,
            &session.image_coverage,
            prepared_instance,
        );
        Ok(session)
    }

    fn attach_lifecycle_program(ebpf: &mut Ebpf, program: &'static str) -> Result<RegisteredLink> {
        if program == "task_newtask" {
            let hook: &mut BtfTracePoint = ebpf
                .program_mut(program)
                .context("required task_newtask program")?
                .try_into()?;
            Ok(RegisteredLink::BtfTracePoint {
                program,
                id: hook.attach()?,
            })
        } else {
            let hook: &mut RawTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("required raw {program} program"))?
                .try_into()?;
            Ok(RegisteredLink::RawTracePoint {
                program,
                id: hook.attach(program)?,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_inner_unlinked(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
    ) -> Result<(Self, instance::PreparedInstanceTracking)> {
        match (counter, journal) {
            (None, None) => Self::prepare_inner_unlinked_with_object(
                scope,
                policy,
                pause_key,
                ring_bytes,
                owned_child,
                backend,
                selected,
                None,
                None,
                track_short_lived,
                count_only_armed,
                stats_slots,
            ),
            (Some(spec), None) => {
                let prepared = spec.prepare(backend)?;
                Self::prepare_inner_unlinked_with_object(
                    scope,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    backend,
                    selected,
                    Some(prepared),
                    None,
                    track_short_lived,
                    count_only_armed,
                    stats_slots,
                )
            }
            (None, Some(spec)) => {
                let prepared = spec.prepare()?;
                Self::prepare_inner_unlinked_with_object(
                    scope,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    backend,
                    selected,
                    None,
                    Some(prepared),
                    track_short_lived,
                    count_only_armed,
                    stats_slots,
                )
            }
            (Some(_), Some(_)) => {
                bail!("journal preparation refuses alongside counter preparation: select one")
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "private common preparation adds a closed unselected object profile"
    )]
    fn prepare_inner_unlinked_with_object(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<counter_banks::CounterPreparation<'_>>,
        journal: Option<journal::JournalPreparation<'_>>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
    ) -> Result<(Self, instance::PreparedInstanceTracking)> {
        if counter.is_some() && journal.is_some() {
            bail!("journal preparation refuses alongside counter preparation: select one");
        }
        // The bytes rule before anything loads or attaches: a stale or
        // mismatched embedded object refuses here with both values named.
        // Counter sessions check their own object's flavor, never the
        // Detailed bytes, and journal sessions check the journal pair.
        let flavor = match (policy.counter_mode(), journal.as_ref()) {
            (Some(mode), None) => {
                let prepared = counter
                    .as_ref()
                    .context("counter policy requires its preparation")?;
                checked_counter_flavor(mode, prepared.object)?
            }
            (None, None) => checked_embedded_flavor()?,
            (None, Some(prepared)) => journal::checked_journal_flavor(prepared.object)?,
            (Some(_), Some(_)) => {
                bail!("journal preparation refuses alongside counter preparation: select one")
            }
        };
        if policy.uses_unsafe_decoders() && !flavor.unsafe_present {
            bail!("unsafe-unvalidated-metadata policy is absent from this eBPF object");
        }
        // One dynamic-attach decision for the load flags below and every
        // later dynamic attach, so they cannot disagree. Singles sessions
        // never run the pid-filter probe (forced singles probes nothing);
        // multi sessions ask the cached functional probe.
        let dynamic_multi = match backend {
            AttachBackend::Multi => dynamic_multi_links(backend, kernel_multi_pid_filter().is_ok()),
            AttachBackend::Singles => false,
        };
        let counter_collection_generation = counter_generation::allocate()?;
        // `--ring-bytes` resizes the EVENTS ringbuf at load (aya rounds to a
        // page-sized power of two like libbpf); omission resolves to the
        // baked-in default, which is a no-op override of the ELF value.
        // The required vmlinux BTF parse populates the process-wide
        // host_btf cache, so no budgeted job tick pays the cold sysfs
        // re-read, parse, or selector scan.
        let host =
            host_btf::shared().context("loading required vmlinux BTF for typed task_newtask")?;
        let domain = if policy.wants_instance_hooks() {
            Some(capture::NativeDomainId::try_mint()?)
        } else {
            None
        };
        let roots = if counter.is_some() {
            StaticRoots::CounterBanks
        } else {
            StaticRoots::Detailed
        };
        // Journal sessions reuse Detailed roots: the journal object retains
        // every ordinary program and map, with the entry/return pair
        // swapped. The flavor check above already refused a counter/journal
        // combination, so at most one preparation selects here.
        let object = match journal.as_ref() {
            Some(prepared) => prepared.object,
            None => counter
                .as_ref()
                .map_or(crate::EBPF_OBJECT, |prepared| prepared.object),
        };
        // A journal (Joint) capture holds the joint-sized EVENTS ring
        // (currently equal to the default, never smaller): its START and
        // END records cost about 0.86 KiB a call, and the ring is read only
        // between seals. An aggregate (metrics/counter) capture writes no
        // per-call record and keeps 4 MiB; every other capture keeps the
        // default. The disclosure uses the same resolver.
        let events_bytes =
            crate::run::resolve_capture_ring_bytes(policy, journal.is_some(), ring_bytes);
        // The stash reservation follows the flag (spec §8.2): journal
        // sessions override `EVIDENCE_START` to full or one row; other
        // objects carry no such map and ignore the override.
        let evidence_start_entries = journal
            .as_ref()
            .map(|prepared| journal::evidence_start_entries(prepared.key_sizes));
        let mut ebpf = load_capture_object_bytes_with_images(
            host.btf(),
            events_bytes,
            discovery_ring_bytes(scope),
            policy.wants_instance_hooks(),
            object,
            stats_slots,
            evidence_start_entries,
        )
        .context("loading BPF object with required task storage")?;
        let native_selection =
            selected_detailed::NativeSelection::publish(&mut ebpf, scope, selected)?;
        let object_has_unsafe = flavor.unsafe_present;
        let unsafe_enabled = object_has_unsafe && policy.uses_unsafe_decoders();
        let generation_token = pause_key.map(|key| key.generation_token);
        let mut uprobe_scope = UProbeScope::AllProcesses;
        let mut stop_gate = None;
        let mut prepared_domain = None;
        let mut prepared_discovery_domain = None;
        let mut root_seed = None;
        let mut image_query = None;
        let mut prepared_instance = None;
        let mut prepared_owner_limit = None;
        let mut unpublished_mechanisms = 0u64;
        // The option served selection above; only the flags reach preparation.
        let key_sizes = journal.as_ref().is_some_and(|prepared| prepared.key_sizes);
        let journal = journal.is_some();
        let preparation =
            prepare_session_with(object_has_unsafe, roots, journal, key_sizes, |step| {
                match step {
                    SessionPreparation::ValidatePolicy => {
                        validate_policy_maps(&ebpf, object_has_unsafe)
                            .context("validating exact policy-map metadata")?;
                        validate_pid_start_tick_map(&ebpf, roots, journal)
                            .context("validating exact PID witness map metadata")?;
                        if journal {
                            journal::validate_journal_maps(&ebpf, key_sizes)
                                .context("validating exact journal map metadata")?;
                        }
                    }
                    SessionPreparation::ValidateRuntime => {
                        validate_runtime_maps(&ebpf, discovery_ring_bytes(scope))
                            .context("validating live-discovery runtime maps")?;
                        image_query::prepare_maps(&ebpf, policy.wants_instance_hooks())?;
                        // The journal object always carries its marker control
                        // map; the birth-marker feature verdict stays Detailed.
                        if !journal {
                            instance::prepare_marker_control(&ebpf, roots)?;
                        } else {
                            journal::prepare_journal_marker_control(&ebpf)?;
                        }
                        selected_detailed::validate_maps(&ebpf)?;
                    }
                    SessionPreparation::ValidateStopGate => {
                        validate_stop_gate(&ebpf).context("stop gate unavailable")?;
                        let data = stop_gate_map_data(&ebpf).context("stop gate unavailable")?;
                        stop_gate = Some(
                            StopGate::from_map_fd(data.fd().as_fd())
                                .context("stop gate unavailable")?,
                        );
                    }
                    SessionPreparation::ValidatePrograms => {
                        (if journal {
                            journal::validate_journal_inventory(&ebpf)
                        } else if roots == StaticRoots::Detailed {
                            validate_program_inventory(&ebpf, object_has_unsafe)
                        } else {
                            validate_program_inventory_with_roots(&ebpf, object_has_unsafe, roots)
                        })
                        .context("validating exact eBPF program inventory")?;
                    }
                    SessionPreparation::PublishScope => {
                        // I4: the witness binds only when the object carries
                        // its map; anything else skips the /proc read. The
                        // selected pin, or the owned child's, anchors the
                        // read against a PID reused during the object load.
                        let pid_start = if crate::scope::reads_pid_witness(
                            scope,
                            ebpf.map("PID_START_TICK").is_some(),
                        ) {
                            let pin = selected.or_else(|| owned_child.map(|child| child.pin()));
                            crate::scope::pid_start_tick_of(scope, pin)
                                .context("publishing scope and capture policy")?
                        } else {
                            None
                        };
                        // A run-tree session publishes the owned child's
                        // pause row beside the cgroup filter; unowned
                        // sessions publish no PID row.
                        crate::scope::publish(
                            &mut ebpf,
                            scope,
                            policy,
                            generation_token,
                            track_short_lived,
                            pid_start,
                            owned_child.map(|child| child.pid()),
                        )
                        .context("publishing scope and capture policy")?;
                        // Count-only arming publishes with the scope,
                        // before CONFIG freezes: armed sessions may
                        // downgrade in place, and only their BPF
                        // entries read the switch cells.
                        if count_only_armed {
                            let mut config: Array<_, u64> =
                                Array::try_from(ebpf.map_mut("CONFIG").context("CONFIG map")?)?;
                            let flags = config.get(&CFG_FLAGS, 0).context("CONFIG flags")?
                                | FLAG_COUNT_ONLY_ARMED;
                            anyhow::ensure!(
                                p11scope_ebpf_common::valid_config(flags),
                                "refusing invalid armed CONFIG {flags:#x}"
                            );
                            config.set(CFG_FLAGS, flags, 0).context("arming CONFIG")?;
                        }
                        debug_assert!(process_creation_capture_enabled(scope, policy));
                    }
                    SessionPreparation::PrepareIdentity => {
                        // Per-object gate (C1): counter sessions load the
                        // gate-free counter object even in gate-1 builds.
                        let gate = identity_gate_required(counter.is_some());
                        prepare_identity(&mut ebpf, scope, owned_child, gate)
                            .context("preparing required image identity and thread ownership")?;
                        // START metadata is immutable. Retain the same validated
                        // capacity-derived limit initialized and read back above.
                        prepared_owner_limit = Some(owner_limit_from_start(&ebpf)?);
                    }
                    SessionPreparation::PublishDescriptors => {
                        let mut semantics: Array<_, SlotSemantics> = Array::try_from(
                            ebpf.map_mut("DESCRIPTORS").context("DESCRIPTORS map")?,
                        )?;
                        publish_descriptors(
                            &mut semantics,
                            |semantics, index, value| {
                                semantics.set(index, value, 0).map_err(anyhow::Error::from)
                            },
                            |semantics| {
                                semantics
                                    .iter()
                                    .collect::<Result<Vec<_>, _>>()
                                    .map_err(anyhow::Error::from)
                            },
                        )
                        .context("publishing DESCRIPTORS")?;
                    }
                    SessionPreparation::PublishAsync => {
                        publish_async_catalog(&mut ebpf).context("publishing ASYNC_FUNCTIONS")?;
                    }
                    SessionPreparation::PublishShapes => {
                        // Embedded defaults with no vendor registry overlay:
                        // every vendor's ids publish by number through the
                        // generic unregistered path. Vendor names live only in
                        // the display-only `vendor_mechanisms` table, which
                        // never gates publication. This binary ships statically
                        // and has no config-file plumbing yet. A future task
                        // can thread a path through here without touching the
                        // publish-before-attach placement.
                        let registry =
                            pkcs11_types::mechanism_registry::MechanismRegistry::load(None)
                                .map_err(|e| anyhow!("loading mechanism registry: {e}"))?;
                        let publication = crate::shapes::publish(&mut ebpf, &registry)
                            .context("publishing MECH_SHAPE")?;
                        unpublished_mechanisms = publication.unpublished;
                    }
                    SessionPreparation::PublishAttributes => {
                        publish_attribute_catalog(&mut ebpf, unsafe_enabled)
                            .context("publishing ATTR_BOOL_BITS")?;
                    }
                    SessionPreparation::PublishObjects => {
                        publish_object_custody_maps(&mut ebpf)
                            .context("publishing OBJECT_DESCRIPTORS")?;
                    }
                    SessionPreparation::PublishJournalClasses => {
                        let mut classes: Array<_, u32> = Array::try_from(
                            ebpf.map_mut("JOURNAL_CLASSES")
                                .context("JOURNAL_CLASSES map")?,
                        )?;
                        journal::publish_journal_classes(
                            &mut classes,
                            |classes, index, value| {
                                classes.set(index, value, 0).map_err(anyhow::Error::from)
                            },
                            |classes| {
                                classes
                                    .iter()
                                    .collect::<Result<Vec<_>, _>>()
                                    .map_err(anyhow::Error::from)
                            },
                        )
                        .context("publishing JOURNAL_CLASSES")?;
                    }
                    SessionPreparation::FreezePublished => {
                        freeze_published_maps(&ebpf).context("freezing published policy maps")?;
                        // I4: the witness content publishes at PublishScope
                        // above; freeze it with the published maps exactly where
                        // the object binds births (the journal object, or a
                        // marker build's Detailed object). Validation already
                        // required the map here, so a miss errors loudly.
                        if roots == StaticRoots::Detailed
                            && pid_witness_expected(journal, cfg!(p11scope_birth_marker))
                        {
                            let map = ebpf.map("PID_START_TICK").context("PID_START_TICK map")?;
                            freeze_map("PID_START_TICK", map)?;
                        }
                    }
                    SessionPreparation::SelectScope => {
                        uprobe_scope = if let Some(pin) = selected {
                            UProbeScope::OneProcess(
                                NonZeroU32::new(pin.pid())
                                    .context("selected pid must be nonzero")?,
                            )
                        } else {
                            match scope {
                                Scope::Pid(pid) => UProbeScope::OneProcess(
                                    std::num::NonZeroU32::new(*pid)
                                        .context("pid must be non-zero")?,
                                ),
                                // Cgroup and system scoping are enforced in BPF, so the
                                // probe itself is process-wide and the CONFIG bit decides.
                                Scope::Cgroup { .. } | Scope::System => UProbeScope::AllProcesses,
                            }
                        };
                    }
                    SessionPreparation::LoadProgram(prog_name) => {
                        if matches!(prog_name, "sched_process_exec" | "sched_process_exit") {
                            let prog: &mut RawTracePoint = ebpf
                                .program_mut(prog_name)
                                .with_context(|| {
                                    format!("program {prog_name} missing from object")
                                })?
                                .try_into()?;
                            prog.load()
                                .with_context(|| format!("loading required raw {prog_name}"))?;
                        } else if prog_name == "task_newtask" {
                            let prog: &mut BtfTracePoint = ebpf
                                .program_mut(prog_name)
                                .context("program task_newtask missing from object")?
                                .try_into()?;
                            prog.load("task_newtask", host.btf())
                                .context("loading required typed task_newtask")?;
                        } else {
                            let prog: &mut UProbe = ebpf
                                .program_mut(prog_name)
                                .with_context(|| {
                                    format!("program {prog_name} missing from object")
                                })?
                                .try_into()?;
                            if loads_with_multi_flag(backend, prog_name, dynamic_multi) {
                                prog.load_multi().with_context(|| {
                                    format!("loading {prog_name} for multi attach")
                                })?;
                            } else {
                                prog.load()
                                    .with_context(|| format!("loading {prog_name}"))?;
                            }
                        }
                    }
                    SessionPreparation::LoadImagePrograms => {
                        if selected.is_some() {
                            selected_detailed::load_bootstrap(&mut ebpf, host.btf())?;
                        }
                        let query_refusal = match domain {
                            Some(domain) => {
                                match image_query::ImageQueryOwner::load(
                                    &mut ebpf,
                                    host.btf(),
                                    domain,
                                    host.supports_pidfd_iter_selector(),
                                ) {
                                    Ok(owner) => {
                                        image_query = Some(owner);
                                        None
                                    }
                                    Err(error) => Some(format!("{error:#}")),
                                }
                            }
                            None => None,
                        };
                        prepared_instance = Some(InstanceTracking::prepare(
                            &mut ebpf,
                            host.btf(),
                            policy,
                            query_refusal,
                        ));
                    }
                    SessionPreparation::LoadCounterPrograms => {
                        counter
                            .as_ref()
                            .context("counter preparation requires its selected profile")?
                            .validate_and_load(&mut ebpf, backend)?;
                    }
                    SessionPreparation::FreezeDeferred(name) => {
                        freeze_map(name, ebpf.map(name).with_context(|| format!("{name} map"))?)
                            .with_context(|| format!("freezing {name}"))?;
                    }
                    SessionPreparation::PublishTailCalls => {
                        publish_and_freeze_tail_calls(&mut ebpf, unsafe_enabled)
                            .context("publishing and freezing tail calls")?;
                    }
                    SessionPreparation::PrepareEventsDomain => {
                        let events_domain = events::EventsDomain::from_events(&ebpf)?;
                        let discovery_domain = events::DiscoveryDomain::from_discovery(&ebpf)?;
                        root_seed = owned_child.map(|child| RootSeed {
                            pin: child.seed_pin(),
                            domain: events_domain.clone(),
                        });
                        prepared_domain = Some(events_domain);
                        prepared_discovery_domain = Some(discovery_domain);
                    }
                }
                Ok(())
            });
        // No producer has been attached yet. A selected attempt takes custody
        // of this complete owner before attaching its first lifecycle link.
        preparation?;
        let events_domain = prepared_domain.expect("preparation established the events domain");
        let discovery_domain =
            prepared_discovery_domain.expect("preparation established the discovery domain");
        let image_coverage = image_query::CoverageControl::new(&ebpf)?;

        let pid_lifecycle = pid_lifecycle_tap_for(
            uprobe_scope,
            owned_child.and_then(|child| NonZeroU32::new(child.pid())),
            &discovery_domain,
        );

        Ok((
            Self {
                return_probe_admission: None,
                stop_gate: stop_gate.expect("preparation established the stop gate"),
                native_selection,
                image_coverage,
                image_query,
                ebpf,
                events_domain,
                events_consumer: None,
                discovery_domain,
                trace_coverage: None,
                trace_proof: None,
                discovery_consumer: None,
                discovery_staged: DiscoveryStage::default(),
                root_seed,
                attach_failures: vec![],
                attach_exhausted: BTreeSet::new(),
                detach_failures: vec![],
                detach_quarantine: BTreeSet::new(),
                quarantine_reasons: BTreeMap::new(),
                producers_detached: false,
                detach_wall_ms: 0,
                attach_mono_ns: None,
                slot_attached_at: BTreeMap::new(),
                key_first_attach: BTreeMap::new(),
                counter_collection_generation,
                successful_static: BTreeSet::new(),
                dynamic_attach_evidence: DynamicAttachEvidence::default(),
                policy,
                embedded_flavor: flavor,
                backend,
                selection: BackendSelection::Auto,
                backend_fallback: None,
                dynamic_multi,
                unpublished_mechanisms,
                uprobe_scope,
                pause_key,
                lifecycle_tracking_unavailable: None,
                process_creation_tracking_unavailable: None,
                retained_static: BTreeMap::new(),
                count_only_disputed: BTreeSet::new(),
                count_only_armed,
                pid_pairs: pid_continuity::PairBook::default(),
                global_retirements: global_retirement::Retirements::default(),
                native_retirement: native_retirement::NativeRetirement::default(),
                deferred_group_slots: BTreeSet::new(),
                submitted_terminal_slots: BTreeSet::new(),
                pid_health: pid_continuity::OwnerHealth::default(),
                prepared_owner_limit: prepared_owner_limit
                    .expect("identity preparation retained exact owner limit"),
                pid_lifecycle,
                links: RevisedLinks::new(),
                instance: InstanceTracking::default(),
                cleanup_worker: Some(CleanupWorker::pre_start()),
                producer_detach: OwnedProducerDetach::NotStarted,
                native_completion_mint: NativeCompletionMint::default(),
                object_decode: None,
                #[cfg(feature = "h6-reexec-diagnostic")]
                reexec_diagnostic: None,
                last_counter_stage_check: None,
                journal,
                key_sizes,
                sealed_journal_linked: None,
                counter_banks: counter
                    .map(|prepared| prepared.banks.with_detail_child_ring_bytes(ring_bytes)),
            },
            prepared_instance.expect("preparation established image program load result"),
        ))
    }

    /// Cumulative EVENTS ring reserve failures (EVIDENCE_RING_LOSS,
    /// all CPUs): records the kernel dropped because the ring was
    /// full. The inventory lane polls this every commit; rises are
    /// disclosed, never silent.
    pub(crate) fn events_ring_loss(&self) -> Result<u64> {
        let evidence: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("EVIDENCE").context("EVIDENCE map")?)?;
        Ok(evidence
            .get(&EVIDENCE_RING_LOSS, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    }

    /// One length-stash counter (all CPUs): a single native map
    /// lookup. The machine charges and deadline-checks each lookup
    /// separately; the plain path reads both back to back.
    fn length_stash_counter(&self, index: &u32) -> Result<u64> {
        let evidence: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("EVIDENCE").context("EVIDENCE map")?)?;
        Ok(evidence
            .get(index, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    }

    /// Cumulative `EVIDENCE_START` insert failures (all CPUs): the
    /// stash map was full, so the call runs without retention.
    pub(crate) fn length_stash_insert_failures(&self) -> Result<u64> {
        self.length_stash_counter(&EVIDENCE_LENGTH_INSERT_FAILURES)
    }

    /// Cumulative stash mismatches (all CPUs): the return's START
    /// stamp disagreed with the retained row; deleted and counted,
    /// never a guessed length.
    pub(crate) fn length_stash_mismatches(&self) -> Result<u64> {
        self.length_stash_counter(&EVIDENCE_LENGTH_STASH_MISMATCHES)
    }

    /// Cumulative length-stash losses (all CPUs): `EVIDENCE_START`
    /// insert failures (the stash map was full, so the call runs
    /// without retention) and stash mismatches (the return's START
    /// stamp disagreed with the retained row; deleted and counted,
    /// never a guessed length). The inventory lane polls these
    /// beside the ring loss; rises are disclosed, never silent.
    pub(crate) fn length_stash_loss(&self) -> Result<(u64, u64)> {
        Ok((
            self.length_stash_insert_failures()?,
            self.length_stash_mismatches()?,
        ))
    }

    /// The live fault/sticky generation cells (INSTANCE_GEN fault,
    /// sticky), for the stuck-transaction diagnostic only: sticky
    /// names a host-wide fork-marking failure, fault counts BPF plus
    /// userspace raises. Test-visible; production behavior never
    /// reads it.
    #[cfg(test)]
    pub(crate) fn instance_fault_cells_for_test(&self) -> Result<(u64, u64)> {
        let maps = self.instance_maps();
        Ok((maps.fault()?, maps.sticky()?))
    }

    pub(crate) fn counter_snapshot(&self) -> Result<CounterSnapshot> {
        let counters: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("COUNTERS").context("COUNTERS map")?)?;
        let read = |index| -> Result<u64> {
            Ok(counters
                .get(&index, 0)?
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        };
        let evidence: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("EVIDENCE").context("EVIDENCE map")?)?;
        let abi_refusals = evidence
            .get(&EVIDENCE_ABI_REFUSALS, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add);
        counter_snapshot_with(read, abi_refusals)
    }

    /// Per-ring submitted totals from the `PRODUCED` map: the kernel
    /// half of the ring cross-check. Read beside [`Self::counter_snapshot`];
    /// a missing or malformed map errors like every other control read.
    pub(crate) fn produced_snapshot(&self) -> Result<ProducedSnapshot> {
        let produced: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("PRODUCED").context("PRODUCED map")?)?;
        produced_snapshot_with(|index| {
            Ok(produced
                .get(&index, 0)?
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        })
    }

    /// One gate-1 `Array` cell, when this build carries the gate and the
    /// loaded object carries the map. A gate-0 session binds nothing; a
    /// malformed map errors like every other control read.
    fn gate_cell<T: aya::Pod>(&self, name: &str) -> Result<Option<T>> {
        if !LOADER_GATE_BUILD {
            return Ok(None);
        }
        let Some(map) = self.ebpf.map(name) else {
            return Ok(None);
        };
        let cell: Array<_, T> = Array::try_from(map).with_context(|| format!("{name} gate map"))?;
        Ok(Some(
            cell.get(&0, 0)
                .with_context(|| format!("{name} gate cell"))?,
        ))
    }

    /// The loader-gate control cell for the snapshot read path. Unpublished
    /// (zero) cells read back as real zero bytes; the snapshot mapping
    /// refuses them honestly.
    pub(crate) fn loader_gate_control(&self) -> Result<Option<LoaderGateControl>> {
        self.gate_cell("LOADER_GATE_CTL")
    }

    /// The published bank-select word for the snapshot read path.
    pub(crate) fn image_bank_select(&self) -> Result<Option<ImageBankSelect>> {
        self.gate_cell("IMAGE_BANK_SELECT")
    }

    /// The bank-B control cell for the snapshot read path. Unpublished
    /// until bank-B preparation lands.
    pub(crate) fn bank_b_control(&self) -> Result<Option<ImageIdentityControl>> {
        self.gate_cell("COOKIE_CTL_B")
    }

    /// The gate rows map for the native acknowledgement: the acknowledgement
    /// wiring arms per-row reuse through it. Borrowed from the session;
    /// `None` wherever the gate is not built in.
    #[allow(dead_code)] // staged: the acknowledgement wiring is the first caller
    pub(crate) fn loader_gate_rows(&self) -> Option<&Map> {
        if !LOADER_GATE_BUILD {
            return None;
        }
        self.ebpf.map("LOADER_GATE")
    }

    fn read_pid_health(&mut self) -> std::result::Result<u64, PidContinuityRefusal> {
        let tap = self
            .pid_lifecycle
            .as_ref()
            .ok_or(PidContinuityRefusal::Unavailable)?;
        read_pid_health_with(
            &self.ebpf,
            &mut self.pid_health,
            self.prepared_owner_limit,
            tap,
        )
    }

    pub(crate) fn mutation_stopped(&self) -> bool {
        self.stop_gate.stop_requested()
            || self.producer_detach.started()
            || self.producers_detached
            || is_quarantine_stopped(&self.detach_quarantine)
            || self.pid_health.terminal()
            || self
                .pid_lifecycle
                .as_ref()
                .is_some_and(|tap| tap.facts().is_err())
    }

    fn pid_attach_baseline(&mut self) -> Option<pid_continuity::AttachBaseline> {
        if !matches!(self.uprobe_scope, UProbeScope::OneProcess(_)) || self.mutation_stopped() {
            return None;
        }
        let loss = self.read_pid_health();
        let fault = self
            .pid_lifecycle
            .as_ref()
            .and_then(|tap| tap.facts().ok())
            .map(|facts| facts.fault_serial);
        let baseline = self.pid_pairs.prepare_baseline(loss, fault);
        if baseline.is_none()
            && let Some(tap) = &self.pid_lifecycle
        {
            tap.observe_failure();
        }
        baseline
    }

    pub(crate) fn physical_gap_summary(&self) -> PhysicalGapSummary {
        global_retirement::merge_summaries(
            self.pid_pairs.gap_summary(),
            self.global_retirements.summary(),
        )
    }

    /// Snapshot the PID-scope exec witness for K0 selected detail:
    /// the broad tap's lifecycle facts, `None` when this session
    /// watches no single original, `Err` when the witness failed.
    /// Read-only; the DISCOVERY drains keep feeding the tap.
    pub(crate) fn pid_lifecycle_facts(
        &self,
    ) -> Result<Option<LifecycleFacts>, PidContinuityRefusal> {
        self.pid_lifecycle
            .as_ref()
            .map(|tap| tap.facts())
            .transpose()
    }

    pub(crate) fn prepare_ended_pid_retirement(
        &self,
        view: &crate::process::ProcessView,
        slots: &[Slot],
    ) -> Option<EndedPidRetirement> {
        if self.mutation_stopped() {
            return None;
        }
        EndedPidRetirement::prepare(
            &self.discovery_domain,
            self.uprobe_scope,
            view,
            slots,
            &self.links,
            &self.retained_static,
        )
    }

    pub(crate) fn bind_exec(
        &self,
        view: &crate::process::ProcessView,
        serial: u64,
        record: &p11scope_ebpf_common::DiscoveryRecord,
    ) -> Option<ExecBinding> {
        if self.mutation_stopped()
            || !matches!(self.uprobe_scope, UProbeScope::OneProcess(pid) if pid.get() == view.pid())
        {
            return None;
        }
        ExecBinding::bind(
            self.pid_lifecycle.as_ref()?,
            &self.discovery_domain,
            view,
            serial,
            record,
        )
    }

    pub(crate) fn prepare_preservation(
        &mut self,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
    ) -> Option<PreservationReceipt> {
        if self.mutation_stopped() {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::Stopped,
                    [None; 4],
                );
            });
            return None;
        }
        let loss = match self.read_pid_health() {
            Ok(loss) => loss,
            Err(_) => {
                reexec_diagnostic::observe!(self, |diag| {
                    diag.note(
                        DiagnosticPhase::Rearm,
                        DiagnosticOutcome::NoHealth,
                        [None; 4],
                    );
                });
                return None;
            }
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::Unavailable,
                    [None; 4],
                );
            });
            return None;
        };
        let Some(receipt) = pairs.prepare(
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            slots,
            ordinary,
            objects,
            loss,
        ) else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoPairs,
                    [
                        Some(slots.len() as u64),
                        Some(ordinary.len() as u64),
                        None,
                        None,
                    ],
                );
            });
            return None;
        };
        let valid = pairs.validate(
            &receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            loss,
            || {
                self.discovery_consumer
                    .as_ref()
                    .map(events::discovery_drain_positions)
            },
        );
        reexec_diagnostic::observe!(self, |diag| {
            diag.note(
                DiagnosticPhase::Rearm,
                if valid {
                    DiagnosticOutcome::Preserved
                } else {
                    DiagnosticOutcome::NoValidation
                },
                [Some(slots.len() as u64), None, None, None],
            );
        });
        valid.then_some(receipt)
    }

    pub(crate) fn prepare_completed_rearm(
        &mut self,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
    ) -> Option<CompletedRearmReceipt> {
        if self.mutation_stopped() {
            return None;
        }
        let loss = self.read_pid_health().ok()?;
        let tap = self.pid_lifecycle.as_ref()?;
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let receipt = pairs.prepare_completed_rearm(
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            slots,
            ordinary,
            objects,
            loss,
        )?;
        let health = &mut self.pid_health;
        let ebpf = &self.ebpf;
        let limit = self.prepared_owner_limit;
        let consumer = &self.discovery_consumer;
        let valid = pairs.validate_completed_rearm(
            &receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            || {
                let loss = read_pid_health_with(ebpf, health, limit, tap).ok()?;
                Some((
                    loss,
                    consumer.as_ref().map(events::discovery_drain_positions)?,
                ))
            },
        );
        (valid && !self.mutation_stopped()).then_some(receipt)
    }

    pub(crate) fn validate_completed_rearm(
        &mut self,
        receipt: &CompletedRearmReceipt,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.mutation_stopped() {
            return false;
        }
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            return false;
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let health = &mut self.pid_health;
        let ebpf = &self.ebpf;
        let limit = self.prepared_owner_limit;
        let consumer = &self.discovery_consumer;
        pairs.validate_completed_rearm(
            receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            || {
                let loss = read_pid_health_with(ebpf, health, limit, tap).ok()?;
                Some((
                    loss,
                    consumer.as_ref().map(events::discovery_drain_positions)?,
                ))
            },
        ) && !self.mutation_stopped()
    }

    pub(crate) fn validate_preservation(
        &mut self,
        receipt: &PreservationReceipt,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.mutation_stopped() {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::Stopped,
                    [None; 4],
                );
            });
            return false;
        }
        let Ok(loss) = self.read_pid_health() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::NoHealth,
                    [None; 4],
                );
            });
            return false;
        };
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::Unavailable,
                    [None; 4],
                );
            });
            return false;
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let valid = pairs.validate(
            receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            loss,
            || {
                self.discovery_consumer
                    .as_ref()
                    .map(events::discovery_drain_positions)
            },
        );
        reexec_diagnostic::observe!(self, |diag| {
            diag.note(
                DiagnosticPhase::Preflight,
                if valid {
                    DiagnosticOutcome::Preserved
                } else {
                    DiagnosticOutcome::NoValidation
                },
                [None; 4],
            );
        });
        valid
    }

    pub(crate) fn preflight_targets(
        &self,
        targets: &[Slot],
        objects: &PinnedObjects,
    ) -> Result<()> {
        // Quarantined indices split out for per-slot failure records at
        // attach; only admitted targets preflight here. A global quarantine
        // refuses the whole batch, as before.
        let (admitted, _) = partition_slots(
            &self.detach_quarantine,
            &self.quarantine_reasons,
            &targets.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        )?;
        preflight_pinned_identity(objects)?;
        let admitted: BTreeSet<u32> = admitted.into_iter().collect();
        for target in targets.iter().filter(|slot| admitted.contains(&slot.index)) {
            objects
                .attach_path_for(target.object)
                .map_err(anyhow::Error::msg)?;
            objects
                .abi_for(target.object)
                .ok_or_else(|| anyhow!("object {:?} has no retained target ABI", target.object))?;
            let _ = attach_cookie(target.index, target.descriptor_index);
        }
        Ok(())
    }

    pub(crate) fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        objects: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure> {
        if !objects
            .check_unchanged()
            .map_err(|error| DynamicLoaderAttachFailure::Provenance(anyhow!(error)))?
        {
            return Err(DynamicLoaderAttachFailure::Provenance(anyhow!(
                "a pinned loader object changed before dynamic attach"
            )));
        }
        if self.has_dynamic_link(context, "dl_debug_state", object, file_offset, cookie) {
            return Ok(false);
        }
        stopped_attachment_admission(self.mutation_stopped(), "dynamic")
            .map_err(DynamicLoaderAttachFailure::Registry)?;
        self.admit_dynamic(context.get(), object, file_offset, cookie)
            .map_err(DynamicLoaderAttachFailure::Registry)?;
        let path = objects
            .attach_path_for(object)
            .map_err(|error| DynamicLoaderAttachFailure::Registry(anyhow!(error)))?;
        let program = "dl_debug_state";
        // Presence and type are checked once for both mechanisms, with the
        // same errors as before: only a kernel refusal degrades the
        // strategy, never a corrupt object.
        {
            let _: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .ok_or(DynamicLoaderAttachFailure::ProgramMissing)?
                .try_into()
                .map_err(|error| {
                    DynamicLoaderAttachFailure::ProgramType(anyhow::Error::from(error))
                })?;
        }
        // Both mechanisms refuse a zero pid (the perf path always has via
        // its scope); the multi link asserts it.
        if pid == 0 {
            return Err(DynamicLoaderAttachFailure::InvalidPid);
        }
        let id = if self.dynamic_multi {
            let fd = record_dynamic_attach_with(
                &mut self.ebpf,
                &mut self.dynamic_attach_evidence,
                true,
                |ebpf| dynamic_multi_attach(ebpf, program, pid, &path, file_offset, cookie, false),
            )
            .map_err(|error| {
                DynamicLoaderAttachFailure::KernelUnavailable(anyhow!(
                    "{program} at object {object:?}+{file_offset:#x}: {error:#}"
                ))
            })?;
            IndividualLinkId::Multi(fd)
        } else {
            let point = UProbeAttachPoint {
                location: UProbeAttachLocation::AbsoluteOffset(file_offset),
                cookie: Some(cookie),
            };
            let probe: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .ok_or(DynamicLoaderAttachFailure::ProgramMissing)?
                .try_into()
                .map_err(|error| {
                    DynamicLoaderAttachFailure::ProgramType(anyhow::Error::from(error))
                })?;
            let scope = UProbeScope::OneProcess(
                std::num::NonZeroU32::new(pid).ok_or(DynamicLoaderAttachFailure::InvalidPid)?,
            );
            let id = record_dynamic_attach_with(
                probe,
                &mut self.dynamic_attach_evidence,
                false,
                |probe| probe.attach([point], &path, scope),
            )
            .map_err(|error| {
                DynamicLoaderAttachFailure::KernelUnavailable(anyhow!(
                    "{program} at object {object:?}+{file_offset:#x}: {}",
                    error_chain(&error)
                ))
            })?;
            IndividualLinkId::Perf(id)
        };
        self.links.push(RegisteredLink::DynamicUProbe {
            program,
            context,
            object,
            file_offset,
            cookie,
            abi: None,
            id,
        });
        Ok(true)
    }

    pub(crate) fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        objects: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)> {
        self.require_return_probe_admission()?;
        let (object, file_offset) = target;
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            bail!("a pinned export object changed before dynamic attach");
        }
        let (entry_program, return_program) = export_programs(abi);
        if self.has_dynamic_link(context, return_program, object, file_offset, cookie) {
            return Ok((false, None));
        }
        // A provider export's hooks go live here: their completion dates
        // pause thread births, stamped on every return path.
        let _attach_window = crate::discovery::pause::hook_attach_window();
        stopped_attachment_admission(self.mutation_stopped(), "dynamic")?;
        self.admit_dynamic(context.get(), object, file_offset, cookie)?;
        let path = objects
            .attach_path_for(object)
            .map_err(anyhow::Error::msg)?;
        if pid == 0 {
            bail!("dynamic export PID must be non-zero");
        }
        let point = || UProbeAttachPoint {
            location: UProbeAttachLocation::AbsoluteOffset(file_offset),
            cookie: Some(cookie),
        };
        let scope = UProbeScope::OneProcess(
            std::num::NonZeroU32::new(pid).context("dynamic export PID must be non-zero")?,
        );
        let dynamic_multi = self.dynamic_multi;
        let mut partial_detach_failures = Vec::new();
        let outcome = attach_dynamic_export_with(
            &mut self.ebpf,
            &mut self.dynamic_attach_evidence,
            dynamic_multi,
            |ebpf, is_return| {
                let program = if is_return {
                    return_program
                } else {
                    entry_program
                };
                if dynamic_multi {
                    return dynamic_multi_attach(
                        ebpf,
                        program,
                        pid,
                        &path,
                        file_offset,
                        cookie,
                        is_return,
                    )
                    .map(IndividualLinkId::Multi)
                    .map_err(|error| {
                        anyhow!("{program} at object {object:?}+{file_offset:#x}: {error:#}")
                    });
                }
                let probe: &mut UProbe = ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing from object"))?
                    .try_into()?;
                probe
                    .attach([point()], &path, scope)
                    .map(IndividualLinkId::Perf)
                    .map_err(|error| {
                        anyhow!(
                            "{program} at object {:?}+{file_offset:#x}: {}",
                            object,
                            error_chain(&error)
                        )
                    })
            },
            |ebpf, return_id| {
                match return_id {
                    IndividualLinkId::Perf(return_id) => {
                        let result = ebpf
                            .program_mut(return_program)
                            .with_context(|| {
                                format!("program {return_program} missing during partial detach")
                            })
                            .and_then(|program| {
                                let probe: &mut UProbe = program.try_into()?;
                                probe.detach(return_id).map_err(Into::into)
                            });
                        if let Err(error) = result {
                            partial_detach_failures
                                .push(format!("detaching partial {return_program}: {error:#}"));
                        }
                    }
                    // A multi link detaches by drop.
                    IndividualLinkId::Multi(fd) => drop(fd),
                }
            },
        );
        // A failed partial detach quarantines this hook's own identity,
        // recorded before the outcome propagates so the failure is kept
        // even when the attach itself fails too.
        for message in partial_detach_failures {
            self.record_detach_failure(
                vec![DetachQuarantine::Dynamic {
                    context: context.get(),
                    object,
                    file_offset,
                    cookie,
                }],
                message,
            );
        }
        let (entry_id, return_id) = outcome?;
        // Register entry first so selective and terminal drains stop new state
        // before removing the matching return consumer.
        self.links.extend(
            [(entry_program, entry_id), (return_program, return_id)].map(|(program, id)| {
                RegisteredLink::DynamicUProbe {
                    program,
                    context,
                    object,
                    file_offset,
                    cookie,
                    abi: Some(abi),
                    id,
                }
            }),
        );
        Ok((true, monotonic_ns()))
    }

    pub(crate) fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool {
        let (_, return_program) = export_programs(abi);
        self.has_dynamic_link(context, return_program, target.0, target.1, cookie)
    }

    pub(crate) fn has_dynamic_link(
        &self,
        context: LoaderContextId,
        program: &'static str,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool {
        self.links.iter().any(|link| {
            matches!(
                link,
                RegisteredLink::DynamicUProbe {
                    program: linked_program,
                    context: linked_context,
                    object: linked_object,
                    file_offset: linked_offset,
                    cookie: linked_cookie,
                    ..
                } if *linked_program == program
                    && *linked_context == context
                    && *linked_object == object
                    && *linked_offset == file_offset
                    && *linked_cookie == cookie
            )
        })
    }

    pub(crate) fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool) {
        if self.native_retirement.collected_blocking() {
            // No snapshot/copy or false acknowledgement of a refused detach.
            return (Vec::new(), true);
        }
        let snapshot = dynamic_export_snapshot_with(&self.links, context, |link| match link {
            RegisteredLink::DynamicUProbe {
                context,
                object,
                file_offset,
                cookie,
                abi,
                ..
            } => (
                *context,
                abi.map(|abi| DynamicExportIdentity {
                    object: *object,
                    file_offset: *file_offset,
                    cookie: *cookie,
                    abi,
                }),
            ),
            RegisteredLink::UProbe { .. }
            | RegisteredLink::MultiUProbe { .. }
            | RegisteredLink::RawTracePoint { .. }
            | RegisteredLink::BtfTracePoint { .. }
            | RegisteredLink::DiagnosticUProbe { .. } => (context, None),
        });
        let failures = self.detach_failures.len();
        let _ = self.detach_links(|link| link.context() == Some(context));
        (snapshot, self.detach_failures.len() != failures)
    }

    /// Attaches every active target that this session has not already linked.
    /// The static `start` wrapper calls this once; live discovery supplies the
    /// same complete plan snapshot later without reloading or republishing maps.
    pub(crate) fn attach_plan(
        &mut self,
        plan: &AttachPlan,
        objects: &PinnedObjects,
        ended: &BTreeSet<crate::plan::AttachKey>,
    ) -> Result<()> {
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChanged.into());
        }
        let targets: Vec<_> = plan
            .slots
            .iter()
            .filter(|slot| plan.is_active(slot.index) && !self.has_slot_link(slot.index))
            .cloned()
            .collect();
        let _ = self.attach_targets(&targets, objects, ended)?;
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChangedWhileAttaching.into());
        }
        Ok(())
    }

    /// Attaches a finite set of fresh slots and returns those whose return link
    /// could not be established. An entry is never attempted for such a slot.
    pub(crate) fn attach_targets(
        &mut self,
        targets: &[Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<crate::plan::AttachKey>,
    ) -> Result<TargetAttachResult> {
        // The call's entry instant: the fallback first-attach begin for a
        // slot whose own attach round has no usable clock
        // (`slot_attach_began`).
        let attach_began_ns = monotonic_ns();
        // No probe attaches after its watch's `until_ns` (packet 6.13,
        // R2-D1-7): ended-watch targets skip (with a stderr note each) so
        // the rest of the batch still attaches. The engine also deactivates
        // ended slots, so reaching here with one is the re-lowered-same-key
        // edge the key-based check exists for.
        let filtered: Vec<Slot>;
        let targets: &[Slot] = if ended.is_empty() {
            targets
        } else {
            filtered = targets
                .iter()
                .filter(|slot| {
                    if ended.contains(&crate::plan::AttachKey::of(slot)) {
                        eprintln!(
                            "p11scope: slot {} not attached: its pre-arm watch ended before this attach",
                            slot.index
                        );
                        false
                    } else {
                        true
                    }
                })
                .cloned()
                .collect();
            &filtered
        };
        if !targets.is_empty() {
            self.require_return_probe_admission()?;
        }
        // Provider hooks go live here: their completion dates pause thread
        // births, stamped on every return path.
        let _attach_window =
            (!targets.is_empty()).then(crate::discovery::pause::hook_attach_window);
        if self.native_retirement.collected_blocking() && targets.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if self
            .counter_banks
            .as_ref()
            .is_some_and(|banks| !banks.permits_link_stage(targets))
        {
            bail!("private counter links require their exact inactive bank transaction");
        }
        let mut requested = BTreeSet::new();
        if let Some(slot) = targets.iter().find(|slot| !requested.insert(slot.index)) {
            bail!("slot {} was requested for attachment twice", slot.index);
        }
        if let Some(slot) = targets.iter().find(|slot| self.has_slot_link(slot.index)) {
            bail!("slot {} already has an owned probe link", slot.index);
        }
        if !targets.is_empty() && self.mutation_stopped() {
            bail!("static attachment refused while Session is stopping or detached");
        }
        if !targets.is_empty() && self.native_retirement.blocking() {
            bail!(
                "static attachment refused while old global native ownership is pending or uncertain"
            );
        }
        if !targets.is_empty() && !self.deferred_group_slots.is_empty() {
            bail!("static attachment refused while a collected group deferral owns removals");
        }
        // A′ attach rule: a set count-only switch refuses a semantic
        // attach at that index; count-only (descriptor 0) stays
        // admitted, so a planner that never re-raises count-only slots
        // keeps working. Objects without the switch (Inventory,
        // counter) or with an unreadable one skip the check and keep
        // today's behavior; an unreadable cell for a present slot
        // refuses that slot, since a semantic attach over a set
        // switch would silently run count-only.
        let mut switch_refused: Vec<(u32, String)> = Vec::new();
        // Objects without the switch (Inventory, counter, today's
        // builds): the absent switch map stays open and the attach
        // keeps today's behavior. A wrong-shaped switch map stays open
        // too: the BPF cell read fails open (unset, so the probes run
        // the cookie descriptor) and skipping keeps userspace coherent
        // with what the probes run. Packet 2 owns this gate.
        let gate: Option<Array<_, u32>> = self
            .ebpf
            .map("SLOT_COUNT_ONLY")
            .and_then(|map| Array::try_from(map).ok());
        if let Some(gate) = gate {
            for slot in targets {
                if slot.descriptor_index == 0 {
                    continue;
                }
                match gate.get(&slot.index, 0) {
                    Ok(0) => {}
                    Ok(_) => switch_refused.push((
                        slot.index,
                        format!(
                            "slot {} refused: count-only switch is set for a semantic attach",
                            slot.index
                        ),
                    )),
                    Err(error) => switch_refused.push((
                        slot.index,
                        format!(
                            "slot {} refused: cannot read its count-only switch: {error:#}",
                            slot.index
                        ),
                    )),
                }
            }
        }
        let switch_targets: Vec<Slot>;
        let switch_failed: Vec<u32>;
        let targets: &[Slot] = if switch_refused.is_empty() {
            switch_failed = Vec::new();
            targets
        } else {
            switch_failed = switch_refused.iter().map(|(index, _)| *index).collect();
            let refused: BTreeSet<u32> = switch_failed.iter().copied().collect();
            self.attach_failures.extend(switch_refused);
            switch_targets = targets
                .iter()
                .filter(|slot| !refused.contains(&slot.index))
                .cloned()
                .collect();
            &switch_targets
        };
        self.pid_pairs.retarget_gap(targets, objects);
        self.global_retirements.select(targets, objects);
        // Quarantined indices fail per slot, with their reason, into the
        // same attach-failures evidence ordinary attach failures use, while
        // unrelated targets proceed; a global quarantine refuses the whole
        // batch, as before.
        let (admitted, quarantined) = partition_slots(
            &self.detach_quarantine,
            &self.quarantine_reasons,
            &targets.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        )?;
        let mut quarantined_failed: Vec<u32> = Vec::new();
        for index in &quarantined {
            let key = DetachQuarantine::Slot(*index);
            let reason = self
                .quarantine_reasons
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "unknown detach failure".to_string());
            self.attach_failures.push((
                *index,
                format!("slot {index} quarantined after detach failure: {reason}"),
            ));
            quarantined_failed.push(*index);
        }
        if admitted.is_empty() {
            quarantined_failed.extend(switch_failed);
            return Ok((quarantined_failed, Vec::new()));
        }
        let admitted_set: BTreeSet<u32> = admitted.into_iter().collect();
        let admitted_targets: Vec<Slot> = targets
            .iter()
            .filter(|slot| admitted_set.contains(&slot.index))
            .cloned()
            .collect();
        let targets: &[Slot] = &admitted_targets;
        let attach_targets: BTreeMap<_, _> = targets
            .iter()
            // By capture-local pinned ID only. There is deliberately no by-path
            // fallback: a target pathname can name a different object here.
            .map(|slot| {
                let path = objects
                    .attach_path_for(slot.object)
                    .map_err(anyhow::Error::msg)?;
                let abi = objects.abi_for(slot.object).ok_or_else(|| {
                    anyhow!("object {:?} has no retained target ABI", slot.object)
                })?;
                Ok((slot.index, (path, abi)))
            })
            .collect::<Result<_>>()?;
        let held_objects: BTreeMap<_, _> = targets
            .iter()
            .map(|slot| slot.object)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|object| (object, objects.retain_inventory_target(object).ok()))
            .collect();
        let prepared_targets: Vec<_> = targets
            .iter()
            .map(|slot| {
                let (path, abi) = &attach_targets[&slot.index];
                RetainedStaticTarget {
                    slot: slot.clone(),
                    path: path.clone(),
                    abi: *abi,
                    held: held_objects
                        .get(&slot.object)
                        .and_then(Option::as_ref)
                        .map(|target| target.share()),
                }
            })
            .collect();
        if self.native_selection.is_some() || self.counter_banks.is_some() {
            // Selected failure cleanup must retain the actual provider closure
            // even if the first endpoint side or a later multi leaf fails.
            for target in &prepared_targets {
                if target.held.is_none() {
                    bail!("selected provider target custody unavailable before attachment");
                }
            }
            for target in &prepared_targets {
                self.retained_static
                    .insert(target.slot.index, target.clone());
            }
        }
        let continuity_baseline = static_attachment_baseline_with(
            self,
            Session::pid_attach_baseline,
            Session::mutation_stopped,
        )?;
        // Ordering I1: watched-file keys and SLOT_FILE before any link.
        self.instance
            .prepare_targets(&mut self.ebpf, targets, objects);
        let scope = self.uprobe_scope;
        let roots = if self.counter_banks.is_some() {
            StaticRoots::CounterBanks
        } else {
            StaticRoots::Detailed
        };
        #[cfg(feature = "h6-reexec-diagnostic")]
        let diagnostic = self.reexec_diagnostic();
        let counter_mode = self
            .counter_banks
            .as_ref()
            .map(|banks| banks.geometry_mode());
        let outcome = if self.backend == AttachBackend::Multi {
            self.attach_targets_multi(
                targets,
                &attach_targets,
                roots,
                self.journal,
                self.key_sizes,
            )?
        } else {
            let ebpf = &mut self.ebpf;
            let links = &mut self.links;
            let pairs = &mut self.pid_pairs;
            // Named once: both scheduler entries below share this link
            // I/O; only the selected roots differ.
            let abi_for = |slot: &Slot| {
                Ok(attach_targets
                    .get(&slot.index)
                    .expect("every selected target has retained pinned facts")
                    .1)
            };
            let attach = |program: &'static str, slot: &Slot, point: UProbeAttachPoint<'static>| {
                let prepared = (|| -> Result<pid_continuity::NativeAttempt<(), anyhow::Error>> {
                    let path = &attach_targets
                        .get(&slot.index)
                        .expect("every selected target has retained pinned facts")
                        .0;
                    let prog: &mut UProbe = ebpf
                        .program_mut(program)
                        .with_context(|| format!("program {program} missing from object"))?
                        .try_into()?;
                    #[cfg(feature = "h6-reexec-diagnostic")]
                    let diagnostic_span =
                        diagnostic
                            .as_ref()
                            .filter(|diag| diag.active())
                            .map(|diag| {
                                diag.begin(
                                    if program == "p11_return"
                                        || program == "p11_return_journal"
                                        || program == "p11_return_journal_length"
                                    {
                                        DiagnosticPhase::NativeReturn
                                    } else {
                                        DiagnosticPhase::NativeEntry
                                    },
                                    [
                                        Some(1),
                                        Some(u64::from(
                                            slot.names.iter().any(|name| name == "C_GetInfo"),
                                        )),
                                        None,
                                        None,
                                    ],
                                )
                            });
                    let attempt = pid_continuity::NativeAttempt::run(
                        pid_continuity::comparable_monotonic_ns,
                        || prog.attach([point], path, scope),
                    );
                    #[cfg(feature = "h6-reexec-diagnostic")]
                    if let Some(span) = diagnostic_span {
                        span.finish_result(&attempt.result);
                    }
                    let result = match attempt.result {
                        Ok(id) => {
                            links.push(RegisteredLink::UProbe {
                                program,
                                slot: slot.index,
                                id,
                                registration: pairs.register(),
                            });
                            Ok(())
                        }
                        Err(error) => Err(static_attach_error(program, slot, error)),
                    };
                    Ok(pid_continuity::NativeAttempt {
                        started_ns: attempt.started_ns,
                        result,
                    })
                })();
                prepared.unwrap_or_else(pid_continuity::NativeAttempt::not_attempted)
            };
            if self.journal {
                attach_targets_observed_with_roots_journal(
                    targets,
                    self.policy,
                    self.embedded_flavor.unsafe_present,
                    roots,
                    counter_mode,
                    true,
                    self.key_sizes,
                    abi_for,
                    attach,
                    |_| monotonic_ns(),
                )?
            } else {
                attach_targets_observed_with_roots(
                    targets,
                    self.policy,
                    self.embedded_flavor.unsafe_present,
                    roots,
                    counter_mode,
                    abi_for,
                    attach,
                    |_| monotonic_ns(),
                )?
            }
        };
        let AttachOutcome {
            successful,
            failures,
            completed,
            continuity_rounds,
            exhausted: _,
            exhausted_slots,
            exhausted_enfile: _,
        } = outcome;
        retain_from_successful(
            &mut self.retained_static,
            targets,
            &attach_targets,
            &successful,
        );
        for target in prepared_targets {
            if let Some(retained) = self.retained_static.get_mut(&target.slot.index) {
                retained.held = target.held;
            }
        }
        let current_sides = self.current_static_sides();
        self.pid_pairs.seal(
            &continuity_rounds,
            continuity_baseline,
            self.pid_lifecycle
                .as_ref()
                .and_then(|tap| tap.facts().ok())
                .map(|facts| facts.fault_serial),
            &self.links,
            &current_sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.global_retirements.seal(
            &continuity_rounds,
            &self.links,
            &current_sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.successful_static.extend(successful);
        let mut failed: Vec<_> = quarantined_failed;
        failed.extend(switch_failed);
        failed.extend(failures.iter().map(|(slot, _)| *slot));
        // Fix6 A3: exhaustion-unfinished slots wait for a retry — they
        // stay in `failed` (partial links still detach) but out of the
        // failure evidence (they never failed). Recorded per call, so a
        // later clean attach clears the set.
        self.attach_exhausted = exhausted_slots;
        self.attach_failures.extend(
            failures
                .into_iter()
                .filter(|(slot, _)| !self.attach_exhausted.contains(slot)),
        );
        reexec_diagnostic::observe!(self, |diag| {
            let sides = self.current_static_sides();
            let paired = self
                .retained_static
                .keys()
                .filter(|slot| {
                    sides.contains(&(**slot, ProbeSide::Entry))
                        && sides.contains(&(**slot, ProbeSide::Return))
                })
                .count();
            diag.note(
                DiagnosticPhase::AttachState,
                DiagnosticOutcome::Ok,
                [
                    Some(targets.len() as u64),
                    Some(failed.len() as u64),
                    Some(completed.len() as u64),
                    Some(paired as u64),
                ],
            );
        });
        #[cfg(test)]
        crate::first_use_probe::attached(&self.events_domain, targets, objects, &completed);
        // Retain the first real per-slot completion stamp per slot (packet
        // 6.13, R2-D1-5): per-provider evidence reads these.
        for (slot, stamp) in &completed {
            if let Some(stamp) = stamp {
                self.slot_attached_at.entry(*slot).or_insert(*stamp);
                if let Some(target) = targets.iter().find(|target| target.index == *slot) {
                    let began = slot_attach_began(&continuity_rounds, *slot, attach_began_ns);
                    self.key_first_attach
                        .entry(crate::plan::AttachKey::of(target))
                        .or_insert((began, *stamp));
                }
            }
        }
        Ok((failed, completed))
    }

    /// Multi half of [`Session::attach_targets`]: regroups the targets by
    /// (attach path, entry program) and attaches one return link plus one
    /// entry link per group over the 48-loaded twins, target-named under
    /// PID scope (probe-gated) and pid-wide otherwise, with the in-BPF
    /// scope filter as defence in depth (see [`multi_link_pid`]). Late
    /// joiners (live discovery) form their own groups and attach as
    /// additional links; the Task 2.3 rebuild covers retirement and
    /// replacement, not coalescing live groups. A kernel without multi
    /// support aborts with
    /// [`BackendFallbackRequired`] (downcastable through anyhow) so
    /// `start` can rebuild the session on singles.
    fn attach_targets_multi(
        &mut self,
        targets: &[Slot],
        attach_targets: &BTreeMap<u32, (PathBuf, ElfAbi)>,
        roots: StaticRoots,
        journal: bool,
        key_sizes: bool,
    ) -> Result<AttachOutcome> {
        let counter_mode = self
            .counter_banks
            .as_ref()
            .map(|banks| banks.geometry_mode());
        let groups = group_static_slots_with_roots(
            targets,
            self.policy,
            self.embedded_flavor.unsafe_present,
            attach_targets,
            roots,
            counter_mode,
            journal,
            key_sizes,
        )?;
        let mut programs: BTreeSet<&'static str> =
            groups.iter().map(|group| group.entry_program).collect();
        programs.extend(groups.iter().map(|group| group.return_program));
        let mut prog_fds = BTreeMap::new();
        for program in programs {
            prog_fds.insert(program, multi_prog_fd(&mut self.ebpf, program)?);
        }
        let pid = multi_link_pid(self.uprobe_scope);
        if roots == StaticRoots::CounterBanks {
            // NativeIo checked the complete grouping/registry envelope before
            // the floor advanced. Its retained extent charge is already in
            // CounterKeepalive and survives even a confirmed clean rollback.
            reserve_counter_multi_link_capacity(&mut self.links, targets.len())
                .map_err(|_| anyhow!("private counter registry capacity refused"))?;
            let slots_by_cookie: BTreeMap<_, _> = groups
                .iter()
                .flat_map(|group| &group.members)
                .map(|member| (member.cookie, member.slot.index))
                .collect();
            let links = &mut self.links;
            let pairs = &mut self.pid_pairs;
            let (_resource_free_bundles, outcome) = attach_target_groups_observed_with(
                &groups,
                |_| monotonic_ns(),
                |program, path, slice, is_return| {
                    let prog_fd = prog_fds
                        .get(program)
                        .copied()
                        .expect("every Counts group side pre-resolved its program fd");
                    let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                    pid_continuity::NativeAttempt::run(
                        pid_continuity::comparable_monotonic_ns,
                        || {
                            retain_counter_multi_leaf(
                                links,
                                pairs,
                                program,
                                slice,
                                &slots_by_cookie,
                                || attach_group(prog_fd, pid, path, &offsets, &cookies, is_return),
                            )
                        },
                    )
                },
            )?;
            // The generic bundles carry only unit acknowledgements. Every
            // acquired FD already belongs to Session, even on a late halt.
            return Ok(outcome);
        }
        if self.native_selection.is_some() {
            let slots_by_cookie: BTreeMap<_, _> = groups
                .iter()
                .flat_map(|group| &group.members)
                .map(|member| (member.cookie, member.slot.index))
                .collect();
            let links = &mut self.links;
            let pairs = &mut self.pid_pairs;
            let (_resource_free_bundles, outcome) = attach_target_groups_observed_with(
                &groups,
                |_| monotonic_ns(),
                |program, path, slice, is_return| {
                    let prog_fd = prog_fds
                        .get(program)
                        .copied()
                        .expect("every selected group side pre-resolved its program fd");
                    let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                    let attempt = pid_continuity::NativeAttempt::run(
                        pid_continuity::comparable_monotonic_ns,
                        || attach_group(prog_fd, pid, path, &offsets, &cookies, is_return),
                    );
                    let result = selected_detailed::multi::retain_success(attempt.result, |fd| {
                        links.push(RegisteredLink::MultiUProbe {
                            program,
                            slots: slice
                                .iter()
                                .map(|(_, cookie)| slots_by_cookie[cookie])
                                .collect(),
                            fds: vec![fd],
                            registration: pairs.register(),
                        });
                    });
                    pid_continuity::NativeAttempt {
                        started_ns: attempt.started_ns,
                        result,
                    }
                },
            )?;
            // Every actual fd is already in Session. Unit bundles can be
            // dropped on any later Unsupported without losing native custody.
            return Ok(outcome);
        }
        let (bundles, outcome) = attach_target_groups_observed_with(
            &groups,
            |_| monotonic_ns(),
            |program, path, slice, is_return| {
                let prog_fd = prog_fds
                    .get(program)
                    .copied()
                    .expect("every group side pre-resolved its program fd");
                let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                    attach_group(prog_fd, pid, path, &offsets, &cookies, is_return)
                })
            },
        )?;
        publish_kept_multi_bundles(
            &mut self.links,
            &mut self.retained_static,
            bundles,
            &[],
            &mut self.pid_pairs,
        );
        Ok(outcome)
    }

    /// In-place count-only downgrade (A′): narrows semantic slots to
    /// count-only on their live links instead of detaching and
    /// reattaching. Each slot keeps its entry/return links on the same
    /// object and offset; only its `SLOT_COUNT_ONLY` cell flips 0->1,
    /// so calls in flight observe no detach/attach window. Every slot
    /// carries the preconditions (the map is present, the slot has a
    /// live link on the unchanged entry program, the retained target
    /// names the same attach key, the old descriptor is semantic and
    /// the new one is count-only); refused slots report their reason
    /// and take today's detach+replace path with its named physical
    /// gap. The switch is written as 1 and read back, and
    /// `retained_static` follows the new slot. Refusals that may
    /// leave the switch set dispute attested revalidation (see
    /// `count_only_disputed`). No link is detached,
    /// no link is attached, and `pid_pairs`/`global_retirements` are
    /// untouched: there is no physical gap to disclose.
    pub fn downgrade_in_place(&mut self, slots: &[Slot]) -> InPlaceDowngradeOutcome {
        let mut outcome = InPlaceDowngradeOutcome::default();
        // Unarmed sessions refuse before any map write: their BPF
        // entries never read the switch, so narrowing would silently
        // disagree with userspace metadata. The caller takes today's
        // detach+replace path instead.
        if !self.count_only_armed {
            for slot in slots {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::SwitchNotArmed));
            }
            return outcome;
        }
        let mut eligible: Vec<Slot> = Vec::new();
        for slot in slots {
            let Some(retained) = self.retained_static.get(&slot.index) else {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::NoRetainedTarget));
                continue;
            };
            if slot.descriptor_index != 0 {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::NewDescriptorNotCountOnly(slot.descriptor_index),
                ));
                continue;
            }
            // Descriptor 0 alone does not make a count-only slot: the
            // new slot's semantics must be COUNT_ONLY too, so
            // userspace metadata and the narrowed BPF slot agree.
            if slot.semantics != SlotSemantics::COUNT_ONLY {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::NewSemanticsNotCountOnly,
                ));
                continue;
            }
            if retained.slot.descriptor_index == 0 {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::OldDescriptorAlreadyCountOnly,
                ));
                continue;
            }
            if crate::plan::AttachKey::of(slot) != crate::plan::AttachKey::of(&retained.slot) {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::AttachKeyChanged));
                continue;
            }
            if !self.has_slot_link(slot.index) {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::NoLiveLink));
                continue;
            }
            // Entry program unchanged: the live entry link is the plain
            // endpoint (or its journal twin) and the count-only slot
            // resolves to the same program. Template/ia32 roots refuse:
            // an unsafe-decoder build takes today's path.
            if self.embedded_flavor.unsafe_present {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::UnsafeDecoderBuild));
                continue;
            }
            let expected_entry = if self.journal {
                journal::journal_entry_program_for_names(
                    slot.descriptor_index,
                    &slot.names,
                    self.key_sizes,
                )
            } else {
                "p11_entry"
            };
            let mut entry_programs = BTreeSet::new();
            for link in self.links.iter() {
                if !link.slots().contains(&slot.index) {
                    continue;
                }
                if let ProducerProgram::UProbe(program) = link.producer()
                    && program.starts_with("p11_entry")
                {
                    entry_programs.insert(program);
                }
            }
            if entry_programs.is_empty() {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::NoLiveEntryLink));
                continue;
            }
            if entry_programs.len() != 1 || !entry_programs.contains(expected_entry) {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::LiveEntryProgramMismatch {
                        expected: expected_entry,
                    },
                ));
                continue;
            }
            let resolved = downgrade_entry_program(
                self.journal,
                &slot.semantics,
                self.policy,
                self.embedded_flavor.unsafe_present,
                retained.abi,
                slot.descriptor_index,
                &slot.names,
                self.key_sizes,
            );
            if resolved != expected_entry {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::ResolvedEntryProgramMismatch {
                        resolved,
                        expected: expected_entry,
                    },
                ));
                continue;
            }
            eligible.push(slot.clone());
        }
        if eligible.is_empty() {
            return outcome;
        }
        let mut switch: Array<_, u32> = match self.ebpf.map_mut("SLOT_COUNT_ONLY") {
            Some(map) => match Array::try_from(map) {
                Ok(switch) => switch,
                Err(error) => {
                    for slot in &eligible {
                        outcome.refused.push((
                            slot.index,
                            InPlaceDowngradeRefusal::SwitchMapShape(format!("{error:#}")),
                        ));
                    }
                    return outcome;
                }
            },
            None => {
                for slot in &eligible {
                    outcome
                        .refused
                        .push((slot.index, InPlaceDowngradeRefusal::NoSwitchMap));
                }
                return outcome;
            }
        };
        for slot in &eligible {
            let current: u32 = match switch.get(&slot.index, 0) {
                Ok(current) => current,
                Err(error) => {
                    outcome.refused.push((
                        slot.index,
                        InPlaceDowngradeRefusal::SwitchRead(format!("{error:#}")),
                    ));
                    continue;
                }
            };
            // Narrowing-only: only 0->1 while the link is live. An
            // already set cell refuses back to today's path instead of
            // writing again.
            if current != 0 {
                outcome
                    .refused
                    .push((slot.index, InPlaceDowngradeRefusal::SwitchAlreadySet));
                continue;
            }
            if let Err(error) = switch.set(slot.index, SLOT_COUNT_ONLY_SET, 0) {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::SwitchWrite(format!("{error:#}")),
                ));
                continue;
            }
            // The cell is written as 1 and read back: only an exact set
            // state commits the downgrade.
            let read: u32 = match switch.get(&slot.index, 0) {
                Ok(read) => read,
                Err(error) => {
                    outcome.refused.push((
                        slot.index,
                        InPlaceDowngradeRefusal::SwitchReadBack(format!("{error:#}")),
                    ));
                    continue;
                }
            };
            if read != SLOT_COUNT_ONLY_SET {
                outcome.refused.push((
                    slot.index,
                    InPlaceDowngradeRefusal::SwitchReadBackMismatch(read),
                ));
                continue;
            }
            if let Some(retained) = self.retained_static.get_mut(&slot.index) {
                retained.slot = slot.clone();
            }
            outcome.downgraded.push(slot.index);
        }
        // A refused commit can leave cell=1 under the unchanged
        // semantic retained entry, identical to the plan slot: the
        // identical-entry fast path would hide it from the
        // switched-semantic refusal, so disputed slots stay named
        // until Packet 2's detach+replace re-establishes them.
        for (index, reason) in &outcome.refused {
            if reason.disputes_attestation() {
                self.count_only_disputed.insert(*index);
            }
        }
        outcome
    }

    /// Applies the attachment half of a descriptor downgrade after the caller
    /// has detached the old links and synchronized semantic consumers. A failed
    /// replacement cannot fall back to the frozen descriptor it replaced.
    pub fn replace_targets(
        &mut self,
        plan: &mut AttachPlan,
        replace: &[Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome> {
        if !replace.is_empty() && self.native_retirement.blocking() {
            bail!("replacement refused while old global native ownership is pending or uncertain");
        }
        if let Some(slot) = replace.iter().find(|slot| self.has_slot_link(slot.index)) {
            bail!(
                "replacement slot {} still has an old link; detach and synchronize it before reattach",
                slot.index
            );
        }
        // A′ reattach rule: a replaced slot's count-only cell clears
        // before its new link goes live, so a downgraded slot index
        // can return to semantic capture. Slots that do not clear
        // refuse like failed fresh targets and never attach.
        let switch_failed = clear_count_only_switches(&mut self.ebpf, replace);
        let replace_filtered: Vec<Slot>;
        let replace: &[Slot] = if switch_failed.is_empty() {
            replace
        } else {
            let refused: BTreeSet<u32> = switch_failed.iter().map(|(index, _)| *index).collect();
            self.attach_failures.extend(switch_failed);
            for slot in replace {
                if refused.contains(&slot.index) {
                    plan.deactivate(slot.index);
                }
            }
            replace_filtered = replace
                .iter()
                .filter(|slot| !refused.contains(&slot.index))
                .cloned()
                .collect();
            &replace_filtered
        };
        // The rebuild replace path has no engine access for the ended-watch
        // set; unreachable in-packet (ends happen at capture end, after all
        // attaches) — mid-capture evaluation threads the real set here.
        let (failed, completed) = match self.attach_targets(replace, objects, &BTreeSet::new()) {
            Ok(outcome) => outcome,
            Err(error) => {
                for slot in replace {
                    self.attach_failures
                        .push((slot.index, format!("replacement attach: {error:#}")));
                    plan.deactivate(slot.index);
                }
                return Err(error);
            }
        };
        let failed: BTreeSet<_> = failed.into_iter().collect();
        let failed_slots: Vec<_> = replace
            .iter()
            .filter(|slot| failed.contains(&slot.index))
            .cloned()
            .collect();
        // An entry failure still leaves a successful return link behind. Remove
        // it before retiring the slot so failed replacement evidence is exact.
        let detach = self.detach_failed_slots(&failed_slots);
        for slot in &failed_slots {
            plan.deactivate(slot.index);
        }
        let (failed_detach, rebuild) = match detach {
            Ok(rebuild) => (false, rebuild),
            Err(_) => (true, DetachOutcome::default()),
        };
        Ok(ReplacementOutcome {
            completed,
            failed_detach,
            rebuild,
        })
    }

    /// Detaches all slot links selected by a finite retirement/replacement
    /// delta, rebuilding partially covered multi groups. Each detach attempt
    /// is made even if an earlier one failed; the report carries per-member
    /// rebuild evidence for the caller to apply.
    pub fn detach_slots(&mut self, slots: &[Slot]) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, None, false)
    }

    /// Whether a global native retirement is already pending or
    /// uncertain: while blocking, detached-link ownership sits with the
    /// worker and no other detach path may run.
    pub(crate) fn global_retirement_blocking(&self) -> bool {
        self.native_retirement.blocking()
    }

    /// Opt-in ownership handoff for the ordinary whole-candidate consumer.
    /// Generic selective detach remains synchronous.
    pub(crate) fn begin_global_static_retirement(
        &mut self,
        slots: &[Slot],
    ) -> Result<Option<RetirementTicket>> {
        let stopped = self.mutation_stopped();
        if !matches!(self.uprobe_scope, UProbeScope::AllProcesses) || stopped {
            return Ok(None);
        }
        if self.native_retirement.blocking() {
            bail!("an earlier global native retirement is pending or uncertain");
        }
        let requested: BTreeSet<_> = slots.iter().map(|slot| slot.index).collect();
        if plan_group_rebuild(&self.links, &requested).is_some() {
            return Ok(None);
        }
        // Resolve every fallible singles program/type lookup before the gap
        // ledger or live registry can change, as the synchronous path does.
        for link in self.links.iter() {
            if let RegisteredLink::UProbe { program, slot, .. } = link
                && requested.contains(slot)
            {
                let _: &mut UProbe = self
                    .ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing before static retirement"))?
                    .try_into()?;
            }
        }
        let Some(worker) = self.cleanup_worker.as_ref() else {
            return Ok(None);
        };
        let counter_keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.begin_with(
            self.uprobe_scope,
            stopped,
            false,
            false,
            slots,
            &mut self.links,
            &mut self.retained_static,
            &mut self.pid_pairs,
            &mut self.global_retirements,
            worker,
            |link| {
                take_owned_links(ebpf, link).map(|links| {
                    links
                        .into_iter()
                        .map(|link| counter_banks::retain_link(link, counter_keepalive.as_ref()))
                        .collect()
                })
            },
            pid_continuity::comparable_monotonic_ns,
        )
    }

    pub(crate) fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        let Some(worker) = &self.cleanup_worker else {
            return RetirementPoll::Refused;
        };
        self.native_retirement.poll(ticket, worker)
    }

    /// Whether the session's cleanup worker thread is still running
    /// (test seam for the freed-slot phase; side-effect-free, unlike a
    /// join or a poll).
    #[cfg(test)]
    pub(crate) fn cleanup_worker_running_for_test(&self) -> bool {
        self.cleanup_worker
            .as_ref()
            .is_some_and(|worker| worker.running())
    }

    /// Bounded collected retirement on this original stopped Session. STOP
    /// prevents fresh attachment; the exact original Q separately permits
    /// this removal-only carrier. No live-only stopped refusal is reused.
    pub(crate) fn prepare_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserver: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        // The current item alone is resolved. There is no registry-wide
        // program lookup hidden inside one preparation credit.
        if let Some(program) = self.native_retirement.program_to_validate(&self.links) {
            let _: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing before collected retirement"))?
                .try_into()?;
        }
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events_consumer
            .as_ref()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        self.native_retirement.prepare_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            self.uprobe_scope,
            input,
            reserver,
            &self.links,
            &self.retained_static,
            &self.pid_pairs,
            worker,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
            work,
        )
    }

    pub(crate) fn begin_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events_consumer
            .as_ref()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.begin_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            self.uprobe_scope,
            ticket,
            &mut self.links,
            &mut self.retained_static,
            &mut self.pid_pairs,
            &mut self.global_retirements,
            worker,
            |original| {
                take_collected_owned_link(ebpf, original)
                    .map(|owned| vec![counter_banks::retain_link(owned, keepalive.as_ref())])
            },
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
            &self.deferred_group_slots,
            work,
        )
    }

    pub(crate) fn poll_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events_consumer
            .as_ref()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        self.native_retirement.poll_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            ticket,
            worker,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
            work,
        )
    }

    pub(crate) fn cancel_collected_static_retirement(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected cancellation needs its original worker")?;
        self.native_retirement
            .cancel_collected_with(input, ticket, worker, work)
    }

    /// Partition one collected removal into whole groups (which proceed
    /// natively) and partial shared-Multi members, recorded in
    /// `deferred_group_slots` for the terminal detach. Only a requested
    /// stop with proven quiescence may park removals this way.
    pub(crate) fn defer_collected_partial_groups(
        &mut self,
        q: &CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        if work == 0 {
            return Ok(DeferralProgress::Yielded);
        }
        anyhow::ensure!(
            self.stop_gate.stop_requested() && self.stop_gate.quiescent(),
            native_retirement::DEFER_ENTRY_REFUSAL
        );
        self.native_retirement.defer_collected_with(
            q as *const CollectedFinishQ as usize,
            input,
            &self.links,
            &self.retained_static,
            &self.pid_pairs,
            &mut self.deferred_group_slots,
            reserve,
            work,
        )
    }

    /// Whether this Session retires collected removals physically at Q.
    /// Multi lanes close links natively; Singles lanes retire logically
    /// only and the terminal detach closes everything.
    pub(crate) fn collected_retirement_is_physical(&self) -> bool {
        Self::collected_retirement_is_physical_for(self.backend)
    }

    pub(crate) fn collected_retirement_is_physical_for(backend: AttachBackend) -> bool {
        backend == AttachBackend::Multi
    }

    /// Cleanup of an uncompleted new attachment is not coverage retirement.
    /// Healthy siblings actually detached by a partial Multi rebuild still
    /// retain their own physical retirement and reselection evidence.
    pub(crate) fn detach_failed_slots(&mut self, slots: &[Slot]) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, None, true)
    }

    pub(crate) fn detach_ended_pid_slots(
        &mut self,
        slots: &[Slot],
        owner: &crate::process::ProcessView,
        ended: &EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, Some((owner, ended)), false)
    }

    fn detach_slots_with_ended(
        &mut self,
        slots: &[Slot],
        ended: Option<(&crate::process::ProcessView, &EndedPidRetirement)>,
        failed_cleanup: bool,
    ) -> Result<DetachOutcome> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "selective detach refused while original native retirement owns the registry"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "selective detach refused while a collected group deferral owns removals"
        );
        let requested: BTreeSet<_> = slots.iter().map(|slot| slot.index).collect();
        if let Some(banks) = &self.counter_banks {
            banks
                .validate_backend(self.backend)
                .map_err(|_| anyhow!("private counter retirement backend mismatch"))?;
            if self.backend == AttachBackend::Multi {
                // A Counts group's original cookies and published routes stay
                // immutable. Whole fresh groups can roll back, but an existing
                // group's surviving members must never be detached/rebuilt.
                validate_counter_group_retirement(&self.links, &requested)?;
            }
        }
        let excluded = if failed_cleanup {
            requested.clone()
        } else {
            BTreeSet::new()
        };
        let Some(affected) = plan_group_rebuild(&self.links, &requested) else {
            self.pid_pairs.invalidate(&requested);
            let detached = self.detach_links_with_ended(
                |link| match link {
                    // A group link drops only with all its members.
                    RegisteredLink::MultiUProbe { slots, .. } => {
                        !slots.is_empty() && slots.iter().all(|slot| requested.contains(slot))
                    }
                    _ => link.slots().iter().any(|slot| requested.contains(slot)),
                },
                ended.map(|(owner, proof)| (owner, proof, slots)),
                &excluded,
            );
            prune_linkless_retained(&mut self.retained_static, &self.links);
            return detached.map(|()| DetachOutcome::default());
        };
        self.rebuild_affected_groups(&requested, &affected, &excluded)
    }

    /// Explicit multi-group rebuild for a partially covered retirement:
    /// determine every affected member from retained facts, detach old
    /// entries before returns, then reattach surviving siblings returns
    /// before entries. A detach failure aborts before any reattach — a
    /// maybe-live old link must never overlap a replacement, and the
    /// failed members stay quarantined through the existing
    /// [`attachment_admission_for`] refusal. Reattach evidence is per member:
    /// only fully paired survivors count as multi-attached.
    fn rebuild_affected_groups(
        &mut self,
        requested: &BTreeSet<u32>,
        affected: &BTreeSet<u32>,
        excluded: &BTreeSet<u32>,
    ) -> Result<DetachOutcome> {
        let mut survivors = Vec::new();
        let mut missing = Vec::new();
        for member in affected.difference(requested) {
            match self.retained_static.get(member) {
                Some(target) => survivors.push(target.clone()),
                None => missing.push(*member),
            }
        }
        // A′ rebuild rule: a survivor retained semantic over a set
        // count-only switch refuses its reattach instead of silently
        // running count-only. Downgraded (descriptor 0) survivors stay
        // admitted; objects without the switch skip the check like the
        // attach gate. Refused survivors join the rebuild failures
        // below; their links still detach with the group.
        let mut switch_refused: Vec<(u32, String)> = Vec::new();
        {
            let gate: Option<Array<_, u32>> = self
                .ebpf
                .map("SLOT_COUNT_ONLY")
                .and_then(|map| Array::try_from(map).ok());
            if let Some(gate) = gate {
                for target in &survivors {
                    if target.slot.descriptor_index == 0 {
                        continue;
                    }
                    match gate.get(&target.slot.index, 0) {
                        Ok(0) => {}
                        Ok(_) => switch_refused.push((
                            target.slot.index,
                            format!(
                                "slot {} refused: count-only switch is set for a semantic reattach",
                                target.slot.index
                            ),
                        )),
                        Err(error) => switch_refused.push((
                            target.slot.index,
                            format!(
                                "slot {} refused: cannot read its count-only switch: {error:#}",
                                target.slot.index
                            ),
                        )),
                    }
                }
            }
        }
        if !switch_refused.is_empty() {
            let refused: BTreeSet<u32> = switch_refused.iter().map(|(index, _)| *index).collect();
            survivors.retain(|target| !refused.contains(&target.slot.index));
        }
        // Regroup and resolve program fds before the first link mutation:
        // a failure here leaves every old link untouched.
        let regrouped: Vec<Slot> = survivors.iter().map(|target| target.slot.clone()).collect();
        if !regrouped.is_empty() {
            self.require_return_probe_admission()?;
        }
        // Surviving siblings' hooks go live again here: the rebuild counts
        // as an attach for pause thread-birth dating.
        let _attach_window =
            (!regrouped.is_empty()).then(crate::discovery::pause::hook_attach_window);
        #[cfg(test)]
        if !regrouped.is_empty() {
            crate::first_use_probe::unsupported_rebuild();
        }
        let targets: BTreeMap<u32, (PathBuf, ElfAbi)> = survivors
            .iter()
            .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
            .collect();
        let groups = group_static_slots_with_roots(
            &regrouped,
            self.policy,
            self.embedded_flavor.unsafe_present,
            &targets,
            StaticRoots::Detailed,
            None,
            self.journal,
            self.key_sizes,
        )
        .expect("every selected Detailed target has retained pinned facts");
        let rebuilt_groups = affected_group_count(&self.links, affected);
        // Per-group returns (spec §8.6, like the multi path above):
        // rebuilt length groups need the length return FD, so collect
        // every group's own return program instead of one session-wide
        // name.
        let mut programs: BTreeSet<&'static str> =
            groups.iter().map(|group| group.entry_program).collect();
        programs.extend(groups.iter().map(|group| group.return_program));
        let mut prog_fds = BTreeMap::new();
        for program in programs {
            prog_fds.insert(program, multi_prog_fd(&mut self.ebpf, program)?);
        }
        self.pid_pairs.invalidate(affected);
        let detached = self.detach_links_with_ended(
            |link| match link {
                RegisteredLink::MultiUProbe { slots, .. } => {
                    slots.iter().any(|slot| affected.contains(slot))
                }
                _ => link.slots().iter().any(|slot| requested.contains(slot)),
            },
            None,
            excluded,
        );
        self.global_retirements.select_retained(&survivors);
        detached?;
        prune_linkless_retained(&mut self.retained_static, &self.links);
        let continuity_baseline = match static_attachment_baseline_with(
            self,
            Session::pid_attach_baseline,
            Session::mutation_stopped,
        ) {
            Ok(baseline) => baseline,
            Err(error) => {
                let report = refused_group_rebuild(
                    affected.difference(requested).copied(),
                    rebuilt_groups,
                    &error.to_string(),
                );
                self.attach_failures
                    .extend(report.rebuild_failures.iter().cloned());
                return Ok(report);
            }
        };
        let pid = multi_link_pid(self.uprobe_scope);
        let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
            &groups,
            |_| monotonic_ns(),
            |program, path, slice, is_return| {
                let prog_fd = prog_fds
                    .get(program)
                    .copied()
                    .expect("every rebuilt side pre-resolved its program fd");
                let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                    attach_group(prog_fd, pid, path, &offsets, &cookies, is_return)
                })
            },
            // Closing the owned fds detaches the rolled-back links.
            drop,
        );
        publish_kept_multi_bundles(
            &mut self.links,
            &mut self.retained_static,
            bundles,
            &survivors,
            &mut self.pid_pairs,
        );
        let AttachOutcome {
            successful,
            failures: mut rebuild_failures,
            completed: recompleted,
            continuity_rounds,
            exhausted: _,
            exhausted_slots: _,
            exhausted_enfile: _,
        } = outcome;
        let current_sides = self.current_static_sides();
        self.pid_pairs.seal(
            &continuity_rounds,
            continuity_baseline,
            self.pid_lifecycle
                .as_ref()
                .and_then(|tap| tap.facts().ok())
                .map(|facts| facts.fault_serial),
            &self.links,
            &current_sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.global_retirements.seal(
            &continuity_rounds,
            &self.links,
            &current_sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.successful_static.extend(successful);
        for member in missing {
            rebuild_failures.push((
                member,
                format!(
                    "slot {member} was not reattached: \
                     no retained attach facts for a live group member"
                ),
            ));
        }
        for (index, reason) in switch_refused {
            rebuild_failures.push((index, reason));
        }
        self.attach_failures
            .extend(rebuild_failures.iter().cloned());
        prune_linkless_retained(&mut self.retained_static, &self.links);
        Ok(DetachOutcome {
            pending: None,
            recompleted,
            rebuild_failures,
            rebuilt_groups,
        })
    }

    /// Detach every event/map producer while keeping the maps and ring reader
    /// available for a best-effort terminal drain and snapshot. Entry probes
    /// go first so fewer calls are stranded before the return probes are
    /// removed last. Kernel detach does not wait for callbacks already running
    /// on another CPU; callers must not claim that the terminal drain is final.
    pub fn detach_producers(&mut self) -> Result<()> {
        self.detach_producers_driven(|| false, &mut *crate::sink::bounded_stderr_writer())
    }

    /// Submit this Session's original producer ownership once, without
    /// waiting for native close. Maps, readers and targets remain in Session.
    /// Prior live submissions stay in the same worker and cumulative receipt.
    pub(crate) fn begin_owned_producer_detach(&mut self) -> Result<()> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "terminal handoff waits for the original native retirement disposition"
        );
        match self.producer_detach {
            OwnedProducerDetach::Pending { .. } | OwnedProducerDetach::Complete => return Ok(()),
            OwnedProducerDetach::Unproved => bail!("producer detach ownership remains unproven"),
            OwnedProducerDetach::NotStarted => {}
        }
        // Mark terminal before any fallible transfer, so missing/partial
        // ownership never reopens attachment or mints an empty success later.
        self.producer_detach = OwnedProducerDetach::Unproved;
        if let Some(selected) = &self.native_selection {
            self.stop_gate.request_stop();
            self.image_coverage.fail();
            if let Err(error) = selected.close() {
                // Terminal failure cannot skip transfer of already owned links.
                self.record_global_detach_failure(format!(
                    "closing selected native admission: {error:#}"
                ));
            }
        }
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        // No owner proof may survive retirement of the continuity hooks.
        self.image_coverage.fail();
        let started = std::time::Instant::now();
        let worker = self.take_cleanup_worker()?;
        let had_work = !self.links.is_empty()
            || self.instance.hook_link_count() != 0
            || worker.has_submissions();
        let leases = Arc::new(
            self.retained_static
                .values()
                .filter_map(RetainedStaticTarget::retirement_lease)
                .collect(),
        );
        worker.begin_terminal();
        let failures = submit_terminal_ownership(&worker, leases, |family| {
            self.take_terminal_ownership(family)
        });
        for failure in failures {
            self.record_global_detach_failure(failure);
        }
        self.producer_detach = OwnedProducerDetach::Pending {
            worker,
            started,
            had_work,
            progress: cleanup_worker::DetachPollPrinter::new(),
        };
        Ok(())
    }

    fn take_terminal_ownership(
        &mut self,
        family: TerminalProducerFamily,
    ) -> Vec<Result<(OwnedLink, ProducerProgram)>> {
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        match family {
            TerminalProducerFamily::Registered => {
                let mut outcomes = Vec::new();
                for link in std::mem::take(&mut *self.links) {
                    let producer = link.producer();
                    let slots: Vec<u32> = link.slots().to_vec();
                    match take_owned_links(&mut self.ebpf, link) {
                        Ok(links) => {
                            // Only a take that yields owned handles submits
                            // the link: failed or empty takes prove nothing
                            // for the deferred mint gate.
                            if !links.is_empty() {
                                self.submitted_terminal_slots.extend(slots);
                            }
                            outcomes.extend(links.into_iter().map(|link| {
                                Ok((
                                    counter_banks::retain_link(link, keepalive.as_ref()),
                                    producer,
                                ))
                            }))
                        }
                        Err(error) => outcomes.push(Err(error)),
                    }
                }
                outcomes
            }
            TerminalProducerFamily::InstanceHooks => self
                .instance
                .take_owned_hooks(&mut self.ebpf)
                .into_iter()
                .map(|outcome| {
                    outcome.map(|(link, producer)| {
                        (
                            counter_banks::retain_link(link, keepalive.as_ref()),
                            producer,
                        )
                    })
                })
                .collect(),
        }
    }

    /// Drive only the original owned job. A second signal returns its typed
    /// interruption without a foreground close/join. Neither that result nor
    /// a failed transfer can later be promoted by observing empty links.
    pub(crate) fn finish_owned_producer_detach_driven(
        &mut self,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        let failures = self.detach_failures.len();
        let outcome = self.producer_detach.drive(
            &mut self.detach_failures,
            &mut self.producers_detached,
            &mut self.detach_wall_ms,
            second_signal,
            out,
        );
        self.quarantine_worker_failures(failures);
        outcome
    }

    /// Non-consuming reap of the owned producer detach over this
    /// Session's exact detach fields. `Pending` keeps the SAME worker;
    /// only a joined receipt settles the Session.
    pub(crate) fn poll_owned_producer_detach(
        &mut self,
        out: &mut dyn std::io::Write,
    ) -> Result<ProducerDetachProgress> {
        let failures = self.detach_failures.len();
        let outcome = self.producer_detach.poll(
            &mut self.detach_failures,
            &mut self.producers_detached,
            &mut self.detach_wall_ms,
            out,
        );
        self.quarantine_worker_failures(failures);
        outcome
    }

    /// Quarantines globally under the first failure the detach worker
    /// added past `before`: worker failures are unattributed, so they
    /// keep the session-wide refusal.
    fn quarantine_worker_failures(&mut self, before: usize) {
        if let Some(reason) = self.detach_failures.get(before).cloned() {
            self.quarantine_units(vec![DetachQuarantine::Global], &reason);
        }
    }

    /// Existing one-step callers submit and then drive that exact job.
    pub(crate) fn detach_producers_driven(
        &mut self,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        self.begin_owned_producer_detach()?;
        self.finish_owned_producer_detach_driven(second_signal, out)
    }

    /// Mint the native-owned terminal completion after the terminal
    /// sequence. Gates, in order: no prior destructive mint failure (a
    /// poisoned Session refuses before its poll, consuming nothing
    /// further), the producer detach worker joined (Complete, never an
    /// observed empty link set), the stop gate still proves Q, and every
    /// deferred group slot proven terminally submitted — all enforced
    /// fail-fast before the terminal poll, so a refused mint
    /// consumes nothing — then the selected gate (when present) reads
    /// back TERMINAL, one explicitly bounded terminal EVENTS poll runs,
    /// its known drain failures (backlog past the bound, reserved-but-
    /// uncommitted head) refuse before the scrub — so a failing scrub can
    /// neither run on doomed evidence nor preempt the by-name diagnostic
    /// — and the OBJECT_START scrub completes. The end adjudication
    /// re-checks the join gates with the post-poll Q read as defense in
    /// depth. Any post-poll failure poisons the mint: the poll ate a
    /// prefix a retry can never see again, so the refused Session can
    /// never mint afterwards. No partial completion exists.
    pub(crate) fn mint_native_completion(&mut self) -> Result<SessionNativeCompletion> {
        self.native_completion_mint.admit()?;
        let detach_complete = matches!(self.producer_detach, OwnedProducerDetach::Complete);
        let quiescent = self.stop_gate.quiescent();
        // Fail fast before the terminal poll consumes anything: a refused
        // mint must leave the backlog whole, or a retry could mint over
        // the split the refusal ate. (The selected gate below already
        // refuses fail-fast the same way.)
        SessionNativeCompletion::join_gates(detach_complete, quiescent)?;
        if !deferred_slots_proven(&self.deferred_group_slots, &self.submitted_terminal_slots) {
            bail!(
                "native completion unproved: deferred group slots were not all terminally submitted"
            );
        }
        let selected_terminal = match &self.native_selection {
            Some(selected) => {
                selected.require_terminal()?;
                true
            }
            None => false,
        };
        self.ensure_events_consumer()?;
        let verdict = {
            let consumer = self
                .events_consumer
                .as_mut()
                .context("retained EVENTS consumer vanished after creation")?;
            terminal_poll_verdict(consumer)
        };
        // Reject known drain failures BEFORE scrubbing: the verdict
        // already proves the mint cannot join. The refusal poisons the
        // mint — the poll consumed a prefix no retry can recover — and
        // the by-name diagnostic survives, never preempted by a scrub
        // that must not run on doomed evidence.
        SessionNativeCompletion::refuse_drain_verdict(verdict.backlog, verdict.head_pending)
            .inspect_err(|_| self.native_completion_mint.record_destructive_failure())?;
        let scrubbed_objects = object_stop::scrub_after_quiescence(&mut self.ebpf, &self.stop_gate)
            .inspect_err(|_| self.native_completion_mint.record_destructive_failure())
            .context("scrubbing object START for native completion")?;
        let completion = SessionNativeCompletion::from_joined_evidence(
            detach_complete,
            quiescent && self.stop_gate.quiescent(),
            verdict.backlog,
            verdict.head_pending,
            verdict.terminal_events,
            verdict.terminal_malformed,
            scrubbed_objects,
            self.detach_wall_ms,
            selected_terminal,
            self.events_domain.id(),
        );
        // The end adjudication re-checks the join gates with the post-poll
        // Q read: a refusal here still follows a consuming poll, so it
        // poisons the mint like any destructive failure.
        completion.inspect_err(|_| self.native_completion_mint.record_destructive_failure())
    }

    fn take_cleanup_worker(&mut self) -> Result<CleanupWorker> {
        self.cleanup_worker
            .take()
            .context("the prestarted cleanup worker has already been consumed")
    }

    /// Wall time the producer detach took, in whole milliseconds; zero
    /// when detach never ran. Reports read this before publication (the
    /// terminal callback publishes before the producers detach), so they
    /// carry pre-publication detach work only.
    pub(crate) fn detach_wall_ms(&self) -> u64 {
        self.detach_wall_ms
    }

    /// The bound the next `EVENTS` poll gets — see `events::poll_quantum`.
    pub fn live_poll_quantum(&self) -> Option<usize> {
        events::poll_quantum(self.producers_detached)
    }

    /// Whether every producer detached: live drains re-poll within the
    /// tick budget, the terminal drain takes one explicitly bounded poll.
    pub(crate) fn producers_detached(&self) -> bool {
        self.producers_detached
    }

    pub(crate) fn take_root_seed(&mut self) -> Option<RootSeed> {
        self.root_seed.take()
    }

    pub(crate) fn has_slot_link(&self, slot: u32) -> bool {
        links_cover_slot(&self.links, slot)
    }

    /// Retired slots whose probes are provably gone: the Multi backend,
    /// no owned link covers them, no retained static target or group
    /// deferral names them, no native retirement is pending or
    /// uncertain, and no detach quarantine refuses them. Singles never
    /// clears: it retires logically and closes links only at the
    /// terminal detach.
    pub(crate) fn revival_detached(&self, retired: &BTreeSet<usize>) -> BTreeSet<u32> {
        let blocked = self.backend != AttachBackend::Multi
            || self.native_retirement.blocking()
            || !self.deferred_group_slots.is_empty();
        revival_detached_from(
            &self.links,
            &self.retained_static,
            &self.detach_quarantine,
            blocked,
            retired,
        )
    }

    /// Whether a detached slot's counts are final and nothing is in
    /// flight: its STATS entered equals returned on every CPU and no
    /// START or OBJECT_START row names it. Any map failure reads as
    /// unfinalized: finality needs proof, not absence of evidence.
    pub(crate) fn revival_finalized(&self, slot: u32) -> bool {
        let stats: PerCpuArray<_, p11scope_ebpf_common::SlotStats> = match self.ebpf.map("STATS") {
            Some(map) => match PerCpuArray::try_from(map) {
                Ok(stats) => stats,
                Err(_) => return false,
            },
            None => return false,
        };
        let per_cpu = match stats.get(&slot, 0) {
            Ok(per_cpu) => per_cpu,
            Err(_) => return false,
        };
        let mut entered = 0u64;
        let mut returned = 0u64;
        for cpu in per_cpu.iter() {
            entered = entered.saturating_add(cpu.entered);
            returned = returned.saturating_add(cpu.returned);
        }
        if entered != returned {
            return false;
        }
        !start_rows_name_slot(&self.ebpf, slot) && !object_start_rows_name_slot(&self.ebpf, slot)
    }

    /// The retained attach-complete instant for one slot, if it ever
    /// attached in this session (packet 6.13: per-provider evidence reads
    /// these, never the once-only session stamp).
    pub(crate) fn slot_attached_at(&self, slot: u32) -> Option<u64> {
        self.slot_attached_at.get(&slot).copied()
    }

    /// The first attach for one attach point over every slot that ever
    /// held it (a replaced probe keeps its first attach): the attach call's
    /// begin instant, when the clock read, and its completion stamp.
    pub(crate) fn key_first_attach(
        &self,
        key: crate::plan::AttachKey,
    ) -> Option<(Option<u64>, u64)> {
        self.key_first_attach.get(&key).copied()
    }

    fn detach_links(&mut self, mut select: impl FnMut(&RegisteredLink) -> bool) -> Result<()> {
        self.detach_links_with_ended(&mut select, None, &BTreeSet::new())
    }

    fn detach_links_with_ended(
        &mut self,
        mut select: impl FnMut(&RegisteredLink) -> bool,
        ended: Option<(&crate::process::ProcessView, &EndedPidRetirement, &[Slot])>,
        excluded: &BTreeSet<u32>,
    ) -> Result<()> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "native registry mutation refused during original retirement preparation"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "native registry mutation refused while a collected group deferral owns removals"
        );
        // Resolve singles' fallible program lookup before extracting any
        // ownership. A refused lookup keeps all native handles untouched and
        // therefore opens no physical detach episode.
        let choices: Vec<_> = self.links.iter().map(&mut select).collect();
        for (link, chosen) in self.links.iter().zip(&choices) {
            if !chosen {
                continue;
            }
            if let RegisteredLink::UProbe { program, .. } = link {
                let _: &mut UProbe = self
                    .ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing before static detach"))?
                    .try_into()?;
            }
        }
        let ended = ended
            .filter(|_| !self.mutation_stopped())
            .and_then(|(owner, proof, slots)| {
                proof.check(
                    &self.discovery_domain,
                    self.uprobe_scope,
                    owner,
                    slots,
                    &self.links,
                    &self.retained_static,
                )
            });
        // Program/group preflight has succeeded. Preserve the held physical
        // points immediately before these exact owned links enter retirement,
        // while the old complete entry/return pair can still be verified.
        let stopped = self.mutation_stopped();
        self.global_retirements.retire_selected(
            self.uprobe_scope,
            stopped,
            &self.links,
            &choices,
            excluded,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        let mut choices = choices.into_iter();
        let selected = extract_selected_links(&mut self.links, &mut self.pid_pairs, |_| {
            choices.next().expect("one choice per original link")
        });
        let affected: BTreeSet<_> = selected
            .iter()
            .filter(|link| {
                matches!(
                    link,
                    RegisteredLink::UProbe { .. } | RegisteredLink::MultiUProbe { .. }
                )
            })
            .flat_map(|link| link.slots().iter().copied())
            .collect();
        // All fallible group/program preparation has finished; these exact
        // owned handles are about to enter the first actual detach attempt.
        if matches!(self.uprobe_scope, UProbeScope::OneProcess(_)) {
            ended_pid_retirement::begin_detach_gap(
                &mut self.pid_pairs,
                &affected,
                pid_continuity::comparable_monotonic_ns(),
                &self.retained_static,
                ended,
            );
        }
        let mut first_error = None;
        // The production loop keeps each link's identity beside its
        // detach outcome, so a failure quarantines only that link's attach
        // unit. Order matches `detach_selected_with`, which keeps serving
        // the scripted tests.
        let mut selected: Vec<(ProducerProgram, RegisteredLink)> = selected
            .into_iter()
            .map(|link| (link.producer(), link))
            .collect();
        selected.sort_by_key(|(producer, _)| detach_producer_order(producer));
        for (_, link) in selected {
            let keys = DetachQuarantine::of_link(&link);
            if let Err(error) = self.detach_link(link) {
                let message = format!("{error:#}");
                self.record_detach_failure(keys, message.clone());
                if first_error.is_none() {
                    first_error = Some(anyhow!(message));
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn detach_link(&mut self, link: RegisteredLink) -> Result<()> {
        #[cfg(feature = "h6-reexec-diagnostic")]
        let diagnostic_span = self
            .reexec_diagnostic()
            .filter(|diag| diag.active())
            .map(|diag| {
                let phase = match &link {
                    RegisteredLink::UProbe {
                        program: "p11_return" | "p11_return_journal" | "p11_return_journal_length",
                        ..
                    } => DiagnosticPhase::NativeReturn,
                    RegisteredLink::UProbe { .. } => DiagnosticPhase::NativeEntry,
                    _ => DiagnosticPhase::NativeOther,
                };
                diag.begin(phase, [Some(0), None, None, None])
            });
        let result = detach_registered_link(&mut self.ebpf, link);
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = diagnostic_span {
            span.finish_result(&result);
        }
        result
    }

    pub(crate) fn diagnostic() -> Result<Self> {
        // Multi where the host proves link_create: the self-probe links
        // instead of opening a perf event, so doctor needs no
        // CAP_SYS_ADMIN at any paranoid. Only the host verdict gates
        // this — the probe attaches and detaches without measuring
        // delivery, so pid-filter coverage is irrelevant. Singles keeps
        // today's behavior on pre-multi hosts.
        let backend = match require_multi_capable_host() {
            Ok(_) => AttachBackend::Multi,
            Err(_) => AttachBackend::Singles,
        };
        Self::start_inner(
            &Scope::Pid(std::process::id()),
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            backend,
            None,
            None,
            None,
            false,
            false,
            host_stats_slots(),
        )
    }

    pub(crate) fn attach_diagnostic_probe(&mut self, path: &Path, offset: u64) -> Result<()> {
        stopped_attachment_admission(self.mutation_stopped(), "diagnostic")?;
        self.admit_diagnostic()?;
        // A multi session links the self-probe: uprobe-multi attach is not
        // gated by perf_event_paranoid, so doctor needs no CAP_SYS_ADMIN
        // where the host proves link_create. Coverage is irrelevant (this
        // attaches and detaches without measuring delivery), so only the
        // host verdict gates the session, never the pid-filter probe. A
        // refused link falls back to the perf single: today's behavior on
        // a host that proves link_create but refuses a pid-filtered link.
        let multi = if self.backend == AttachBackend::Multi {
            multi_prog_fd(&mut self.ebpf, "p11_entry")
                .and_then(|prog_fd| {
                    attach_group(
                        prog_fd,
                        std::process::id(),
                        path,
                        std::slice::from_ref(&offset),
                        &[1],
                        false,
                    )
                    .map_err(anyhow::Error::from)
                })
                .ok()
        } else {
            None
        };
        let id = match multi {
            Some(fd) => IndividualLinkId::Multi(fd),
            None => {
                let probe: &mut UProbe = self
                    .ebpf
                    .program_mut("p11_entry")
                    .context("diagnostic p11_entry program")?
                    .try_into()?;
                let id = probe.attach(
                    [UProbeAttachPoint {
                        location: UProbeAttachLocation::AbsoluteOffset(offset),
                        cookie: None,
                    }],
                    path,
                    UProbeScope::CallingProcess,
                )?;
                IndividualLinkId::Perf(id)
            }
        };
        self.links.push(RegisteredLink::DiagnosticUProbe {
            program: "p11_entry",
            id,
        });
        Ok(())
    }

    pub(crate) fn events_domain(&self) -> events::EventsDomain {
        self.events_domain.clone()
    }

    /// The Session's retained drain producers: its native identity
    /// domain plus its retained EVENTS domain. The drain grant mints
    /// through this pair (never through two independently supplied
    /// halves), so the admission is always checked against the
    /// Session retaining the EVENTS identity it binds. `None` while
    /// the Session retains no native domain.
    // Per-hook linkage read for the linked-DD pump; tests pair via test_pair.
    pub(crate) fn drain_producers(&self) -> Option<SessionDrainProducers> {
        Some(SessionDrainProducers {
            native: self.native_domain()?,
            events: self.events_domain(),
            // Derived from the retained sealed fact, never a literal: a
            // sealed attachment carries its derived linkage to the drain,
            // while a never-sealed session drains unlinked.
            journal_linked: drain_linkage_from_sealed(self.sealed_journal_linked),
        })
    }

    /// The session's single retained `EVENTS` consumer, with exclusive
    /// `&mut` access: one cursor and one malformed total across every
    /// live, root-tail and terminal poll. Built once on first drain; the
    /// reader owns its mappings and never borrows this session's `Ebpf`.
    pub fn event_drain(&mut self) -> Result<&mut events::OwnedDrain> {
        self.event_drain_with_object_table().map(|(drain, _)| drain)
    }

    /// The session's single retained EVENTS consumer plus, on the
    /// attested allowlisted lane with verified object rows, the frozen
    /// receipt-bound decode table. One call hands out both disjoint
    /// borrows, so semantic collection retains object facts on exactly that
    /// lane. Ordinary drains validate their producer's full transport form and
    /// receive its base without semantic object authority.
    pub(crate) fn event_drain_with_object_table(
        &mut self,
    ) -> Result<(&mut events::OwnedDrain, Option<&ObjectRows>)> {
        self.ensure_events_consumer()?;
        let consumer = self
            .events_consumer
            .as_mut()
            .context("retained EVENTS consumer vanished after creation")?;
        let table = self.object_decode.as_ref().map(ObjectDecodeTable::rows);
        Ok((consumer, table))
    }

    /// Borrow the one retained cursor, its frozen decode rows and live fault
    /// maps together. These disjoint borrows add no drain or admission authority.
    /// The selected Joint caller must refuse a missing attested decode table.
    #[allow(dead_code)] // N1 collection bridge is staged until its real grants exist.
    pub(crate) fn joint_collection_io(
        &mut self,
    ) -> Result<(
        &mut events::OwnedDrain,
        Option<&ObjectRows>,
        InstanceMaps<'_>,
    )> {
        self.ensure_events_consumer()?;
        let consumer = self
            .events_consumer
            .as_mut()
            .context("retained EVENTS consumer vanished after creation")?;
        let table = self.object_decode.as_ref().map(ObjectDecodeTable::rows);
        Ok((consumer, table, InstanceMaps { ebpf: &self.ebpf }))
    }

    /// Observe only the SAME retained Session/Q domains and producer bounds.
    /// No consumer creation, polling, scrub or detach is performed here.
    pub(crate) fn collected_finish_discovery_domain(
        &self,
        q: &CollectedFinishQ,
    ) -> Result<&events::DiscoveryDomain> {
        anyhow::ensure!(
            self.matches_collected_finish_q(q),
            "foreign or no-longer-current Finish Q"
        );
        let events = self
            .events_consumer
            .as_ref()
            .context("Finish Q lost its original EVENTS cursor")?
            .consumption_cut()
            .map_err(|reason| anyhow!("Finish EVENTS cut refused: {reason:?}"))?;
        let discovery = events::discovery_drain_positions(
            self.discovery_consumer
                .as_ref()
                .context("Finish Q lost its original DISCOVERY cursor")?,
        );
        anyhow::ensure!(
            q.covers_events_bounds(&events)
                && events.producer_bound() == q.events_stop()
                && discovery.producer == q.discovery_stop()
                && discovery.consumer <= q.discovery_stop()
                && self.matches_collected_finish_q(q),
            "an original producer moved after Finish Q"
        );
        Ok(&self.discovery_domain)
    }

    pub(crate) fn joint_collection_io_at_q(
        &mut self,
        q: &CollectedFinishQ,
    ) -> Result<(
        &mut events::OwnedDrain,
        Option<&ObjectRows>,
        InstanceMaps<'_>,
    )> {
        self.collected_finish_discovery_domain(q)?;
        self.joint_collection_io()
    }

    /// Borrow the EVENTS map descriptor for readiness waits. The idle
    /// wait polls this fd (wake on data or timeout); draining still
    /// goes through `event_drain`, the single consumer.
    pub(crate) fn events_readiness_fd(&self) -> BorrowedFd<'_> {
        self.events_domain.as_fd()
    }

    /// Borrow the DISCOVERY map descriptor for readiness waits, beside
    /// EVENTS: a filling discovery ring wakes the idle loop to stage it.
    pub(crate) fn discovery_readiness_fd(&self) -> BorrowedFd<'_> {
        self.discovery_domain.as_fd()
    }

    /// Staged DISCOVERY items currently held in the session FIFO.
    pub(crate) fn staged_discovery_len(&self) -> usize {
        self.discovery_staged.len()
    }

    /// Userspace consumed totals per ring: what each retained drain took
    /// off its ring. `None` per ring without a drain (never drained in
    /// this session): unknown, never zero. Read-only: it never creates a
    /// reader, so a second consumer can never desynchronize the cursor.
    pub(crate) fn ring_consumed(&self) -> crate::ring_accounting::RingConsumed {
        crate::ring_accounting::RingConsumed {
            discovery: self
                .discovery_consumer
                .as_ref()
                .map(|drain| drain.consumed()),
            events: self
                .events_consumer
                .as_ref()
                .map(|drain| drain.ring_exited()),
        }
    }

    /// Live ring positions per ring (`producer`, `consumer` byte offsets)
    /// from the retained drains. `None` per ring without a drain. Like
    /// [`Self::ring_consumed`] this never creates a reader.
    pub(crate) fn ring_positions(&self) -> crate::ring_accounting::RingPositions {
        crate::ring_accounting::RingPositions {
            discovery: self.discovery_consumer.as_ref().map(|drain| {
                let positions = events::discovery_drain_positions(drain);
                (positions.producer as u64, positions.consumer as u64)
            }),
            events: self.events_consumer.as_ref().map(|drain| {
                let positions = events::event_drain_positions(drain);
                (positions.producer as u64, positions.consumer as u64)
            }),
        }
    }

    /// The retained EVENTS decoder's terminal malformed-record total:
    /// what the single retained drain counted undecodable. `None`
    /// without a drain (never drained in this session): unknown,
    /// never zero. Read-only: like [`Self::ring_consumed`] this never
    /// creates a reader. A saturated total (`u64::MAX`) is unprovable:
    /// the true count is at least that large.
    pub(crate) fn events_decoder_malformed(&self) -> Option<u64> {
        self.events_consumer.as_ref().map(|drain| drain.malformed())
    }

    /// The idle-wait descriptors against the shared discovery allowance:
    /// EVENTS always, and DISCOVERY while the staged FIFO plus what the
    /// Engine still holds leaves room. Stopping the poll while the Engine
    /// drains its backlog keeps the loop from spin-waking on a ring whose
    /// records cannot be staged yet.
    pub(crate) fn readiness_fds_with_held(&self, engine_held: usize) -> Vec<BorrowedFd<'_>> {
        let mut fds = vec![self.events_readiness_fd()];
        if DiscoveryStage::poll_discovery(self.discovery_staged.len(), engine_held) {
            fds.push(self.discovery_readiness_fd());
        }
        fds
    }

    /// Moves up to `quantum` DISCOVERY items off the kernel ring into the
    /// session's FIFO without applying any (RB-2), without letting staged
    /// plus `engine_held` exceed the shared 4,096-item allowance. The cap
    /// is enforced structurally by the FIFO; the outcome reports whether
    /// the allowance stopped the move.
    pub(crate) fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<DiscoveryStageOutcome> {
        self.ensure_discovery_consumer()?;
        let consumer = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        let shared_cap = DiscoveryStage::CAPACITY.saturating_sub(engine_held);
        Ok(self
            .discovery_staged
            .stage(quantum, shared_cap, || consumer.dequeue()))
    }

    /// Every staged item, in ring order, leaving the FIFO empty.
    pub(crate) fn take_staged_discovery(&mut self) -> Vec<events::DiscoveryItem> {
        self.discovery_staged.take()
    }

    /// Stage a malformed discovery marker at the head of the staged
    /// FIFO, so the live linked fault twin can fault the pump on a
    /// running capture: the next dequeue observes the marker first,
    /// the pump marks its sticky discovery status and refuses, and
    /// the capture keeps running. Test-only; production markers
    /// arrive only from the ring consumer.
    #[cfg(test)]
    pub(crate) fn stage_malformed_discovery_for_test(&mut self) {
        self.discovery_staged
            .items
            .push_front(events::DiscoveryItem::Malformed);
    }

    pub(crate) fn discovery_dequeue(&mut self) -> Result<Option<events::DiscoveryItem>> {
        if let Some(item) = self.discovery_staged.pop() {
            return Ok(Some(item));
        }
        self.ensure_discovery_consumer()?;
        Ok(self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?
            .dequeue())
    }

    fn ensure_events_consumer(&mut self) -> Result<()> {
        if self.events_consumer.is_none() {
            let transport = object_transport_rows_with(
                self.policy,
                self.object_decode.as_ref().map(|table| &table.rows),
                || freeze_object_decode_table(&self.ebpf).map(|table| table.rows),
            )?;
            let consumer = events::OwnedDrain::for_session_with_transport(
                &self.ebpf,
                &self.events_domain,
                transport,
            )?;
            self.events_consumer = Some(consumer);
            self.wire_trace_consumers()
                .map_err(|reason| anyhow!("private trace proof: {reason:?}"))?;
        }
        Ok(())
    }

    fn ensure_discovery_consumer(&mut self) -> Result<()> {
        let created = ensure_pid_discovery_consumer_with(
            &mut self.discovery_consumer,
            self.pid_lifecycle.as_ref(),
            || events::OwnedDiscoveryDrain::for_session(&self.ebpf, &self.discovery_domain),
        )?;
        if created {
            self.wire_trace_consumers()
                .map_err(|reason| anyhow!("private trace proof: {reason:?}"))
                .inspect_err(|_| {
                    if let Some(tap) = &self.pid_lifecycle {
                        tap.observe_failure();
                    }
                })?;
        }
        Ok(())
    }

    /// Polls the stop gate for quiescence for up to `budget`, servicing
    /// the EVENTS/DISCOVERY drains between polls. The caller requests the
    /// stop first (immediately, before the stop marker); `None` for
    /// `service_events` skips the EVENTS consumer entirely (`--mode
    /// metrics` never drains that ring). Field-split borrows keep the
    /// gate shared while the service closures drain through the two
    /// retained consumers.
    pub(crate) fn quiesce_terminal(
        &mut self,
        budget: std::time::Duration,
        mut service_events: Option<impl FnMut(&mut events::OwnedDrain)>,
        mut service_discovery: impl FnMut(&mut events::OwnedDiscoveryDrain),
        now: impl FnMut() -> std::time::Instant,
    ) -> Result<crate::run::StopState> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "quiescence cannot invalidate an active collected retirement registry"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "quiescence cannot invalidate while a collected group deferral owns removals"
        );
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        if service_events.is_some() {
            self.ensure_events_consumer()?;
        }
        self.ensure_discovery_consumer()?;
        let gate = &self.stop_gate;
        let mut events = self.events_consumer.as_mut();
        let discovery = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        let state = crate::run::quiesce_with(
            gate,
            budget,
            || {
                if let Some(service) = service_events.as_mut() {
                    service(
                        events
                            .as_deref_mut()
                            .expect("EVENTS service without an EVENTS consumer"),
                    );
                }
                service_discovery(&mut *discovery);
            },
            now,
        );
        if matches!(state, crate::run::StopState::Quiesced { .. }) {
            object_stop::scrub_after_quiescence(&mut self.ebpf, gate)
                .context("scrubbing object START after terminal quiescence")?;
        }
        Ok(state)
    }

    /// The EVENTS ring's current positions, for reading the Q stop
    /// position after quiescence is proven.
    pub(crate) fn event_drain_positions(
        &mut self,
    ) -> Result<aya::maps::ring_buf::RingBufPositions> {
        self.ensure_events_consumer()?;
        Ok(events::event_drain_positions(
            self.events_consumer
                .as_ref()
                .context("retained EVENTS consumer vanished after creation")?,
        ))
    }

    /// The DISCOVERY ring's current positions, for reading the Q stop
    /// position after quiescence is proven.
    pub(crate) fn discovery_positions(&mut self) -> Result<aya::maps::ring_buf::RingBufPositions> {
        self.ensure_discovery_consumer()?;
        Ok(events::discovery_drain_positions(
            self.discovery_consumer
                .as_ref()
                .context("retained DISCOVERY consumer vanished after creation")?,
        ))
    }

    /// One DISCOVERY quantum bounded by the Q `stop` position: the
    /// collected records, the malformed count, and the
    /// `(post_q_record, backlog)` contract of the bounded drains.
    pub(crate) fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<p11scope_ebpf_common::DiscoveryRecord>, u64, bool, bool)> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "legacy discovery drain cannot invalidate an active collected retirement registry"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "legacy discovery drain cannot invalidate while a collected group deferral owns removals"
        );
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        self.ensure_discovery_consumer()?;
        let consumer = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        collect_staged_discovery_to_position(&mut self.discovery_staged, consumer, stop, quantum)
    }

    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pub(crate) fn arm_pause(&mut self) -> Result<()> {
        let key = self
            .pause_key
            .context("this session has no owned pause generation")?;
        let pid_filter: HashMap<_, u32, u64> =
            HashMap::try_from(self.ebpf.map("PID_FILTER").context("PID_FILTER map")?)?;
        let token = pid_filter
            .get(&key.tgid, 0)
            .context("reading back owned PID_FILTER generation token")?;
        if token == 0 || token != key.generation_token {
            bail!("PID_FILTER generation token changed; refusing to arm pause");
        }

        let mut pauses: HashMap<_, PauseKey, u64> =
            HashMap::try_from(self.ebpf.map_mut("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        pauses.insert(key, PAUSE_ARMED, 0)?;
        let actual = match pauses.get(&key, 0) {
            Ok(actual) => actual,
            Err(error) => {
                let _ = pauses.remove(&key);
                return Err(error).context("reading back PAUSE_PIDS authorization");
            }
        };
        if actual != PAUSE_ARMED {
            pauses
                .remove(&key)
                .context("removing inexact PAUSE_PIDS authorization")?;
            bail!("PAUSE_PIDS exact full-key readback differs from ARMED");
        }
        Ok(())
    }

    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pub(crate) fn pause_state(&self) -> Result<Option<u64>> {
        let key = self
            .pause_key
            .context("this session has no owned pause generation")?;
        let pauses: HashMap<_, PauseKey, u64> =
            HashMap::try_from(self.ebpf.map("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        match pauses.get(&key, 0) {
            Ok(state) => Ok(Some(state)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(error) => Err(error).context("reading PAUSE_PIDS authorization"),
        }
    }

    #[allow(dead_code)] // Task 8 drives the Task 7 pause coordinator.
    pub(crate) fn remove_pause(&mut self) -> Result<Option<u64>> {
        let key = self
            .pause_key
            .context("this session has no owned pause generation")?;
        let mut pauses: HashMap<_, PauseKey, u64> =
            HashMap::try_from(self.ebpf.map_mut("PAUSE_PIDS").context("PAUSE_PIDS map")?)?;
        let state = match pauses.get(&key, 0) {
            Ok(state) => Some(state),
            Err(MapError::KeyNotFound) => None,
            Err(error) => return Err(error).context("reading PAUSE_PIDS before removal"),
        };
        if state.is_some() {
            pauses
                .remove(&key)
                .context("removing PAUSE_PIDS authorization")?;
        }
        Ok(state)
    }

    /// Attach points that failed — reported as an evidence gap, never
    /// silently treated as zero calls.
    pub fn attach_failures(&self) -> &[(u32, String)] {
        &self.attach_failures
    }

    /// Slots the latest `attach_targets` call left unfinished by fd
    /// exhaustion: the engine withholds these for a next-tick retry.
    pub(crate) fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        self.attach_exhausted.clone()
    }

    /// Detach failures remain available after the terminal best-effort drain.
    pub fn detach_failures(&self) -> &[String] {
        &self.detach_failures
    }

    /// Quarantines attach units under one detach reason: the first reason
    /// per unit wins, so a unit's refusal names the failure that
    /// quarantined it.
    fn quarantine_units(&mut self, keys: Vec<DetachQuarantine>, reason: &str) {
        quarantine_units_into(
            &mut self.detach_quarantine,
            &mut self.quarantine_reasons,
            keys,
            reason,
        );
    }

    /// Records one detach failure's message and quarantines its attach
    /// units under it.
    fn record_detach_failure(&mut self, keys: Vec<DetachQuarantine>, message: String) {
        record_detach_quarantine(
            &mut self.detach_quarantine,
            &mut self.quarantine_reasons,
            &mut self.detach_failures,
            keys,
            message,
        );
    }

    /// Records an unattributed detach failure (terminal transfer, worker
    /// drive): the message plus a global quarantine.
    fn record_global_detach_failure(&mut self, message: String) {
        self.record_detach_failure(vec![DetachQuarantine::Global], message);
    }

    /// Admits one dynamic hook identity against the detach quarantine.
    fn admit_dynamic(
        &self,
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> Result<()> {
        attachment_admission_for(
            &self.detach_quarantine,
            &self.quarantine_reasons,
            &ProposedAttachment::Dynamic {
                context,
                object,
                file_offset,
                cookie,
            },
        )
    }

    /// Admits a diagnostic probe: refused only under a global quarantine.
    fn admit_diagnostic(&self) -> Result<()> {
        attachment_admission_for(
            &self.detach_quarantine,
            &self.quarantine_reasons,
            &ProposedAttachment::Diagnostic,
        )
    }

    /// Task 3 Stage A instance tracking state (hooks, watched files).
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_tracking(&self) -> &InstanceTracking {
        &self.instance
    }

    /// Readers over the continuity maps.
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_maps(&self) -> InstanceMaps<'_> {
        InstanceMaps { ebpf: &self.ebpf }
    }

    /// Exact metadata retained by the current owned static attachment, never
    /// reconstructed from a pathname or caller-supplied offset.
    pub(crate) fn instance_endpoint(&self, slot: u32) -> Option<crate::semantic_capture::Endpoint> {
        let target = self.retained_static.get(&slot)?;
        let watched = self.instance.watched(target.slot.object)?;
        Some(crate::semantic_capture::Endpoint {
            object: target.slot.object,
            file_slot: watched.file_slot,
            offset: target.slot.file_offset,
        })
    }

    /// Retained current attachment and exact descriptor readback, obtained
    /// by the Session itself. No caller-supplied positive attachment facts.
    pub(crate) fn semantic_receipt_target(
        &self,
        slot: u32,
    ) -> std::result::Result<
        crate::discovery::identity::RetainedInventoryTarget,
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let len = self.semantic_receipt_readback_len();
        if self.semantic_receipt_readback_stride(0, len, None)? != len {
            return Err(Refusal::Attachment);
        }
        let mut walk = crate::semantic_capture::SidesWalk::default();
        if self.semantic_receipt_sides_stride(slot, &mut walk, usize::MAX)
            != crate::semantic_capture::SidesStep::Found
        {
            return Err(Refusal::Attachment);
        }
        self.semantic_receipt_target_tail(slot)
    }

    /// Revision of the link registry (see [`RevisedLinks`]): a strided
    /// receipt proof resumes only under the revision it started under.
    pub(crate) fn attachment_revision(&self) -> u64 {
        self.links.revision
    }

    /// Descriptor entries one complete receipt readback compares.
    pub(crate) fn semantic_receipt_readback_len(&self) -> u32 {
        p11scope_ebpf_common::MAX_DESCRIPTORS
    }

    /// One stride of the receipt's DESCRIPTORS readback: one map lookup
    /// per entry in `start..start + len`, each compared with the
    /// canonical table and none started at or after `deadline`. The
    /// entries compared; a complete readback is the strides over
    /// `0..semantic_receipt_readback_len()`.
    pub(crate) fn semantic_receipt_readback_stride(
        &self,
        start: u32,
        len: u32,
        deadline: Option<std::time::Instant>,
    ) -> std::result::Result<u32, crate::semantic_capture::CurrentReceiptRefusal> {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let map = self.ebpf.map("DESCRIPTORS").ok_or(Refusal::Attachment)?;
        let descriptors: Array<_, SlotSemantics> =
            Array::try_from(map).map_err(|_| Refusal::Attachment)?;
        semantic_receipt_readback_range(
            self.policy,
            descriptors.len() as usize,
            start,
            len,
            || deadline.is_none_or(|deadline| std::time::Instant::now() < deadline),
            |index| descriptors.get(&index, 0).map_err(|_| Refusal::Attachment),
        )
    }

    /// One stride of the receipt's static-side walk for `slot`: visits
    /// at most `units` links and member slots from `walk`, noting the
    /// entry and return sides found. `Found` once both are seen,
    /// `Missing` when the registry ends first, `More` when the stride
    /// ran out. The position means something only under the
    /// [`Self::attachment_revision`] it was taken under.
    pub(crate) fn semantic_receipt_sides_stride(
        &self,
        slot: u32,
        walk: &mut crate::semantic_capture::SidesWalk,
        units: usize,
    ) -> crate::semantic_capture::SidesStep {
        static_sides_stride_from(&self.links, slot, walk, units)
    }

    /// The receipt's final retained-target check after a complete
    /// readback and side walk: the retained static entry, its watched
    /// object and one file-identity check.
    pub(crate) fn semantic_receipt_target_tail(
        &self,
        slot: u32,
    ) -> std::result::Result<
        crate::discovery::identity::RetainedInventoryTarget,
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let retained = self.retained_static.get(&slot).ok_or(Refusal::Attachment)?;
        if retained.slot.index != slot {
            return Err(Refusal::Attachment);
        }
        let watched = self
            .instance
            .watched(retained.slot.object)
            .ok_or(Refusal::Attachment)?;
        let target = watched.retained_target();
        if target.check_unchanged() != Ok(true) {
            return Err(Refusal::Attachment);
        }
        Ok(target)
    }

    /// Read current identity and complete epochs under the original custody;
    /// these are I/O results, not a constructor for registration authority.
    pub(crate) fn semantic_receipt_state(
        &mut self,
        pin: &crate::process::PidPin,
        image: p11scope_ebpf_common::ImageIdentity,
        endpoint: crate::semantic_capture::Endpoint,
        slot: u32,
        deadline: std::time::Instant,
    ) -> std::result::Result<
        (
            p11scope_ebpf_common::ImageIdentity,
            image_query::CompleteEpochs,
            crate::discovery::identity::RetainedInventoryTarget,
        ),
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let budget = || {
            if std::time::Instant::now() < deadline {
                Ok(())
            } else {
                Err(Refusal::Deadline)
            }
        };
        budget()?;
        if self.instance_endpoint(slot) != Some(endpoint) {
            return Err(Refusal::Attachment);
        }
        let target = self.semantic_receipt_target(slot)?;
        let window = capture::ReadWindow::new(16_384, deadline).map_err(|_| Refusal::Deadline)?;
        let before = self
            .query_images(&[pin], window)
            .map_err(semantic_receipt_query_refusal)?;
        let before_image = before.image(image.task_cookie).ok_or(Refusal::Epoch)?;
        budget()?;
        let first = self
            .instance_maps()
            .complete_epochs(
                pin.pidfd().map_err(|_| Refusal::Custody)?,
                endpoint.file_slot,
            )
            .map_err(|_| Refusal::Audit)?;
        budget()?;
        let second = self
            .instance_maps()
            .complete_epochs(
                pin.pidfd().map_err(|_| Refusal::Custody)?,
                endpoint.file_slot,
            )
            .map_err(|_| Refusal::Audit)?;
        let after = self
            .query_images(&[pin], window)
            .map_err(semantic_receipt_query_refusal)?;
        let after_image = after.image(image.task_cookie).ok_or(Refusal::Epoch)?;
        budget()?;
        let current_target = self.semantic_receipt_target(slot)?;
        if self.instance_endpoint(slot) != Some(endpoint)
            || !Arc::ptr_eq(
                &target.retirement_lease(),
                &current_target.retirement_lease(),
            )
            || target.check_unchanged() != Ok(true)
        {
            return Err(Refusal::Attachment);
        }
        if first != second || before_image != after_image {
            return Err(Refusal::Epoch);
        }
        Ok((after_image, second, current_target))
    }

    /// The continuity hooks' run/miss statistics.
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_hook_stats(&self) -> Result<Vec<(&'static str, HookStats)>> {
        self.instance.hook_stats(&self.ebpf)
    }

    pub(crate) fn lifecycle_tracking_unavailable(&self) -> Option<&str> {
        self.lifecycle_tracking_unavailable.as_deref()
    }

    pub(crate) fn process_creation_tracking_unavailable(&self) -> Option<&str> {
        self.process_creation_tracking_unavailable.as_deref()
    }

    /// Lifetime successful static endpoints (2 per fully-attached slot).
    pub fn attached_probes(&self) -> usize {
        self.successful_static.len()
    }

    /// True when static endpoints attached through multi group links.
    /// The backend is fixed at load, so this is exact: every static
    /// endpoint in the session shares it.
    pub fn static_multi_attached(&self) -> bool {
        self.backend == AttachBackend::Multi && !self.successful_static.is_empty()
    }

    /// The profile lane's `evidence.attach_backend` (DR-CLASSIC-PID0).
    pub(crate) fn attach_backend_evidence(&self) -> crate::render::AttachBackendEvidence {
        crate::render::AttachBackendEvidence {
            selection: match self.selection {
                BackendSelection::Auto => "auto",
                BackendSelection::Multi => "multi",
                BackendSelection::Singles => "singles",
            },
            fallback: self.backend_fallback.clone(),
            scope_filter: self.scope_filter(),
        }
    }

    /// Why an `auto` session runs per-offset links, else `None`.
    pub(crate) fn backend_fallback(&self) -> Option<&str> {
        self.backend_fallback.as_deref()
    }

    /// Approved mechanism ids the `MECH_SHAPE` publication could not fit;
    /// the official-first subset published instead (ruling JK-22a). Zero
    /// unless the approval union exceeded the map.
    pub(crate) fn unpublished_mechanisms(&self) -> u64 {
        self.unpublished_mechanisms
    }

    /// Object-attribute capture availability in the embedded bytes this
    /// session was set up with. Stubbed (P0) bytes disclaim attribute
    /// coverage; FULL bytes report available. Setup already refused on
    /// mismatch or undeterminable bytes, so this never falls back.
    pub(crate) fn object_capture_evidence(&self) -> crate::render::ObjectCaptureEvidence {
        // The bytes rule: report the embedded object's capture, not the
        // build feature, from the flavor checked at setup.
        crate::render::ObjectCaptureEvidence::for_build(self.embedded_flavor.stubbed)
    }

    /// Under PID scope, what keeps other processes out of the static
    /// probes besides the in-BPF PID guard: `kernel-pid+bpf` (uprobe-multi
    /// links name the target) or `perf-task+bpf` (each per-offset link is
    /// bound to the target's task); `None` under cgroup and system scope.
    pub(crate) fn scope_filter(&self) -> Option<&'static str> {
        match (self.uprobe_scope, self.backend) {
            (UProbeScope::OneProcess(_), AttachBackend::Multi) => Some("kernel-pid+bpf"),
            (UProbeScope::OneProcess(_), AttachBackend::Singles) => Some("perf-task+bpf"),
            (UProbeScope::AllProcesses | UProbeScope::CallingProcess, _) => None,
        }
    }

    pub(crate) fn dynamic_per_offset_attached(&self) -> bool {
        self.dynamic_attach_evidence.perf_successful()
    }

    pub(crate) fn dynamic_multi_attached(&self) -> bool {
        self.dynamic_attach_evidence.multi_successful()
    }

    /// Shed the transient startup grant once attach is complete; see
    /// [`drop_post_setup_capabilities_for`]. Callers invoke this after
    /// their session starts, before the capture loop. `owned` is true
    /// for `run` (the observer owns the child): owned sessions never
    /// shed (controller ruling 2026-11-08, F1). A shed session's stored
    /// return-probe approval is re-keyed to the post-shed context with
    /// it, so the next attach reuses the approval without forking a
    /// second self-probe.
    pub(crate) fn drop_post_setup_capabilities(&mut self, owned: bool) -> std::io::Result<()> {
        drop_post_setup_capabilities_for(
            self.backend,
            self.dynamic_multi,
            owned,
            self.cleanup_worker.as_ref(),
            &mut self.return_probe_admission,
        )
    }
}

/// Shed the transient startup grant once attach is complete: a multi
/// session whose dynamic probes link drops `CAP_SYS_ADMIN` (no
/// `perf_event_open` remains past attach — measured lane F15: dynamic
/// links need `CAP_BPF`+`CAP_PERFMON`, never sysadmin); a singles
/// session, or a multi session whose dynamics stay on perf (an unproven
/// pid filter), keeps it for dynamic perf re-attach. An owned `run`
/// session (`owned`) never sheds when it holds `CAP_SYS_ADMIN`; a
/// setcap `run` needs none (bisected to be50cad25; controller ruling
/// 2026-11-08, F1). The stored return-probe approval is re-keyed to the
/// post-shed context when the shed provably changed only capabilities,
/// so the next attach's admission check reuses it instead of re-running
/// the self-probe (whose forked child would exit unlisted and count a
/// descendant gap). The sets come from `capget`,
/// never `/proc` (a broken `/proc` must not zero the shed).
/// The shed is per-thread, so the pre-spawned cleanup worker sheds to
/// the same keep. Sets already at keep skip the drop entirely (no
/// `capset`, no worker shed, no re-key), so a post-shed hook fires only
/// for a capture that actually shed. Fail-closed like the startup drop.
pub(crate) fn drop_post_setup_capabilities_for(
    backend: AttachBackend,
    dynamic_multi: bool,
    owned: bool,
    worker: Option<&CleanupWorker>,
    retained: &mut Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
) -> std::io::Result<()> {
    if owned {
        return Ok(());
    }
    let multi = backend == AttachBackend::Multi;
    if !multi || !dynamic_multi {
        return Ok(());
    }
    let sets = crate::caps::read_sets_via_capget()?;
    let keep = crate::caps::post_setup_keep(multi, dynamic_multi, owned, sets.effective);
    if !crate::caps::post_setup_shed_needed(keep, sets) {
        return Ok(());
    }
    let snapshot = crate::uretprobe_hazard::pre_shed_snapshot();
    crate::caps::drop_to_keep(keep)?;
    if let Some(worker) = worker {
        worker.shed_to(keep)?;
    }
    crate::uretprobe_hazard::rekey_approval_to_current(retained, &snapshot);
    Ok(())
}

/// One static original transfers as one owning payload. Keep the native
/// legacy perf representation intact instead of flattening per-CPU leaves.
fn take_collected_owned_link(ebpf: &mut Ebpf, original: RegisteredLink) -> Result<OwnedLink> {
    match original {
        RegisteredLink::MultiUProbe { fds, .. } => Ok(OwnedLink::Multi(fds)),
        RegisteredLink::UProbe { program, id, .. } => {
            let probe: &mut UProbe = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during collected transfer"))?
                .try_into()?;
            Ok(OwnedLink::Probe(probe.take_link(id).with_context(
                || format!("transferring original {program}"),
            )?))
        }
        _ => bail!("collected retirement cannot transfer a nonstatic registration"),
    }
}

/// Move one registered link out of Aya into worker-owned values, without
/// closing anything: singles become `FdLink`s via `take_link` plus
/// `into_fd_links()` (Inventory precedent `activation.rs:433-466`), multis
/// move their fds. A single uprobe id can expand to several `FdLink`s.
/// A link that is not fd-backed detaches synchronously on drop instead
/// and still counts as closed. On the normal detach path the transfer
/// runs after publication, never before a held child's resume; the
/// `Drop` fallback reuses this transfer best-effort and offers no
/// ordering guarantee.
fn take_owned_links(ebpf: &mut Ebpf, link: RegisteredLink) -> Result<Vec<OwnedLink>> {
    match link {
        RegisteredLink::MultiUProbe { fds, .. } => Ok(vec![OwnedLink::Multi(fds)]),
        RegisteredLink::UProbe { program, id, .. } => (|| {
            let probe: &mut UProbe = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            let taken = probe
                .take_link(id)
                .with_context(|| format!("detaching {program}"))?;
            match taken.into_fd_links() {
                Ok(links) => Ok(links.into_iter().map(OwnedLink::Fd).collect()),
                Err(link) => Ok(vec![OwnedLink::Probe(link)]),
            }
        })(),
        RegisteredLink::RawTracePoint { program, id } => (|| {
            let tracepoint: &mut RawTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            let taken = tracepoint
                .take_link(id)
                .with_context(|| format!("detaching {program}"))?;
            Ok(vec![OwnedLink::Fd(taken.into())])
        })(),
        RegisteredLink::BtfTracePoint { program, id } => (|| {
            let tracepoint: &mut BtfTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            let taken = tracepoint
                .take_link(id)
                .with_context(|| format!("detaching {program}"))?;
            Ok(vec![OwnedLink::Fd(taken.into())])
        })(),
        RegisteredLink::DynamicUProbe { program, id, .. }
        | RegisteredLink::DiagnosticUProbe { program, id } => match id {
            IndividualLinkId::Perf(id) => (|| {
                let probe: &mut UProbe = ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing during detach"))?
                    .try_into()?;
                let taken = probe
                    .take_link(id)
                    .with_context(|| format!("detaching {program}"))?;
                match taken.into_fd_links() {
                    Ok(links) => Ok(links.into_iter().map(OwnedLink::Fd).collect()),
                    Err(link) => Ok(vec![OwnedLink::Probe(link)]),
                }
            })(),
            IndividualLinkId::Multi(fd) => Ok(vec![OwnedLink::Multi(vec![fd])]),
        },
    }
}

fn detach_registered_link(ebpf: &mut Ebpf, link: RegisteredLink) -> Result<()> {
    match link {
        // Detach is drop: closing the last link fd detaches the kernel
        // link, so moving the fds out here releases every leaf.
        RegisteredLink::MultiUProbe { fds, .. } => {
            drop(fds);
            Ok(())
        }
        RegisteredLink::UProbe { program, id, .. } => (|| {
            let probe: &mut UProbe = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            probe
                .detach(id)
                .with_context(|| format!("detaching {program}"))
        })(),
        RegisteredLink::RawTracePoint { program, id } => (|| {
            let tracepoint: &mut RawTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            tracepoint
                .detach(id)
                .with_context(|| format!("detaching {program}"))
        })(),
        RegisteredLink::BtfTracePoint { program, id } => (|| {
            let tracepoint: &mut BtfTracePoint = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing during detach"))?
                .try_into()?;
            tracepoint
                .detach(id)
                .with_context(|| format!("detaching {program}"))
        })(),
        RegisteredLink::DynamicUProbe { program, id, .. }
        | RegisteredLink::DiagnosticUProbe { program, id } => match id {
            IndividualLinkId::Perf(id) => (|| {
                let probe: &mut UProbe = ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing during detach"))?
                    .try_into()?;
                probe
                    .detach(id)
                    .with_context(|| format!("detaching {program}"))
            })(),
            // Detach is drop: closing the fd detaches the link.
            IndividualLinkId::Multi(fd) => {
                drop(fd);
                Ok(())
            }
        },
    }
}

fn detach_wall_ms_since(start: std::time::Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

/// Next recorded detach wall time: a detach that finds no links keeps
/// the real teardown's time instead of overwriting it with ~0 ms.
pub(crate) fn record_detach_wall_ms(previous_ms: u64, detached_any: bool, elapsed_ms: u64) -> u64 {
    if detached_any {
        elapsed_ms
    } else {
        previous_ms
    }
}

fn finish_producer_detach(
    detached: &mut bool,
    failures: &[String],
    result: Result<()>,
) -> Result<()> {
    *detached = result.is_ok() && failures.is_empty();
    result?;
    if !failures.is_empty() {
        bail!(
            "producer detach ownership remains uncertain: {}",
            failures.join("; ")
        );
    }
    Ok(())
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.counter_banks.is_some() {
            self.stop_gate.request_stop();
        }
        if let Some(selected) = &self.native_selection {
            self.stop_gate.request_stop();
            let _ = selected.close();
        }
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        // Refuse continuity before closing any owned producer/hook link.
        self.image_coverage.fail();
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.abandon_collected_with(
            &self.links,
            self.cleanup_worker.as_ref(),
            |original| {
                take_collected_owned_link(ebpf, original)
                    .map(|owned| vec![counter_banks::retain_link(owned, keepalive.as_ref())])
            },
        );
        // Never block on a worker-owned link: leftovers move to the
        // worker and close in the background (at process exit the kernel
        // finishes). Evidence is best-effort; there is no caller to fail.
        if self.links.is_empty() {
            return;
        }
        let leases = Arc::new(
            self.retained_static
                .values()
                .filter_map(RetainedStaticTarget::retirement_lease)
                .collect(),
        );
        let mut owned = Vec::new();
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        for link in std::mem::take(&mut *self.links) {
            let producer = link.producer();
            if let Ok(links) = take_owned_links(&mut self.ebpf, link) {
                owned.extend(links.into_iter().map(|link| {
                    (
                        counter_banks::retain_link(link, keepalive.as_ref()),
                        producer,
                    )
                }));
            }
        }
        if let Some(worker) = self.cleanup_worker.take() {
            worker.submit(owned, leases, DetachOrder);
            drop(worker);
        } else if !owned.is_empty() {
            // A terminal/second-signal path already owns the sole worker.
            // Never introduce another thread or block this destructor on
            // native closes; process exit releases this explicit abandon.
            std::mem::forget((owned, leases));
        }
    }
}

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
