//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Preparation-only capability for the dedicated compact Inventory object.
use super::{
    AttachBackend, BPF_F_RDONLY_PROG, ExactMapMetadata, Scope, compare_map_metadata, freeze_map,
    freeze_map_data, map_metadata, publish_and_freeze_tail_calls, read_map_metadata,
    require_empty_stack_guard,
};
use crate::capacity::{CallerBudget, InventoryBudget};
use crate::events::DiscoveryDomain;
use crate::process::PidPin;
use anyhow::{Context as _, Result, bail, ensure};
use aya::maps::{Array, Map, MapData, MapType};
use aya::programs::{ProbeKind, Program, RawTracePoint, UProbe};
use aya::{Ebpf, EbpfLoader};
#[cfg(not(p11scope_small_discovery_ring))]
use p11scope_ebpf_common::INVENTORY_DISCOVERY_BYTES;
use p11scope_ebpf_common::{
    INVENTORY_INFO_BYTES, INVENTORY_OWNER_LIMIT, INVENTORY_USAGE_VERSION, ImageIdentityControl,
    InventoryUsageConfig, PRODUCED_CELLS, ThreadOwnerControl,
};
use std::collections::BTreeMap;
use std::num::NonZeroU32;

/// No links, event domain, or mutable object access exist on this capability.
/// Private activation consumes it before installing any producers.
pub(crate) struct PreparedInventory {
    ebpf: Ebpf,
    discovery_domain: DiscoveryDomain,
    budget: InventoryBudget,
    flavor: InventoryFlavor,
    capacity: NonZeroU32,
    backend: AttachBackend,
    scope: Scope,
    pid_pin: Option<PidPin>,
    /// Whether `--provider-info` rides this preparation: the INFO
    /// programs load (and their ring opens at activation) only
    /// when set, so the default path verifies exactly the usage
    /// set.
    provider_info: bool,
    /// The INFO lane's load-stage failure, when the lane was
    /// requested but one of its programs refused to load. The
    /// usage preparation still succeeded; activation opens no
    /// INFO ring and the capture downgrades info endpoints to
    /// usage entries under this named cause.
    info_gap: Option<String>,
}

#[derive(Clone, Copy)]
enum InventoryFlavor {
    Global,
    Callers(CallerBudget),
}

impl PreparedInventory {
    pub(crate) fn prepare(
        scope: Scope,
        budget: InventoryBudget,
        backend: AttachBackend,
        provider_info: bool,
    ) -> Result<Self> {
        Self::prepare_inner(
            scope,
            budget,
            backend,
            provider_info,
            #[cfg(test)]
            |_, _| Ok(()),
        )
    }

    pub(crate) fn prepare_callers(
        scope: Scope,
        endpoint_budget: InventoryBudget,
        caller_budget: CallerBudget,
        backend: AttachBackend,
        provider_info: bool,
    ) -> Result<Self> {
        Self::prepare_inner_flavor(
            scope,
            None,
            endpoint_budget,
            backend,
            InventoryFlavor::Callers(caller_budget),
            provider_info,
            #[cfg(test)]
            |_, _| Ok(()),
        )
    }

    /// The capture facade's caller preparation: PID scope keeps the custody
    /// the facade already opened and checked, instead of opening another.
    pub(crate) fn prepare_callers_pinned(
        scope: Scope,
        pin: Option<PidPin>,
        endpoint_budget: InventoryBudget,
        caller_budget: CallerBudget,
        backend: AttachBackend,
        provider_info: bool,
    ) -> Result<Self> {
        Self::prepare_inner_flavor(
            scope,
            pin,
            endpoint_budget,
            backend,
            InventoryFlavor::Callers(caller_budget),
            provider_info,
            #[cfg(test)]
            |_, _| Ok(()),
        )
    }

    /// Whether `--provider-info` rides this preparation.
    pub(crate) fn provider_info(&self) -> bool {
        self.provider_info
    }

    /// The INFO lane's load-stage failure, when the lane was
    /// requested but degraded (see the field).
    pub(crate) fn info_gap(&self) -> Option<&str> {
        self.info_gap.as_deref()
    }

    /// Test-only: programs that reached the verifier in this
    /// preparation (loaded), for twins that pin the 12/15 shape
    /// through layers that hide the object. FULL only, like its
    /// callers (P0 has no INFO lane to pin).
    #[cfg(all(test, not(feature = "stub-object-attributes")))]
    pub(super) fn loaded_program_count_for_test(&self) -> usize {
        self.ebpf
            .programs()
            .filter(|(_, program)| program.info().is_ok())
            .count()
    }

    pub(crate) fn endpoint_capacity(&self) -> NonZeroU32 {
        self.capacity
    }

    pub(crate) fn budget(&self) -> InventoryBudget {
        self.budget
    }

    fn prepare_inner(
        scope: Scope,
        budget: InventoryBudget,
        backend: AttachBackend,
        provider_info: bool,
        #[cfg(test)] observe: impl FnMut(&PreparingInventory, InventoryPreparation) -> Result<()>,
    ) -> Result<Self> {
        Self::prepare_inner_flavor(
            scope,
            None,
            budget,
            backend,
            InventoryFlavor::Global,
            provider_info,
            #[cfg(test)]
            observe,
        )
    }

    fn prepare_inner_flavor(
        scope: Scope,
        pinned: Option<PidPin>,
        budget: InventoryBudget,
        backend: AttachBackend,
        flavor: InventoryFlavor,
        provider_info: bool,
        #[cfg(test)] mut observe: impl FnMut(&PreparingInventory, InventoryPreparation) -> Result<()>,
    ) -> Result<Self> {
        let capacity = inventory_capacity(budget)?;
        if let InventoryFlavor::Callers(caller_budget) = flavor {
            ensure!(
                budget == caller_budget.endpoint_budget(),
                "caller endpoint budget differs from Inventory budget"
            );
        }
        let pid_pin = match (&scope, pinned) {
            (Scope::Pid(pid), pinned) => {
                NonZeroU32::new(*pid).context("Inventory PID must be non-zero")?;
                match pinned {
                    Some(pin) => {
                        ensure!(
                            pin.pid() == *pid,
                            "Inventory PID custody names pid {} instead of {pid}",
                            pin.pid()
                        );
                        Some(pin)
                    }
                    None => Some(PidPin::open(*pid).map_err(anyhow::Error::msg)?),
                }
            }
            (Scope::Cgroup { .. } | Scope::System, None) => None,
            (Scope::Cgroup { .. } | Scope::System, Some(_)) => {
                bail!("Inventory PID custody supplied for a non-PID scope")
            }
        };
        // The required vmlinux BTF parse populates the process-wide
        // host_btf cache, so no budgeted job tick pays the cold sysfs
        // re-read, parse, or selector scan.
        let host =
            super::host_btf::shared().context("loading required vmlinux BTF for Inventory")?;
        let state = PreparingInventory {
            ebpf: None,
            discovery_domain: None,
        };
        let execute = |state: &mut PreparingInventory, step| {
            match step {
                InventoryPreparation::LoadObject => {
                    // Fresh maps only. This allocation capacity is immutable
                    // and is not a policy for growing or renewing sessions.
                    let mut loader = EbpfLoader::new();
                    loader
                        .btf(Some(host.btf()))
                        .allow_unsupported_maps()
                        .map_max_entries("USAGE", capacity.get());
                    // Keymeta Task 7 (spec §17.4): the FULL flavors
                    // size the endpoint→kind publication beside USAGE.
                    // The P0 object carries no such map.
                    #[cfg(not(feature = "stub-object-attributes"))]
                    loader.map_max_entries("INFO_KIND", capacity.get());
                    let bytes = match flavor {
                        InventoryFlavor::Global => crate::EBPF_INVENTORY_OBJECT,
                        InventoryFlavor::Callers(caller_budget) => {
                            loader
                                .map_max_entries("ENDPOINT_OBJECT", capacity.get())
                                .map_max_entries(
                                    "CALLER_USE",
                                    callers::caller_use_capacity(caller_budget)?,
                                );
                            crate::EBPF_INVENTORY_CALLERS_OBJECT
                        }
                    };
                    state.ebpf = Some(
                        loader
                            .load(bytes)
                            .context("loading fresh Inventory object with exact capacity")?,
                    );
                }
                InventoryPreparation::ValidateMaps => match flavor {
                    InventoryFlavor::Global => {
                        validate_runtime_inventory_maps(state.ebpf()?, capacity)?
                    }
                    InventoryFlavor::Callers(caller_budget) => {
                        callers::validate_runtime_caller_maps(state.ebpf()?, caller_budget)?
                    }
                },
                InventoryPreparation::ValidatePrograms => {
                    validate_runtime_inventory_programs(
                        state.ebpf()?,
                        matches!(flavor, InventoryFlavor::Callers(_)),
                    )?;
                }
                InventoryPreparation::PublishScope => {
                    crate::scope::publish_inventory(
                        state.ebpf_mut()?,
                        &scope,
                        matches!(flavor, InventoryFlavor::Callers(_)),
                    )?;
                }
                InventoryPreparation::WriteUsageConfig => {
                    let mut map: Array<_, InventoryUsageConfig> = Array::try_from(
                        state
                            .ebpf_mut()?
                            .map_mut("USAGE_CONFIG")
                            .context("USAGE_CONFIG map")?,
                    )?;
                    map.set(
                        0,
                        InventoryUsageConfig {
                            version: INVENTORY_USAGE_VERSION,
                            endpoint_capacity: capacity.get(),
                        },
                        0,
                    )?;
                }
                InventoryPreparation::ReadUsageConfig => {
                    let ebpf = state.ebpf()?;
                    let map: Array<_, InventoryUsageConfig> =
                        Array::try_from(ebpf.map("USAGE_CONFIG").context("USAGE_CONFIG map")?)?;
                    let (_, usage) =
                        inventory_map_data("USAGE", ebpf.map("USAGE").context("USAGE map")?)?;
                    validate_inventory_usage_config(
                        capacity,
                        read_map_metadata("USAGE", usage)?.max_entries,
                        map.get(&0, 0)?,
                    )?;
                }
                InventoryPreparation::WriteOwner => {
                    let mut map: Array<_, ThreadOwnerControl> = Array::try_from(
                        state
                            .ebpf_mut()?
                            .map_mut("OWNER_CTL")
                            .context("OWNER_CTL map")?,
                    )?;
                    map.set(
                        0,
                        ThreadOwnerControl {
                            limit: INVENTORY_OWNER_LIMIT,
                            ..ThreadOwnerControl::default()
                        },
                        0,
                    )?;
                }
                InventoryPreparation::ReadOwner => {
                    let map: Array<_, ThreadOwnerControl> =
                        Array::try_from(state.ebpf()?.map("OWNER_CTL").context("OWNER_CTL map")?)?;
                    validate_inventory_owner_control(map.get(&0, 0)?)?;
                }
                InventoryPreparation::WriteCallerControl => {
                    let mut map: Array<_, ImageIdentityControl> = Array::try_from(
                        state
                            .ebpf_mut()?
                            .map_mut("COOKIE_CTL")
                            .context("COOKIE_CTL map")?,
                    )?;
                    map.set(0, crate::capacity::TicketPolicy::v2().control_image(), 0)?;
                }
                InventoryPreparation::ReadCallerControl => {
                    let map: Array<_, ImageIdentityControl> = Array::try_from(
                        state.ebpf()?.map("COOKIE_CTL").context("COOKIE_CTL map")?,
                    )?;
                    callers::validate_caller_control(map.get(&0, 0)?)?;
                }
                InventoryPreparation::Freeze(name) => {
                    let map = state
                        .ebpf()?
                        .map(name)
                        .with_context(|| format!("{name} map"))?;
                    if name == "STACK_GUARD" {
                        require_empty_stack_guard(map)?;
                    }
                    freeze_inventory_map(name, map)?;
                }
                InventoryPreparation::LoadProgram(name, mode) => {
                    // Test-only pre-load fault (see
                    // `with_load_program_fault`): fires before the
                    // kernel load, so the program stays genuinely
                    // unloaded — unlike the post-step observer,
                    // which runs after the real load succeeded.
                    #[cfg(test)]
                    if let Some(reason) = take_load_program_fault(name) {
                        bail!("injected load failure for {name}: {reason}");
                    }
                    let program = state
                        .ebpf_mut()?
                        .program_mut(name)
                        .with_context(|| format!("Inventory program {name}"))?;
                    match mode {
                        InventoryProgramLoad::RawTracePoint => {
                            let program: &mut RawTracePoint = program.try_into()?;
                            program.load()?;
                        }
                        InventoryProgramLoad::UProbe | InventoryProgramLoad::UProbeMulti => {
                            let program: &mut UProbe = program.try_into()?;
                            if mode == InventoryProgramLoad::UProbeMulti {
                                program.load_multi()?;
                            } else {
                                program.load()?;
                            }
                        }
                    }
                }
                InventoryPreparation::PublishTailCalls => {
                    publish_and_freeze_tail_calls(state.ebpf_mut()?, false)?;
                }
                InventoryPreparation::RetainDiscovery => {
                    state.discovery_domain = Some(DiscoveryDomain::from_discovery(state.ebpf()?)?);
                }
                InventoryPreparation::RecheckCustody => {
                    if let Some(pin) = &pid_pin {
                        require_inventory_custody_with(|| {
                            pin.original_exited()
                                .map(|exited| !exited)
                                .map_err(anyhow::Error::msg)
                        })?;
                    }
                }
            }
            #[cfg(test)]
            observe(state, step)?;
            Ok(())
        };
        let outcome = match flavor {
            InventoryFlavor::Global => {
                prepare_inventory_with(backend, state, provider_info, execute)?
            }
            InventoryFlavor::Callers(caller_budget) => callers::prepare_caller_inventory_with(
                budget,
                caller_budget,
                backend,
                state,
                provider_info,
                execute,
            )?,
        };
        let InventoryPreparationOutcome {
            state: mut prepared,
            info_gap,
        } = outcome;
        Ok(Self {
            ebpf: prepared
                .ebpf
                .take()
                .context("Inventory preparation omitted object")?,
            discovery_domain: prepared
                .discovery_domain
                .take()
                .context("Inventory preparation omitted retained DISCOVERY")?,
            budget,
            flavor,
            capacity,
            backend,
            scope,
            pid_pin,
            provider_info,
            info_gap,
        })
    }
}

// A failed transaction drops both the fresh object and any acquired domain.
// These temporary Options never weaken the returned capability's invariants.
struct PreparingInventory {
    ebpf: Option<Ebpf>,
    discovery_domain: Option<DiscoveryDomain>,
}
impl PreparingInventory {
    fn ebpf(&self) -> Result<&Ebpf> {
        self.ebpf
            .as_ref()
            .context("Inventory object has not been loaded")
    }
    fn ebpf_mut(&mut self) -> Result<&mut Ebpf> {
        self.ebpf
            .as_mut()
            .context("Inventory object has not been loaded")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InventoryMapKind {
    Array,
    Hash,
    CgroupArray,
    ProgramArray,
    PerCpuArray,
    RingBuf,
    Unsupported,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InventoryProgramKind {
    Entry,
    Return,
    RawTracePoint,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InventoryProgramLoad {
    UProbe,
    UProbeMulti,
    RawTracePoint,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InventoryPreparation {
    LoadObject,
    ValidateMaps,
    ValidatePrograms,
    PublishScope,
    WriteUsageConfig,
    ReadUsageConfig,
    WriteOwner,
    ReadOwner,
    WriteCallerControl,
    ReadCallerControl,
    Freeze(&'static str),
    LoadProgram(&'static str, InventoryProgramLoad),
    PublishTailCalls,
    RetainDiscovery,
    RecheckCustody,
}

/// The DISCOVERY size this build's Inventory objects compiled with: the
/// shared 8 MiB constant, or 4 KiB when `P11SCOPE_SMALL_DISCOVERY_RING=1`
/// built them (the host dependency never carries that feature, so the
/// small size is mirrored here from the build script's cfg). Both the
/// exact-map validator and the lifecycle high-water share pin it.
#[cfg(not(p11scope_small_discovery_ring))]
pub(crate) const EXPECTED_INVENTORY_DISCOVERY_BYTES: u32 = INVENTORY_DISCOVERY_BYTES;
#[cfg(p11scope_small_discovery_ring)]
pub(crate) const EXPECTED_INVENTORY_DISCOVERY_BYTES: u32 = 4_096;

/// Keymeta Task 7 (spec §17.4): the expected INFO ring bytes (64
/// KiB, both flavors, every build).
pub(crate) const EXPECTED_INVENTORY_INFO_BYTES: u32 = INVENTORY_INFO_BYTES;

fn inventory_capacity(budget: InventoryBudget) -> Result<NonZeroU32> {
    let n =
        u32::try_from(budget.endpoint_limit()).context("Inventory budget exceeds u32 capacity")?;
    let n = NonZeroU32::new(n).context("Inventory budget capacity must be non-zero")?;
    if budget.payload_bytes() != u64::from(n.get()) * 8 {
        bail!("Inventory payload budget disagrees with its endpoint capacity");
    }
    Ok(n)
}

fn inventory_maps(
    capacity: NonZeroU32,
) -> BTreeMap<&'static str, (InventoryMapKind, ExactMapMetadata)> {
    use InventoryMapKind as K;
    #[cfg_attr(feature = "stub-object-attributes", allow(unused_mut))]
    let mut rows = vec![
        (
            "CONFIG",
            K::Array,
            map_metadata(MapType::Array, 4, 8, 2, BPF_F_RDONLY_PROG),
        ),
        (
            "PID_FILTER",
            K::Hash,
            map_metadata(MapType::Hash, 4, 8, 1024, BPF_F_RDONLY_PROG),
        ),
        (
            "CGROUP_FILTER",
            K::CgroupArray,
            map_metadata(MapType::CgroupArray, 4, 4, 1, 0),
        ),
        (
            "TAIL_CALLS",
            K::ProgramArray,
            map_metadata(MapType::ProgramArray, 4, 4, 2, 0),
        ),
        // The usage entries' kernel-stack opt-out; never populated, frozen
        // empty before any load (they load for uprobe-multi under multi).
        (
            "STACK_GUARD",
            K::ProgramArray,
            map_metadata(MapType::ProgramArray, 4, 4, 1, 0),
        ),
        (
            "EVIDENCE",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, 11, 0),
        ),
        (
            "COUNTERS",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, 5, 0),
        ),
        // Per-ring submitted records: the kernel half of the ring
        // cross-check. Tracks ebpf-common PRODUCED_CELLS.
        (
            "PRODUCED",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, PRODUCED_CELLS, 0),
        ),
        (
            "DISCOVERY",
            K::RingBuf,
            map_metadata(
                MapType::RingBuf,
                0,
                0,
                EXPECTED_INVENTORY_DISCOVERY_BYTES,
                0,
            ),
        ),
        (
            "DISCOVERY_STATE",
            K::Hash,
            map_metadata(MapType::Hash, 24, 24, 64, 0),
        ),
        (
            "THREAD_OWNER",
            K::Unsupported,
            map_metadata(MapType::TaskStorage, 4, 544, 0, 1),
        ),
        (
            "OWNER_CTL",
            K::Array,
            map_metadata(MapType::Array, 4, 56, 1, 0),
        ),
        (
            "USAGE",
            K::Array,
            map_metadata(MapType::Array, 4, 8, capacity.get(), 0),
        ),
        (
            "USAGE_CONFIG",
            K::Array,
            map_metadata(MapType::Array, 4, 8, 1, BPF_F_RDONLY_PROG),
        ),
        (
            "USAGE_EVIDENCE",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, 3, 0),
        ),
    ];
    // Keymeta Task 7 (spec §17.4): the FULL manifest gains the
    // `INFO_START` stash, the `INFO_LIVE` live-slot sets, the
    // `INFO` ring, the `INFO_KIND` publication and the
    // `INFO_EVIDENCE` cells. The P0 manifest keeps the pre-info set.
    #[cfg(not(feature = "stub-object-attributes"))]
    rows.extend([
        (
            "INFO_START",
            K::Hash,
            map_metadata(MapType::Hash, 16, 32, 1024, 0),
        ),
        (
            "INFO_LIVE",
            K::Hash,
            map_metadata(MapType::Hash, 16, 32, 1024, 0),
        ),
        (
            "INFO",
            K::RingBuf,
            map_metadata(MapType::RingBuf, 0, 0, EXPECTED_INVENTORY_INFO_BYTES, 0),
        ),
        (
            "INFO_KIND",
            K::Array,
            map_metadata(MapType::Array, 4, 8, capacity.get(), BPF_F_RDONLY_PROG),
        ),
        (
            "INFO_EVIDENCE",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, 5, 0),
        ),
    ]);
    rows.into_iter()
        .map(|(name, kind, meta)| (name, (kind, meta)))
        .collect()
}

fn validate_inventory_maps(
    actual: &BTreeMap<String, (InventoryMapKind, ExactMapMetadata)>,
    capacity: NonZeroU32,
) -> Result<()> {
    let expected = inventory_maps(capacity);
    if !actual
        .keys()
        .map(String::as_str)
        .eq(expected.keys().copied())
    {
        bail!(
            "Inventory map names {:?} differ from {:?}",
            actual.keys(),
            expected.keys()
        );
    }
    for (name, (kind, metadata)) in expected {
        let (actual_kind, actual_metadata) = actual[name];
        if actual_kind != kind {
            bail!("Inventory {name} map variant {actual_kind:?} differs from {kind:?}");
        }
        compare_map_metadata(name, actual_metadata, metadata)?;
    }
    Ok(())
}

/// Keymeta Task 7 `INFO_KIND` cell IO (spec §17.4, fix9 R1): the
/// endpoint→kind publication with the kind in the low byte.
pub(super) trait InfoKindIo {
    fn read_kind(&mut self, endpoint: u32) -> Result<u64>;
    fn write_kind(&mut self, endpoint: u32, value: u64) -> Result<()>;
}

/// Publish one endpoint's info kind: the cell must read zero
/// (usage-only so far), the kind writes once with the kind in the
/// low byte, and the read-back must agree. Re-publication, a
/// nonzero cell, kind zero and a readback mismatch all refuse.
/// Follows the `ENDPOINT_OBJECT` precedent exactly, except that the
/// map is never frozen: endpoints are admitted during capture
/// extends, after preparation loaded the programs.
pub(super) fn publish_info_kind_with<I: InfoKindIo>(
    io: &mut I,
    endpoint: u32,
    kind: u8,
) -> Result<()> {
    if kind == 0 {
        bail!("info kind 0 is usage-only and never publishes");
    }
    let old = io.read_kind(endpoint)?;
    if old != 0 {
        bail!(
            "info endpoint {endpoint} already publishes kind {}",
            old as u8
        );
    }
    let value = u64::from(kind);
    io.write_kind(endpoint, value)?;
    if io.read_kind(endpoint)? != value {
        bail!("info endpoint {endpoint} kind readback differs");
    }
    Ok(())
}

/// One revoke cell's next native substep: the paced loop carries
/// this across extends, so a quantum that ends mid-cell resumes at
/// the pending map operation instead of redoing finished work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RevokeSubstep {
    /// Read the cell (a zero cell completes the revoke at once).
    ReadInitial,
    /// Write the observed-nonzero cell back to zero.
    WriteZero,
    /// Read the zeroed cell back.
    ReadBack,
}

/// What one paced revoke step did with its cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RevokeStepOutcome {
    /// The cell reads zero (revoked, or already zero): done.
    Done,
    /// The extend deadline passed before the next map operation:
    /// the cell keeps its state and the next extend resumes at
    /// `next` without redoing finished operations.
    Yielded { next: RevokeSubstep },
}

/// Revoke one endpoint's info kind within one extend's window
/// (spec §17.4, INV-2): after a later pass proved the endpoint's
/// names aliased, the cell writes back to zero with a read-back,
/// barring new stashes there. Already-zero cells (never published,
/// or revoked before) complete with one read, so revocation is
/// idempotent; the attach set never re-publishes a revoked
/// endpoint, so it is irreversible. No native map operation starts
/// at or past `deadline` — the step yields at the pending substep
/// instead, and the next extend resumes there without redoing
/// finished operations.
pub(super) fn revoke_info_kind_step<I: InfoKindIo, F: FnMut() -> std::time::Instant + ?Sized>(
    io: &mut I,
    endpoint: u32,
    resume: RevokeSubstep,
    deadline: std::time::Instant,
    now: &mut F,
) -> Result<RevokeStepOutcome> {
    let mut next = resume;
    loop {
        if now() >= deadline {
            return Ok(RevokeStepOutcome::Yielded { next });
        }
        match next {
            RevokeSubstep::ReadInitial => {
                if io.read_kind(endpoint)? == 0 {
                    return Ok(RevokeStepOutcome::Done);
                }
                next = RevokeSubstep::WriteZero;
            }
            RevokeSubstep::WriteZero => {
                io.write_kind(endpoint, 0)?;
                next = RevokeSubstep::ReadBack;
            }
            RevokeSubstep::ReadBack => {
                if io.read_kind(endpoint)? != 0 {
                    bail!("info endpoint {endpoint} kind revocation readback differs");
                }
                return Ok(RevokeStepOutcome::Done);
            }
        }
    }
}

fn freeze_inventory_map(name: &str, map: &Map) -> Result<()> {
    if name != "THREAD_OWNER" {
        return freeze_map(name, map);
    }
    let Map::Unsupported(data) = map else {
        bail!("Inventory refuses unexpected THREAD_OWNER map variant");
    };
    validate_inventory_owner_freeze_metadata(read_map_metadata(name, data)?)?;
    freeze_map_data(name, data)
}

fn validate_inventory_owner_freeze_metadata(actual: ExactMapMetadata) -> Result<()> {
    let (_, expected) = inventory_maps(NonZeroU32::MIN)["THREAD_OWNER"];
    compare_map_metadata("THREAD_OWNER", actual, expected)
}

fn inventory_map_data<'a>(name: &str, map: &'a Map) -> Result<(InventoryMapKind, &'a MapData)> {
    use InventoryMapKind as K;
    match map {
        Map::Array(data) => Ok((K::Array, data)),
        Map::HashMap(data) => Ok((K::Hash, data)),
        Map::CgroupArray(data) => Ok((K::CgroupArray, data)),
        Map::ProgramArray(data) => Ok((K::ProgramArray, data)),
        Map::PerCpuArray(data) => Ok((K::PerCpuArray, data)),
        Map::RingBuf(data) => Ok((K::RingBuf, data)),
        Map::Unsupported(data) if matches!(name, "THREAD_OWNER" | "TASK_COOKIE") => {
            Ok((K::Unsupported, data))
        }
        other => bail!("Inventory refuses {name} map variant {other:?}"),
    }
}

fn validate_runtime_inventory_maps(ebpf: &Ebpf, capacity: NonZeroU32) -> Result<()> {
    let actual = ebpf
        .maps()
        .map(|(name, map)| {
            let (kind, data) = inventory_map_data(name, map)?;
            Ok((name.to_string(), (kind, read_map_metadata(name, data)?)))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    validate_inventory_maps(&actual, capacity)
}

/// Keymeta Task 7 (spec §17.4): the FULL inventory flavors carry
/// the inventory info pair beside the usage entries (12 → 15); the
/// P0 flavor omits the info programs (exact 12-program list), so P0
/// acquires no info bytes.
#[cfg(feature = "stub-object-attributes")]
const INVENTORY_PROGRAMS: [(&str, InventoryProgramKind); 12] = {
    use InventoryProgramKind::*;
    [
        ("dl_debug_state", Entry),
        ("function_list_entry", Entry),
        ("function_list_return", Return),
        ("interface_entry", Entry),
        ("interface_list_entry", Entry),
        ("interface_list_return", Return),
        ("interface_list_worker", Return),
        ("interface_return", Return),
        ("p11_usage_entry_ia32", Entry),
        ("p11_usage_entry_lp64", Entry),
        ("sched_process_exec", RawTracePoint),
        ("sched_process_exit", RawTracePoint),
    ]
};

/// Keymeta Task 7 (spec §17.4): the FULL inventory flavors carry
/// the inventory info pair beside the usage entries (12 → 15).
#[cfg(not(feature = "stub-object-attributes"))]
const INVENTORY_PROGRAMS: [(&str, InventoryProgramKind); 15] = {
    use InventoryProgramKind::*;
    [
        ("dl_debug_state", Entry),
        ("function_list_entry", Entry),
        ("function_list_return", Return),
        ("interface_entry", Entry),
        ("interface_list_entry", Entry),
        ("interface_list_return", Return),
        ("interface_list_worker", Return),
        ("interface_return", Return),
        ("p11_info_entry_ia32", Entry),
        ("p11_info_entry_lp64", Entry),
        ("p11_info_return", Return),
        ("p11_usage_entry_ia32", Entry),
        ("p11_usage_entry_lp64", Entry),
        ("sched_process_exec", RawTracePoint),
        ("sched_process_exit", RawTracePoint),
    ]
};

/// The opt-in INFO programs inside [`INVENTORY_PROGRAMS`] (FULL
/// only): the object always carries them, but a preparation loads
/// (verifies) them only with `--provider-info`, like the journal
/// length pair under `--key-sizes`.
#[cfg(not(feature = "stub-object-attributes"))]
const INFO_PROGRAMS: [&str; 3] = [
    "p11_info_entry_ia32",
    "p11_info_entry_lp64",
    "p11_info_return",
];
#[cfg(feature = "stub-object-attributes")]
const INFO_PROGRAMS: [&str; 0] = [];

fn is_info_program(name: &str) -> bool {
    INFO_PROGRAMS.contains(&name)
}

/// Programs one preparation loads, in [`INVENTORY_PROGRAMS`]
/// order: the usage set always, plus the INFO pair only with
/// `--provider-info`. Aya verifies each program at its own load,
/// so with the flag off the INFO code is never even verified.
/// The object's program inventory itself is flag-independent and
/// still validated exactly ([`validate_inventory_programs`]).
fn inventory_load_programs(provider_info: bool) -> Vec<&'static str> {
    INVENTORY_PROGRAMS
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| provider_info || !is_info_program(name))
        .collect()
}

fn validate_inventory_programs(actual: &BTreeMap<String, InventoryProgramKind>) -> Result<()> {
    let expected: BTreeMap<_, _> = INVENTORY_PROGRAMS
        .into_iter()
        .map(|(name, kind)| (name.to_string(), kind))
        .collect();
    if *actual != expected {
        bail!("Inventory program names/kinds {actual:?} differ from {expected:?}");
    }
    Ok(())
}

fn validate_runtime_inventory_programs(ebpf: &Ebpf, callers: bool) -> Result<()> {
    const BASELINE: &str = "p11_inventory_image_baseline";
    if callers {
        ensure!(
            matches!(ebpf.program(BASELINE), Some(Program::Iter(_))),
            "caller Inventory requires its identity-only iterator"
        );
    } else {
        ensure!(
            ebpf.program(BASELINE).is_none(),
            "global Inventory must not contain caller identity iterator"
        );
    }
    let actual = ebpf
        .programs()
        .filter(|(name, _)| *name != BASELINE)
        .map(|(name, program)| {
            let kind = match program {
                Program::UProbe(probe) => match probe.kind() {
                    ProbeKind::Entry => InventoryProgramKind::Entry,
                    ProbeKind::Return => InventoryProgramKind::Return,
                },
                Program::RawTracePoint(_) => InventoryProgramKind::RawTracePoint,
                _ => bail!("Inventory refuses program {name} with a non-Inventory kind"),
            };
            Ok((name.to_string(), kind))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    validate_inventory_programs(&actual)
}

fn inventory_program_load(name: &str, backend: AttachBackend) -> Result<InventoryProgramLoad> {
    let kind = INVENTORY_PROGRAMS
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, kind)| *kind)
        .with_context(|| format!("unknown Inventory program {name}"))?;
    Ok(match kind {
        InventoryProgramKind::RawTracePoint => InventoryProgramLoad::RawTracePoint,
        InventoryProgramKind::Entry
            if backend == AttachBackend::Multi
                && matches!(
                    name,
                    "p11_usage_entry_lp64"
                        | "p11_usage_entry_ia32"
                        | "p11_info_entry_lp64"
                        | "p11_info_entry_ia32"
                ) =>
        {
            InventoryProgramLoad::UProbeMulti
        }
        // Keymeta Task 7 (spec §17.4): the info return's group
        // links need the multi load under the Multi backend; the
        // lifecycle roots stay plain.
        InventoryProgramKind::Return
            if backend == AttachBackend::Multi && name == "p11_info_return" =>
        {
            InventoryProgramLoad::UProbeMulti
        }
        InventoryProgramKind::Entry | InventoryProgramKind::Return => InventoryProgramLoad::UProbe,
    })
}

fn validate_inventory_usage_config(
    capacity: NonZeroU32,
    actual: u32,
    config: InventoryUsageConfig,
) -> Result<()> {
    if !config.is_valid() || config.endpoint_capacity != capacity.get() || actual != capacity.get()
    {
        bail!(
            "USAGE_CONFIG {config:?}, USAGE capacity {actual}, and Inventory budget {} disagree",
            capacity.get()
        );
    }
    Ok(())
}

fn validate_inventory_owner_control(control: ThreadOwnerControl) -> Result<()> {
    if [
        control.limit,
        control.outstanding,
        control.poison,
        control.admission_failures,
        control.reclamation_failures,
        control.abandoned_start,
        control.abandoned_discovery,
    ] != [INVENTORY_OWNER_LIMIT, 0, 0, 0, 0, 0, 0]
    {
        bail!("OWNER_CTL exact Inventory readback differs: {control:?}");
    }
    Ok(())
}

/// One preparation's result: the threaded state plus the INFO
/// lane's degradation cause when the lane was requested but one
/// of its programs refused to load. Usage preparation succeeds
/// either way; the gap rides along instead of aborting it.
#[derive(Debug)]
struct InventoryPreparationOutcome<T> {
    state: T,
    info_gap: Option<String>,
}

fn prepare_inventory_with<T>(
    backend: AttachBackend,
    state: T,
    provider_info: bool,
    operation: impl FnMut(&mut T, InventoryPreparation) -> Result<()>,
) -> Result<InventoryPreparationOutcome<T>> {
    prepare_inventory_with_kind(backend, state, false, provider_info, operation)
}

fn prepare_inventory_with_kind<T>(
    backend: AttachBackend,
    mut state: T,
    caller: bool,
    provider_info: bool,
    mut operation: impl FnMut(&mut T, InventoryPreparation) -> Result<()>,
) -> Result<InventoryPreparationOutcome<T>> {
    use InventoryPreparation::*;
    let initial = [
        LoadObject,
        ValidateMaps,
        ValidatePrograms,
        PublishScope,
        WriteUsageConfig,
        ReadUsageConfig,
        WriteOwner,
        ReadOwner,
        Freeze("PID_FILTER"),
        Freeze("CGROUP_FILTER"),
        Freeze("USAGE_CONFIG"),
        Freeze("THREAD_OWNER"),
        Freeze("OWNER_CTL"),
        Freeze("USAGE"),
        Freeze("STACK_GUARD"),
    ];
    for step in initial {
        operation(&mut state, step).with_context(|| format!("preparing Inventory: {step:?}"))?;
    }
    if caller {
        for step in [
            WriteCallerControl,
            ReadCallerControl,
            Freeze("TASK_COOKIE"),
            Freeze("COOKIE_CTL"),
            Freeze("CALLER_USE"),
        ] {
            operation(&mut state, step)
                .with_context(|| format!("preparing caller Inventory: {step:?}"))?;
        }
    }
    // The INFO lane is all-or-nothing beside the usage set: with
    // the flag off its programs never load; with it on, the first
    // INFO load failure degrades the lane alone (the remaining
    // INFO programs are skipped and the named cause rides the
    // outcome) while every usage load stays fatal on failure.
    let mut info_gap = None;
    for name in inventory_load_programs(provider_info) {
        if info_gap.is_some() && is_info_program(name) {
            continue;
        }
        let step = LoadProgram(name, inventory_program_load(name, backend)?);
        if let Err(error) = operation(&mut state, step) {
            if is_info_program(name) {
                info_gap = Some(format!(
                    "provider-info program {name} failed to load: {error:#}"
                ));
            } else {
                return Err(error).with_context(|| format!("preparing Inventory: {step:?}"));
            }
        }
    }
    for step in [
        Freeze("CONFIG"),
        PublishTailCalls,
        RetainDiscovery,
        RecheckCustody,
    ] {
        operation(&mut state, step).with_context(|| format!("preparing Inventory: {step:?}"))?;
    }
    Ok(InventoryPreparationOutcome { state, info_gap })
}

fn require_inventory_custody_with(check: impl FnOnce() -> Result<bool>) -> Result<()> {
    if !check().context("rechecking Inventory PID custody")? {
        bail!("Inventory PID custody became stale before preparation completed");
    }
    Ok(())
}

// Test-only pre-load fault injection for program loads: while
// armed for `program`, the next `LoadProgram(program, _)` step
// fails before touching the kernel, so privileged twins
// reproduce a true refusal state (the program stays unloaded).
// Single-shot per arm; restored when the closure returns, so a
// panicking test never leaks an armed fault into the next serial
// privileged cell. Production builds carry no hook.
#[cfg(test)]
thread_local! {
    static LOAD_PROGRAM_FAULT: std::cell::RefCell<Option<(String, String)>> =
        const { std::cell::RefCell::new(None) };
}

/// Test-only: run `run` with a pre-load fault armed for `program`.
#[cfg(test)]
fn with_load_program_fault<R>(program: &str, reason: &str, run: impl FnOnce() -> R) -> R {
    struct Restore(Option<(String, String)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            LOAD_PROGRAM_FAULT.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(LOAD_PROGRAM_FAULT.with(|slot| {
        slot.borrow_mut()
            .replace((program.to_string(), reason.to_string()))
    }));
    run()
}

/// Test-only: take the armed pre-load fault when `name` matches.
#[cfg(test)]
fn take_load_program_fault(name: &str) -> Option<String> {
    LOAD_PROGRAM_FAULT.with(|slot| {
        let mut fault = slot.borrow_mut();
        match fault.as_ref() {
            Some((program, _)) if program == name => fault.take().map(|(_, reason)| reason),
            _ => None,
        }
    })
}

#[cfg(test)]
mod privileged_tests;
#[cfg(test)]
mod tests;

mod activation;
mod callers;
pub(crate) mod capture;
