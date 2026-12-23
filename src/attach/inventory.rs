//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Preparation-only capability for the dedicated compact Inventory object.
use super::{
    AttachBackend, ExactMapMetadata, Scope, compare_map_metadata, freeze_map, freeze_map_data,
    map_metadata, publish_and_freeze_tail_calls, read_map_metadata, require_empty_stack_guard,
};
use crate::attach::bpf_sys::BPF_F_RDONLY_PROG;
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
mod capacity;
use capacity::inventory_capacity;

pub(crate) use self::maps::*;
use self::programs::*;

mod maps;
mod programs;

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
                    let (_, usage) = inventory_map_data(
                        "USAGE",
                        crate::bpf_maps::counters::usage::map(ebpf).context("USAGE map")?,
                    )?;
                    validate_inventory_usage_config(
                        capacity,
                        read_map_metadata("USAGE", usage)?.max_entries,
                        map.get(&0, 0)?,
                    )?;
                }
                InventoryPreparation::WriteOwner => {
                    let mut map: Array<_, ThreadOwnerControl> = Array::try_from(
                        crate::bpf_maps::identity_controls::thread_owner::map_mut(
                            state.ebpf_mut()?,
                        )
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
                    let map: Array<_, ThreadOwnerControl> = Array::try_from(
                        crate::bpf_maps::identity_controls::thread_owner::map(state.ebpf()?)
                            .context("OWNER_CTL map")?,
                    )?;
                    validate_inventory_owner_control(map.get(&0, 0)?)?;
                }
                InventoryPreparation::WriteCallerControl => {
                    let mut map: Array<_, ImageIdentityControl> = Array::try_from(
                        crate::bpf_maps::identity_controls::cookie::map_mut(state.ebpf_mut()?)
                            .context("COOKIE_CTL map")?,
                    )?;
                    map.set(0, crate::capacity::TicketPolicy::v2().control_image(), 0)?;
                }
                InventoryPreparation::ReadCallerControl => {
                    let map: Array<_, ImageIdentityControl> = Array::try_from(
                        crate::bpf_maps::identity_controls::cookie::map(state.ebpf()?)
                            .context("COOKIE_CTL map")?,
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
mod info_test_tables;
#[cfg(test)]
mod privileged_tests;
#[cfg(test)]
mod tests;

mod activation;
mod callers;
pub(crate) mod capture;
mod info_manifest;
