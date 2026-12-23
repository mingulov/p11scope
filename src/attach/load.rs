//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;
mod policy_map_names;
pub(super) use policy_map_names::{PAIR_POLICY_MAP, STACK_GUARD_MAP, TAIL_POLICY_MAP};

pub(crate) use self::flavor::*;
pub(crate) use self::identity_maps::*;
pub(crate) use self::kernel_probes::*;
pub(super) use self::map_elements::*;
pub(crate) use self::policy_maps::*;
pub(crate) use self::refusals::*;

mod flavor;
mod identity_maps;
mod kernel_probes;
mod map_elements;
mod policy_maps;
mod refusals;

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

/// STATS entries the loader creates for this session: a Detailed session
/// loads the plan's sized ceiling (even when it equals the compiled
/// default, a no-op override); counter sessions keep their own fixed
/// STATS, and Inventory plans never reach the Detailed loader.
pub(super) fn stats_map_slots(
    policy: crate::plan::AdmissionPolicy,
    counter_session: bool,
) -> Option<u32> {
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
pub(super) fn host_stats_slots() -> Option<u32> {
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

pub(super) fn load_capture_object_with_images(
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

pub(super) fn load_capture_object_bytes_with_images(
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
        loader.map_max_entries("SLOT_OBJECT", slots);
        loader.map_max_entries("INTERNAL", slots);
    }
    // Journal sessions size the length stash by flag (spec §8.2);
    // objects without the map ignore the override.
    if let Some(entries) = evidence_start_entries {
        loader.map_max_entries("EVIDENCE_START", entries);
    }
    loader.load(object)
}

pub(super) fn validate_runtime_maps(ebpf: &Ebpf, discovery_bytes: u32) -> Result<()> {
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

pub(super) fn expected_programs(unsafe_enabled: bool) -> BTreeSet<&'static str> {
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

pub(super) fn validate_program_inventory(ebpf: &Ebpf, unsafe_enabled: bool) -> Result<()> {
    validate_program_inventory_with_roots(ebpf, unsafe_enabled, StaticRoots::Detailed)
}

pub(super) fn validate_program_inventory_with_roots(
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

impl Session {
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
            lifecycle: session.lifecycle_tracking_unavailable().is_none(),
            scope: session.process_creation_tracking_unavailable().is_none(),
        })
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
            self.detach.quarantine(),
            self.detach.reasons(),
            &targets.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        )?;
        preflight_pinned_identity(targets, objects)?;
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

    pub(crate) fn take_root_seed(&mut self) -> Option<RootSeed> {
        self.root_seed.take()
    }

    /// The profile lane's `evidence.attach_backend` (DR-CLASSIC-PID0).
    pub(crate) fn attach_backend_evidence(&self) -> crate::render::AttachBackendEvidence {
        crate::render::AttachBackendEvidence {
            selection: match self.choice.selection() {
                BackendSelection::Auto => "auto",
                BackendSelection::Multi => "multi",
                BackendSelection::Singles => "singles",
            },
            fallback: self.choice.fallback().map(str::to_string),
            scope_filter: self.scope_filter(),
        }
    }

    /// Why an `auto` session runs per-offset links, else `None`.
    pub(crate) fn backend_fallback(&self) -> Option<&str> {
        self.choice.fallback()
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
}
