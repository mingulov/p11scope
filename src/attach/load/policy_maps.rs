//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/load.rs

use super::*;
use crate::attach::bpf_sys::{BPF_F_RDONLY_PROG, BPF_MAP_FREEZE};
use crate::bpf_maps::{Shape, Variant};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ExactMapMetadata {
    pub(crate) map_type: MapType,
    pub(crate) key_size: u32,
    pub(crate) value_size: u32,
    pub(crate) max_entries: u32,
    pub(crate) flags: u32,
}

pub(in crate::attach) const fn map_metadata(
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

pub(in crate::attach) const BASE_POLICY_MAPS: [(&str, ExactMapMetadata); 10] = [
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

pub(in crate::attach) const FEATURE_POLICY_MAPS: [(&str, ExactMapMetadata); 2] = [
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

pub(in crate::attach) const DEFAULT_PROGRAMS: [&str; 13] = [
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

pub(in crate::attach) const UNSAFE_PROGRAMS: [&str; 5] = [
    "p11_entry_ia32",
    "p11_entry_template",
    "p11_entry_template_types",
    "p11_entry_template_pair",
    "p11_entry_template_second",
];

#[repr(C)]
#[derive(Default)]
pub(in crate::attach) struct BpfMapFreezeAttr {
    pub(in crate::attach) map_fd: u32,
}

pub(crate) fn policy_map_data<'a>(name: &str, map: &'a Map) -> Result<&'a aya::maps::MapData> {
    match map {
        Map::Array(map) | Map::HashMap(map) | Map::CgroupArray(map) | Map::ProgramArray(map) => {
            Ok(map)
        }
        other => bail!("refusing unexpected {name} policy map variant {other:?}"),
    }
}

/// A policy map by its look alone, for the steps that have only a name.
pub(in crate::attach) fn policy_shape<'a>(
    name: &str,
    map: impl Into<Shape<'a>>,
) -> Result<Shape<'a>> {
    let map = map.into();
    match map.variant() {
        Variant::Array | Variant::HashMap | Variant::CgroupArray | Variant::ProgramArray => Ok(map),
        _ => bail!("refusing unexpected {name} policy map variant {map:?}"),
    }
}

pub(in crate::attach) fn validate_shape(
    name: &str,
    map: Shape<'_>,
    expected: ExactMapMetadata,
) -> Result<()> {
    compare_map_metadata(name, map.metadata(name)?, expected)
}

pub(in crate::attach) fn validate_map_metadata(
    name: &str,
    data: &aya::maps::MapData,
    expected: ExactMapMetadata,
) -> Result<()> {
    compare_map_metadata(name, read_map_metadata(name, data)?, expected)
}

pub(crate) fn read_map_metadata(name: &str, data: &aya::maps::MapData) -> Result<ExactMapMetadata> {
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

pub(in crate::attach) fn compare_map_metadata(
    name: &str,
    actual: ExactMapMetadata,
    expected: ExactMapMetadata,
) -> Result<()> {
    if actual != expected {
        bail!("{name} metadata {actual:?} differs from exact expected {expected:?}");
    }
    Ok(())
}

pub(in crate::attach) fn validate_policy_map(
    ebpf: &Ebpf,
    name: &str,
    expected: ExactMapMetadata,
) -> Result<()> {
    let map = ebpf.shape(name).with_context(|| format!("{name} map"))?;
    validate_shape(name, policy_shape(name, map)?, expected)
}

pub(in crate::attach) fn validate_policy_maps(ebpf: &Ebpf, object_has_unsafe: bool) -> Result<()> {
    for (name, expected) in BASE_POLICY_MAPS {
        validate_policy_map(ebpf, name, expected)?;
    }
    for (name, expected) in FEATURE_POLICY_MAPS {
        if object_has_unsafe {
            validate_policy_map(ebpf, name, expected)?;
        } else if ebpf.shape(name).is_some() {
            bail!("{name} must be absent from the default eBPF object");
        }
    }
    Ok(())
}

/// I4: the PID witness map verdict behind `validate_pid_start_tick_map`:
/// a Detailed session requires the map exactly when this build enabled
/// the birth marker; counter banks forbid it independently of the
/// Detailed build selection.
pub(in crate::attach) fn pid_start_tick_verdict(
    present: bool,
    roots: StaticRoots,
    expected: bool,
) -> Result<()> {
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
pub(in crate::attach) fn pid_witness_expected(journal: bool, marker_build: bool) -> bool {
    journal || marker_build
}

/// I4: requires `PID_START_TICK` exactly where the session's object runs
/// the exec birth (every journal object; the Detailed object of marker
/// builds), and validates its exact metadata. A present map always
/// validates exactly; absence is decided by the verdict above.
pub(in crate::attach) fn validate_pid_start_tick_map(
    ebpf: &Ebpf,
    roots: StaticRoots,
    journal: bool,
) -> Result<()> {
    const NAME: &str = "PID_START_TICK";
    let expected = pid_witness_expected(journal, cfg!(p11scope_birth_marker));
    let map = crate::bpf_maps::scope_filter::starts::map(ebpf);
    pid_start_tick_verdict(map.is_some(), roots, expected)?;
    if let Some(map) = map {
        validate_shape(
            NAME,
            policy_shape(NAME, map)?,
            map_metadata(MapType::Hash, 4, 8, 1_024, BPF_F_RDONLY_PROG),
        )?;
    }
    Ok(())
}

pub(in crate::attach) fn freeze_map<'a>(name: &str, map: impl Into<Shape<'a>>) -> Result<()> {
    let map = if is_identity_map(name) {
        identity_shape(name, map)
    } else {
        policy_shape(name, map)
    }
    .with_context(|| format!("refusing to freeze unexpected {name} map variant"))?;
    map.freeze(name)
}

/// Issue the freeze only after the owning object's exact map contract was
/// checked. Inventory and Detailed have distinct THREAD_OWNER value layouts.
pub(crate) fn freeze_map_data(name: &str, data: &aya::maps::MapData) -> Result<()> {
    let attr = BpfMapFreezeAttr {
        map_fd: data.fd().as_fd().as_raw_fd() as u32,
    };
    // SAFETY: `attr` is the complete zero-reserved BPF_MAP_FREEZE command
    // payload and its borrowed storage remains live for the syscall.
    let rc = unsafe {
        crate::attach::bpf_sys::bpf_raw(
            BPF_MAP_FREEZE,
            &attr as *const BpfMapFreezeAttr,
            size_of_val(&attr),
        )
    };
    if rc == -1 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("freezing {name}"));
    }
    Ok(())
}
