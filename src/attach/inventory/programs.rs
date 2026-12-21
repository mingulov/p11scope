//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory.rs

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InventoryProgramKind {
    Entry,
    Return,
    RawTracePoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InventoryProgramLoad {
    UProbe,
    UProbeMulti,
    RawTracePoint,
}

/// Keymeta Task 7 (spec §17.4): the FULL inventory flavors carry
/// the inventory info pair beside the usage entries (12 → 15); the
/// P0 flavor omits the info programs (exact 12-program list), so P0
/// acquires no info bytes.
#[cfg(feature = "stub-object-attributes")]
pub(super) const INVENTORY_PROGRAMS: [(&str, InventoryProgramKind); 12] = {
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
pub(super) const INVENTORY_PROGRAMS: [(&str, InventoryProgramKind); 15] = {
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
pub(super) const INFO_PROGRAMS: [&str; 3] = [
    "p11_info_entry_ia32",
    "p11_info_entry_lp64",
    "p11_info_return",
];

#[cfg(feature = "stub-object-attributes")]
pub(super) const INFO_PROGRAMS: [&str; 0] = [];

pub(super) fn is_info_program(name: &str) -> bool {
    INFO_PROGRAMS.contains(&name)
}

/// Programs one preparation loads, in [`INVENTORY_PROGRAMS`]
/// order: the usage set always, plus the INFO pair only with
/// `--provider-info`. Aya verifies each program at its own load,
/// so with the flag off the INFO code is never even verified.
/// The object's program inventory itself is flag-independent and
/// still validated exactly ([`validate_inventory_programs`]).
pub(super) fn inventory_load_programs(provider_info: bool) -> Vec<&'static str> {
    INVENTORY_PROGRAMS
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| provider_info || !is_info_program(name))
        .collect()
}

pub(super) fn validate_inventory_programs(
    actual: &BTreeMap<String, InventoryProgramKind>,
) -> Result<()> {
    let expected: BTreeMap<_, _> = INVENTORY_PROGRAMS
        .into_iter()
        .map(|(name, kind)| (name.to_string(), kind))
        .collect();
    if *actual != expected {
        bail!("Inventory program names/kinds {actual:?} differ from {expected:?}");
    }
    Ok(())
}

pub(super) fn validate_runtime_inventory_programs(ebpf: &Ebpf, callers: bool) -> Result<()> {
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

pub(super) fn inventory_program_load(
    name: &str,
    backend: AttachBackend,
) -> Result<InventoryProgramLoad> {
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

pub(super) fn validate_inventory_usage_config(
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

pub(super) fn validate_inventory_owner_control(control: ThreadOwnerControl) -> Result<()> {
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
