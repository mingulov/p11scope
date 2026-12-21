//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;
mod policy_map_names;
pub(super) use policy_map_names::{PAIR_POLICY_MAP, STACK_GUARD_MAP, TAIL_POLICY_MAP};

pub(super) const BPF_F_RDONLY_PROG: u32 = 1 << 7;

pub(super) const BPF_F_MMAPABLE: u32 = 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct ExactMapMetadata {
    pub(super) map_type: MapType,
    pub(super) key_size: u32,
    pub(super) value_size: u32,
    pub(super) max_entries: u32,
    pub(super) flags: u32,
}

pub(super) const fn map_metadata(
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

pub(super) const BASE_POLICY_MAPS: [(&str, ExactMapMetadata); 10] = [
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

pub(super) const FEATURE_POLICY_MAPS: [(&str, ExactMapMetadata); 2] = [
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

pub(super) const DEFAULT_PROGRAMS: [&str; 13] = [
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

pub(super) const UNSAFE_PROGRAMS: [&str; 5] = [
    "p11_entry_ia32",
    "p11_entry_template",
    "p11_entry_template_types",
    "p11_entry_template_pair",
    "p11_entry_template_second",
];

#[repr(C)]
#[derive(Default)]
pub(super) struct BpfMapFreezeAttr {
    pub(super) map_fd: u32,
}

pub(crate) fn policy_map_data<'a>(name: &str, map: &'a Map) -> Result<&'a aya::maps::MapData> {
    match map {
        Map::Array(map) | Map::HashMap(map) | Map::CgroupArray(map) | Map::ProgramArray(map) => {
            Ok(map)
        }
        other => bail!("refusing unexpected {name} policy map variant {other:?}"),
    }
}

pub(super) fn validate_map_metadata(
    name: &str,
    data: &aya::maps::MapData,
    expected: ExactMapMetadata,
) -> Result<()> {
    compare_map_metadata(name, read_map_metadata(name, data)?, expected)
}

pub(super) fn read_map_metadata(name: &str, data: &aya::maps::MapData) -> Result<ExactMapMetadata> {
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

pub(super) fn compare_map_metadata(
    name: &str,
    actual: ExactMapMetadata,
    expected: ExactMapMetadata,
) -> Result<()> {
    if actual != expected {
        bail!("{name} metadata {actual:?} differs from exact expected {expected:?}");
    }
    Ok(())
}

pub(super) const IDENTITY_MAPS: [(&str, ExactMapMetadata); 6] = [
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
pub(super) fn identity_gate_required(is_counter_object: bool) -> bool {
    LOADER_GATE_BUILD && !is_counter_object
}

/// Exact metadata for every map a gate-1 Detailed object adds, read from
/// the built object (BTF DATASEC plus the Rust `maps` section). Counter
/// and inventory objects never carry these; a gate-0 build refuses them.
pub(super) const GATE_IDENTITY_MAPS: [(&str, ExactMapMetadata); 6] = [
    (
        "TASK_COOKIE_B",
        map_metadata(MapType::TaskStorage, 4, 8, 0, 1),
    ),
    ("COOKIE_CTL_B", map_metadata(MapType::Array, 4, 40, 1, 0)),
    (
        "IMAGE_BANK_SELECT",
        map_metadata(MapType::Array, 4, 96, 1, 0),
    ),
    ("LOADER_GATE", map_metadata(MapType::Array, 4, 8, 256, 0)),
    ("LOADER_GATE_CTL", map_metadata(MapType::Array, 4, 96, 1, 0)),
    (
        "LOADER_GATE_ACK",
        map_metadata(MapType::Array, 4, 8, 256, BPF_F_MMAPABLE),
    ),
];

pub(super) fn validate_identity_inventory<'a>(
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
pub(super) fn validate_gate_map_presence<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let names: BTreeSet<&'a str> = names.collect();
    for (name, _) in GATE_IDENTITY_MAPS {
        if !names.contains(name) {
            bail!("missing {name} map");
        }
    }
    Ok(())
}

pub(super) fn identity_map_data<'a>(name: &str, map: &'a Map) -> Result<&'a aya::maps::MapData> {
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
            | "LOADER_GATE" | "LOADER_GATE_CTL" | "LOADER_GATE_ACK",
            Map::Array(data),
        ) => data,
        _ => bail!("unexpected {name} identity map variant"),
    };
    validate_map_metadata(name, data, *expected)?;
    Ok(data)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdentityPreparation {
    WriteCookie,
    ReadCookie,
    WriteBankSelect,
    ReadBankSelect,
    WriteLoaderGate,
    ReadLoaderGate,
    WriteOwner,
    ReadOwner,
    WriteRoot,
    ReadRoot,
    SeedRoot,
    ReadSeed,
    Freeze(&'static str),
}

pub(super) fn prepare_identity_with(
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
    let loader_gate = gate.then_some([
        IdentityPreparation::WriteLoaderGate,
        IdentityPreparation::ReadLoaderGate,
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
        .chain(loader_gate.into_iter().flatten())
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
        .chain(gate.then_some(IdentityPreparation::Freeze("LOADER_GATE_CTL")))
    {
        operation(step).with_context(|| format!("identity preparation {step:?}"))?;
    }
    Ok(())
}

pub(super) fn cookie_control_fields(c: ImageIdentityControl) -> [u64; 5] {
    [
        c.limit,
        c.next_ticket,
        c.unavailable,
        c.create_failures,
        c.retry_exhausted,
    ]
}

pub(super) fn owner_control_fields(c: ThreadOwnerControl) -> [u64; 7] {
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

pub(super) fn root_control_fields(c: RootAffiliationControl) -> [u64; 8] {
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

pub(super) fn validate_root_control_readback(
    expected: RootAffiliationControl,
    actual: RootAffiliationControl,
) -> Result<()> {
    if root_control_fields(actual) != root_control_fields(expected) {
        bail!("ROOT_CTL exact readback differs from initial control");
    }
    Ok(())
}

pub(super) fn initial_root_control(owned: bool) -> RootAffiliationControl {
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
pub(super) fn initial_bank_select() -> ImageBankSelect {
    ImageBankSelect {
        bank: 0,
        prepared: [1, 0],
        ..Default::default()
    }
}

pub(super) fn bank_select_fields(c: ImageBankSelect) -> [u64; 12] {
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

pub(super) fn validate_bank_select_readback(
    expected: ImageBankSelect,
    actual: ImageBankSelect,
) -> Result<()> {
    if bank_select_fields(actual) != bank_select_fields(expected) {
        bail!("IMAGE_BANK_SELECT exact readback differs from initial select");
    }
    Ok(())
}

/// The gate control image every gate-1 load publishes before links:
/// limit 256 and row format 2 with every counter zero, so BPF's
/// `gate_control()` validator accepts the cell and cutover can latch.
/// The acknowledgement store (U1-U3) lands separately; publication is
/// what makes the cell well-formed, not acknowledged.
pub(super) fn initial_loader_gate_control() -> LoaderGateControlV2 {
    LoaderGateControlV2 {
        limit: u64::from(LOADER_GATE_SLOTS),
        format: LOADER_GATE_ROW_FORMAT,
        ..Default::default()
    }
}

pub(super) fn loader_gate_control_fields(c: LoaderGateControlV2) -> [u64; 12] {
    [
        c.limit,
        c.cutover,
        c.admitted,
        c.refusals,
        c.retired,
        c.reclaims,
        c.retained,
        c.retained_peak,
        c.update_losses,
        c.corrupt,
        c.undecided,
        c.format,
    ]
}

pub(super) fn validate_loader_gate_control_readback(
    expected: LoaderGateControlV2,
    actual: LoaderGateControlV2,
) -> Result<()> {
    if loader_gate_control_fields(actual) != loader_gate_control_fields(expected) {
        bail!("LOADER_GATE_CTL exact readback differs from initial control");
    }
    Ok(())
}

pub(super) fn root_seed_authority<'fd>(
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
pub(super) fn pid_lifecycle_tap_for(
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

pub(super) fn owner_limit_for_start(actual: ExactMapMetadata) -> Result<u64> {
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

/// Always zero outside tests: production never publishes poison.
pub(super) fn test_seeded_owner_poison() -> u64 {
    #[cfg(test)]
    {
        TEST_OWNER_POISON.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        0
    }
}

pub(super) fn owner_limit_from_start(ebpf: &Ebpf) -> Result<u64> {
    let map = ebpf.map("START").context("START map")?;
    let Map::HashMap(data) = map else {
        bail!("unexpected START map variant");
    };
    owner_limit_for_start(read_map_metadata("START", data)?)
}

pub(super) fn prepare_identity(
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
    let gate_control = initial_loader_gate_control();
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
            IdentityPreparation::WriteLoaderGate => {
                let mut control: Array<_, LoaderGateControlV2> = Array::try_from(
                    ebpf.map_mut("LOADER_GATE_CTL")
                        .context("LOADER_GATE_CTL map")?,
                )?;
                control.set(0, gate_control, 0)?;
            }
            IdentityPreparation::ReadLoaderGate => {
                let control: Array<_, LoaderGateControlV2> =
                    Array::try_from(ebpf.map("LOADER_GATE_CTL").context("LOADER_GATE_CTL map")?)?;
                validate_loader_gate_control_readback(gate_control, control.get(&0, 0)?)?;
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

pub(super) fn validate_policy_map(
    ebpf: &Ebpf,
    name: &str,
    expected: ExactMapMetadata,
) -> Result<()> {
    let map = ebpf.map(name).with_context(|| format!("{name} map"))?;
    validate_map_metadata(name, policy_map_data(name, map)?, expected)
}

pub(super) fn validate_policy_maps(ebpf: &Ebpf, object_has_unsafe: bool) -> Result<()> {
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
pub(super) fn pid_start_tick_verdict(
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
pub(super) fn pid_witness_expected(journal: bool, marker_build: bool) -> bool {
    journal || marker_build
}

/// I4: requires `PID_START_TICK` exactly where the session's object runs
/// the exec birth (every journal object; the Detailed object of marker
/// builds), and validates its exact metadata. A present map always
/// validates exactly; absence is decided by the verdict above.
pub(super) fn validate_pid_start_tick_map(
    ebpf: &Ebpf,
    roots: StaticRoots,
    journal: bool,
) -> Result<()> {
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

pub(super) fn is_identity_map(name: &str) -> bool {
    IDENTITY_MAPS
        .iter()
        .chain(GATE_IDENTITY_MAPS.iter())
        .any(|(candidate, _)| *candidate == name)
}

pub(super) fn freeze_map(name: &str, map: &Map) -> Result<()> {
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
pub(super) fn freeze_map_data(name: &str, data: &aya::maps::MapData) -> Result<()> {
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
pub(super) struct BpfMapElementAttr {
    pub(super) map_fd: u32,
    pub(super) _pad: u32,
    pub(super) key: u64,
    pub(super) value: u64,
    pub(super) flags: u64,
}

pub(super) const BPF_MAP_LOOKUP_ELEM: u32 = 1;

pub(super) const BPF_MAP_UPDATE_ELEM: u32 = 2;

pub(super) const BPF_NOEXIST: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RootElementOperation {
    Seed,
    Read,
}

pub(super) fn root_affiliation_element_with(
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
pub(super) fn pidfd_task_storage_lookup_with(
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
pub(super) fn bpf_map_element_syscall(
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

pub(super) fn root_affiliation_element(
    map_fd: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    operation: RootElementOperation,
) -> Result<()> {
    root_affiliation_element_with(map_fd, pidfd, operation, bpf_map_element_syscall)
}

pub(super) fn program_array_lookup_result(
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

pub(super) fn program_array_id(name: &str, map: &Map, key: u32) -> Result<Option<u32>> {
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
pub(super) static BPF_LOOP_PROBE_INSNS: [u8; 16] = [
    0x85, 0x00, 0x00, 0x00, 0xb5, 0x00, 0x00, 0x00, // call 181 (bpf_loop)
    0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // exit
];

/// Control load: `r0 = 0; exit`, the same two-instruction shape as the
/// multi scratch control. Plain kprobe type with no attach type, so it
/// loads on every kernel back to the 5.15 floor when BPF privilege holds
/// (the multi scratch's attach type 48 is itself rejected there).
pub(super) static BPF_LOOP_CONTROL_INSNS: [u8; 16] = [
    0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
];

/// Kernel-visible probe names (bpftool inventory). Underscores, not dashes:
/// the kernel rejects `-` in object names with a logless EINVAL.
pub(super) const BPF_LOOP_PROBE_NAME: &str = "p11scope_bpf181";

pub(super) const BPF_LOOP_CONTROL_NAME: &str = "p11scope_bpfctl";

/// `BPF_PROG_LOAD` attr, the same 152-byte shape as the multi scratch
/// loader (field offsets verified against `linux/bpf.h` there). Duplicated
/// rather than shared: that loader is multi-typed and cannot serve as the
/// 5.15-floor control.
#[repr(C)]
pub(super) struct BpfLoopProgAttr {
    pub(super) prog_type: u32,
    pub(super) insn_cnt: u32,
    pub(super) insns: u64,
    pub(super) license: u64,
    pub(super) log_level: u32,
    pub(super) log_size: u32,
    pub(super) log_buf: u64,
    pub(super) kern_version: u32,
    pub(super) prog_flags: u32,
    pub(super) prog_name: [u8; 16],
    pub(super) prog_ifindex: u32,
    pub(super) expected_attach_type: u32,
    pub(super) prog_btf_fd: u32,
    pub(super) func_info_rec_size: u32,
    pub(super) func_info: u64,
    pub(super) func_info_cnt: u32,
    pub(super) line_info_rec_size: u32,
    pub(super) line_info: u64,
    pub(super) line_info_cnt: u32,
    pub(super) attach_btf_id: u32,
    pub(super) attach_prog_fd: u32,
    pub(super) core_relo_cnt: u32,
    pub(super) fd_array: u64,
    pub(super) core_relos: u64,
    pub(super) core_relo_rec_size: u32,
    pub(super) log_true_size: u32,
    pub(super) prog_token_fd: i32,
    pub(super) fd_array_cnt: u32,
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
pub(super) fn bpf_loop_prog_load(insns: &[u8], name: &str) -> io::Result<OwnedFd> {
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
pub(super) fn bpf_loop_prog_load_with_log(
    insns: &[u8],
    name: &str,
) -> (io::Result<OwnedFd>, String) {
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
pub(super) fn uses_dynamic_load_flag(program: &str) -> bool {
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
pub(super) fn dynamic_multi_links(backend: AttachBackend, pid_filter_proven: bool) -> bool {
    backend == AttachBackend::Multi && pid_filter_proven
}

/// The one tail-call target that loads for uprobe-multi: never attached, only
/// installed into PAIR_CALLS.
pub(super) const MULTI_LOADED_TAIL_TARGET: &str = "p11_entry_template_second";

pub(super) fn process_creation_capture_enabled(scope: &Scope, policy: CapturePolicy) -> bool {
    let _ = (scope, policy);
    true
}

/// Issued only after the original-pidfd seed, readback and all map freezes.
/// Sharing this exact object proves which original owner was seeded; descriptor
/// and PID numbers are not used to manufacture or compare acknowledgements.
pub(crate) struct RootSeed {
    pub(super) pin: std::sync::Arc<crate::process::PidPin>,
    pub(super) domain: events::EventsDomain,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttachPreflight {
    pub(crate) lifecycle: bool,
    pub(crate) scope: bool,
}

pub(super) fn validate_runtime_map(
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

pub(super) fn embedded_adapter_symbol_matches(symbol: &str, helper: &str) -> bool {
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
    pub(super) reason: String,
}

impl FlavorProbeError {
    pub(super) fn new(reason: impl Into<String>) -> Self {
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
pub(super) fn probed_capture_entry(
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
pub(super) fn probed_capture_return(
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
pub(super) fn probed_entry_reaches_reader(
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
pub(super) fn probed_capture_is_stubbed(parsed: aya_obj::Object) -> Result<bool, FlavorProbeError> {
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
pub(super) fn probed_unsafe_is_present(parsed: &aya_obj::Object) -> Result<bool, FlavorProbeError> {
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

pub(super) static EMBEDDED_FLAVOR: OnceLock<Result<EmbeddedFlavor, FlavorProbeError>> =
    OnceLock::new();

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

pub(super) fn unsupported_environment_context(error: anyhow::Error) -> anyhow::Error {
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
            lifecycle: session.lifecycle_tracking_unavailable.is_none(),
            scope: session.process_creation_tracking_unavailable.is_none(),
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

    pub(crate) fn take_root_seed(&mut self) -> Option<RootSeed> {
        self.root_seed.take()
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
