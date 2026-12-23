//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/load.rs

use super::*;
use crate::attach::bpf_sys::BPF_F_MMAPABLE;
use p11scope_ebpf_common::{LOADER_GATE_SLOTS, loader_gate::LOADER_GATE_ROW_FORMAT};

pub(in crate::attach) const IDENTITY_MAPS: [(&str, ExactMapMetadata); 6] = [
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
pub(in crate::attach) fn identity_gate_required(is_counter_object: bool) -> bool {
    LOADER_GATE_BUILD && !is_counter_object
}

/// Exact metadata for every map a gate-1 Detailed object adds, read from
/// the built object (BTF DATASEC plus the Rust `maps` section). Counter
/// and inventory objects never carry these; a gate-0 build refuses them.
pub(in crate::attach) const GATE_IDENTITY_MAPS: [(&str, ExactMapMetadata); 6] = [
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

pub(in crate::attach) fn validate_identity_inventory<'a>(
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
pub(in crate::attach) fn validate_gate_map_presence<'a>(
    names: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let names: BTreeSet<&'a str> = names.collect();
    for (name, _) in GATE_IDENTITY_MAPS {
        if !names.contains(name) {
            bail!("missing {name} map");
        }
    }
    Ok(())
}

pub(in crate::attach) fn identity_map_data<'a>(
    name: &str,
    map: &'a Map,
) -> Result<&'a aya::maps::MapData> {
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
pub(in crate::attach) enum IdentityPreparation {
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

pub(in crate::attach) fn prepare_identity_with(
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

pub(in crate::attach) fn cookie_control_fields(c: ImageIdentityControl) -> [u64; 5] {
    [
        c.limit,
        c.next_ticket,
        c.unavailable,
        c.create_failures,
        c.retry_exhausted,
    ]
}

pub(in crate::attach) fn owner_control_fields(c: ThreadOwnerControl) -> [u64; 7] {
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

pub(in crate::attach) fn root_control_fields(c: RootAffiliationControl) -> [u64; 8] {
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

pub(in crate::attach) fn validate_root_control_readback(
    expected: RootAffiliationControl,
    actual: RootAffiliationControl,
) -> Result<()> {
    if root_control_fields(actual) != root_control_fields(expected) {
        bail!("ROOT_CTL exact readback differs from initial control");
    }
    Ok(())
}

pub(in crate::attach) fn initial_root_control(owned: bool) -> RootAffiliationControl {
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
pub(in crate::attach) fn initial_bank_select() -> ImageBankSelect {
    ImageBankSelect {
        bank: 0,
        prepared: [1, 0],
        ..Default::default()
    }
}

pub(in crate::attach) fn bank_select_fields(c: ImageBankSelect) -> [u64; 12] {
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

pub(in crate::attach) fn validate_bank_select_readback(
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
pub(in crate::attach) fn initial_loader_gate_control() -> LoaderGateControl {
    LoaderGateControl {
        limit: u64::from(LOADER_GATE_SLOTS),
        format: LOADER_GATE_ROW_FORMAT,
        ..Default::default()
    }
}

pub(in crate::attach) fn loader_gate_control_fields(c: LoaderGateControl) -> [u64; 12] {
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

pub(in crate::attach) fn validate_loader_gate_control_readback(
    expected: LoaderGateControl,
    actual: LoaderGateControl,
) -> Result<()> {
    if loader_gate_control_fields(actual) != loader_gate_control_fields(expected) {
        bail!("LOADER_GATE_CTL exact readback differs from initial control");
    }
    Ok(())
}

pub(in crate::attach) fn root_seed_authority<'fd>(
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
pub(in crate::attach) fn pid_lifecycle_tap_for(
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

pub(in crate::attach) fn owner_limit_for_start(actual: ExactMapMetadata) -> Result<u64> {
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
pub(in crate::attach) fn test_seeded_owner_poison() -> u64 {
    #[cfg(test)]
    {
        TEST_OWNER_POISON.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        0
    }
}

pub(in crate::attach) fn owner_limit_from_start(ebpf: &Ebpf) -> Result<u64> {
    let map = crate::bpf_maps::call_starts::start::map(ebpf).context("START map")?;
    let Map::HashMap(data) = map else {
        bail!("unexpected START map variant");
    };
    owner_limit_for_start(read_map_metadata("START", data)?)
}

pub(in crate::attach) fn prepare_identity(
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
                let mut control: Array<_, ImageIdentityControl> = Array::try_from(
                    crate::bpf_maps::identity_controls::cookie::map_mut(ebpf)
                        .context("COOKIE_CTL map")?,
                )?;
                control.set(0, cookie, 0)?;
            }
            IdentityPreparation::ReadCookie => {
                let control: Array<_, ImageIdentityControl> = Array::try_from(
                    crate::bpf_maps::identity_controls::cookie::map(ebpf)
                        .context("COOKIE_CTL map")?,
                )?;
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
                let mut control: Array<_, LoaderGateControl> = Array::try_from(
                    ebpf.map_mut("LOADER_GATE_CTL")
                        .context("LOADER_GATE_CTL map")?,
                )?;
                control.set(0, gate_control, 0)?;
            }
            IdentityPreparation::ReadLoaderGate => {
                let control: Array<_, LoaderGateControl> =
                    Array::try_from(ebpf.map("LOADER_GATE_CTL").context("LOADER_GATE_CTL map")?)?;
                validate_loader_gate_control_readback(gate_control, control.get(&0, 0)?)?;
            }
            IdentityPreparation::WriteOwner => {
                let mut control: Array<_, ThreadOwnerControl> = Array::try_from(
                    crate::bpf_maps::identity_controls::thread_owner::map_mut(ebpf)
                        .context("OWNER_CTL map")?,
                )?;
                control.set(0, owner, 0)?;
            }
            IdentityPreparation::ReadOwner => {
                let control: Array<_, ThreadOwnerControl> = Array::try_from(
                    crate::bpf_maps::identity_controls::thread_owner::map(ebpf)
                        .context("OWNER_CTL map")?,
                )?;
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

pub(in crate::attach) fn is_identity_map(name: &str) -> bool {
    IDENTITY_MAPS
        .iter()
        .chain(GATE_IDENTITY_MAPS.iter())
        .any(|(candidate, _)| *candidate == name)
}

/// Issued only after the original-pidfd seed, readback and all map freezes.
/// Sharing this exact object proves which original owner was seeded; descriptor
/// and PID numbers are not used to manufacture or compare acknowledgements.
pub(crate) struct RootSeed {
    pub(in crate::attach) pin: std::sync::Arc<crate::process::PidPin>,
    pub(in crate::attach) domain: events::EventsDomain,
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
