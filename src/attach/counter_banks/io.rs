//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks.rs

use super::*;

pub(super) struct StagedExtent {
    pub(super) transaction: NonZeroU64,
    pub(super) commit: CountsBankCommit,
    pub(super) routes: Vec<(u32, CountsBankRoute)>,
    pub(super) bank_ids: Vec<(u32, u32)>,
}

impl StagedExtent {
    #[cfg(test)]
    pub(super) fn checked(
        transaction: NonZeroU64,
        commit: CountsBankCommit,
        routes: Vec<(u32, CountsBankRoute)>,
        bank_ids: Vec<(u32, u32)>,
    ) -> Result<Self, BankRefusal> {
        Self::checked_with(
            BankGeometry::checked(CounterMode::Counts, 16, 512)?,
            transaction,
            commit,
            routes,
            bank_ids,
        )
    }

    pub(super) fn checked_with(
        geometry: BankGeometry,
        transaction: NonZeroU64,
        commit: CountsBankCommit,
        routes: Vec<(u32, CountsBankRoute)>,
        bank_ids: Vec<(u32, u32)>,
    ) -> Result<Self, BankRefusal> {
        let extent = BankExtent::checked(commit.first, commit.end, geometry.limit())?;
        let first_bank = geometry.locate(extent.first)?.0;
        let last_bank = geometry.locate(extent.end - 1)?.0;
        if commit.configuration != geometry.configuration
            || routes.len() != extent.len()
            || bank_ids.len() != (last_bank - first_bank + 1) as usize
        {
            return Err(BankRefusal::Shape(BankShapeCause::StagedExtentMismatch));
        }
        for (index, &(bank, id)) in bank_ids.iter().enumerate() {
            if bank != first_bank + index as u32
                || id == 0
                || bank_ids[..index].iter().any(|(_, old)| *old == id)
            {
                return Err(BankRefusal::Ownership);
            }
        }
        for (index, &(slot, route)) in routes.iter().enumerate() {
            if slot != extent.first + index as u32
                || route.transaction != transaction.get()
                || (route.first, route.end) != (extent.first, extent.end)
                || (route.bank, route.cell) != geometry.locate(slot)?
                || route.reserved_zero != 0
                || bank_ids[(route.bank - first_bank) as usize].1 != route.inner_id
            {
                return Err(BankRefusal::Ownership);
            }
        }
        Ok(Self {
            transaction,
            commit,
            routes,
            bank_ids,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CandidateCheck {
    Exact,
    Contradictory,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CommitObservation {
    Absent,
    Exact,
    Contradictory,
    Unreadable,
}

pub(crate) struct BankHandle {
    pub(crate) map: Map,
    pub(super) id: u32,
}

pub(super) struct NativeCustody {
    pub(super) banks: [Option<Arc<BankHandle>>; GROWTH_BANKS],
    pub(super) providers: Vec<Option<RetainedInventoryTarget>>,
    // Last: all native handles and retained identity drop before their charges.
    pub(super) charges: Vec<ResourceLease>,
}

impl NativeCustody {
    pub(super) fn retain_charge(&mut self, charge: ResourceLease) {
        assert!(
            self.charges.len() < self.charges.capacity(),
            "preflight reserves every consumed extent holder"
        );
        self.charges.push(charge);
    }

    pub(super) fn retain_targets(
        &mut self,
        slots: &[Slot],
        objects: &PinnedObjects,
    ) -> Result<(), BankRefusal> {
        for slot in slots {
            if self
                .providers
                .get(slot.index as usize)
                .is_none_or(Option::is_some)
                || objects.abi_for(slot.object) != Some(p11scope_manifest::elf::ElfAbi::Lp64)
                || objects.object_unchanged(slot.object) != Ok(true)
            {
                return Err(BankRefusal::Ownership);
            }
        }
        for slot in slots {
            self.providers[slot.index as usize] = Some(
                objects
                    .retain_inventory_target(slot.object)
                    .map_err(|_| BankRefusal::Ownership)?,
            );
        }
        Ok(())
    }
}

/// Shared by Session and every actual transferred link, including uncertain
/// close/abandonment. The same owner covers all maps, identities and attempts.
pub(crate) struct CounterKeepalive {
    pub(super) custody: Mutex<NativeCustody>,
    pub(super) _base: ResourceLease,
}

impl CounterKeepalive {
    pub(crate) fn precharge(reserve: &SemanticResourceReserver, bytes: usize) -> Result<Arc<Self>> {
        Self::precharge_with_geometry(reserve, bytes, BankGeometry::legacy())
    }

    // One checked holder formula serves standalone precharge and preparation's
    // map/custody overlap. The latter already counts Self in its inline floor.
    pub(super) fn allocation_bytes(geometry: BankGeometry) -> Result<usize> {
        geometry
            .validate()
            .map_err(|_| anyhow::anyhow!("unsupported counter geometry"))?;
        (geometry.limit() as usize)
            .checked_mul(size_of::<Option<RetainedInventoryTarget>>() + size_of::<ResourceLease>())
            .and_then(|n| {
                n.checked_add(
                    size_of::<Self>() + 2 * size_of::<usize>() + 3 * OWNED_ALLOCATION_PADDING,
                )
            })
            .context("counter custody capacity overflow")
    }

    pub(super) fn precharge_with_geometry(
        reserve: &SemanticResourceReserver,
        bytes: usize,
        geometry: BankGeometry,
    ) -> Result<Arc<Self>> {
        let required = Self::allocation_bytes(geometry)?;
        let positions = geometry.limit() as usize;
        ensure!(
            bytes >= required,
            "counter custody reservation is smaller than its bounded holders"
        );
        let charge = reserve
            .reserve(bytes)
            .map_err(|_| anyhow::anyhow!("counter custody reservation refused"))?;
        let mut providers = Vec::with_capacity(positions);
        providers.resize_with(positions, || None);
        Ok(Arc::new(Self {
            custody: Mutex::new(NativeCustody {
                banks: std::array::from_fn(|_| None),
                providers,
                charges: Vec::with_capacity(positions),
            }),
            _base: charge,
        }))
    }
}

pub(in crate::attach) struct CounterPreparation<'a> {
    pub(in crate::attach) object: &'a [u8],
    pub(in crate::attach) banks: CounterBanks,
    // Common loading/parsing and the pre-existing Session preparation execute
    // while the caller's explicit transient envelope is reserved.
    pub(super) _scratch: ResourceLease,
}

pub(super) fn configured_payload(map: &aya_obj::Map, cpus: usize) -> Option<usize> {
    let entries = map.max_entries() as usize;
    let key = map.key_size() as usize;
    let value = map.value_size() as usize;
    let bytes = match map.map_type() {
        1 | 2 | 3 | 8 | 9 | 12 | 13 => key.checked_add(value)?.checked_mul(entries)?,
        5 | 6 => key
            .checked_add(value.checked_next_multiple_of(8)?.checked_mul(cpus)?)?
            .checked_mul(entries)?,
        27 => entries,
        // TASK_STORAGE is dynamic, with the existing native owner reservation
        // ceiling; this is configured data capacity, not kernel slab usage.
        29 => key.checked_add(value)?.checked_mul(16_384 + 64)?,
        _ => return None,
    };
    match map.inner() {
        Some(inner) => bytes.checked_add(configured_payload(&inner, cpus)?),
        None => Some(bytes),
    }
}

impl<'a> CounterPreparation<'a> {
    pub(super) fn new(
        object: &'a [u8],
        envelope: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self> {
        Self::new_with_backend(
            object,
            envelope,
            reserve,
            crate::attach::AttachBackend::Singles,
        )
    }

    pub(super) fn new_with_backend(
        object: &'a [u8],
        envelope: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
    ) -> Result<Self> {
        Self::new_with_backend_and_probe(
            object,
            envelope,
            reserve,
            backend,
            crate::attach::kernel_bpf_loop_probe,
        )
    }

    pub(super) fn new_with_backend_and_probe(
        object: &'a [u8],
        envelope: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
        probe: impl FnOnce() -> BpfLoopVerdict,
    ) -> Result<Self> {
        Self::new_with_backend_probe_and_cpus(object, envelope, reserve, backend, probe, None)
    }

    pub(super) fn new_with_backend_probe_and_cpus(
        object: &'a [u8],
        envelope: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
        probe: impl FnOnce() -> BpfLoopVerdict,
        cpus_override: Option<usize>,
    ) -> Result<Self> {
        // Deterministic build checks run before the kernel probe, so a WIDE
        // build on an old kernel reports the build refusal, not the kernel
        // token. Omitted objects (`=0`, SMALL, WIDE) refuse every mode here.
        check_counter_build(
            env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        )
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
        // The 8192 owner cleanup calls helper 181 (bpf_loop, Linux 5.17+):
        // a kernel proven to lack it cannot run counter bank objects, so
        // preparation refuses before charging anything. An unproven probe
        // (no BPF privilege, unexpected errors) defers to the real load.
        match probe() {
            BpfLoopVerdict::Available | BpfLoopVerdict::Unknown(_) => {}
            BpfLoopVerdict::Unavailable(reason) => {
                anyhow::bail!("counter-mode-unavailable-on-kernel: {reason}")
            }
        }
        // The Session loads the embedded object for its mode: byte identity
        // against the embedded bank objects selects the mode (growth geometry
        // only; legacy has no embedded copy and never occurs in production).
        let geometry = production_geometry_for(object, env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"))
            .map_err(|_| anyhow::anyhow!("unsupported private counter artifact profile"))?;
        let (retained, transient) = envelope
            .charges()
            .map_err(|_| anyhow::anyhow!("invalid counter reservation"))?;
        // The memory preflight and the terminal reserve run before any pool
        // reservation, so a fixed-exceeds request fails before keepalive or
        // scratch can charge.
        // Production reads the host count; tests inject counts no host
        // reaches (fixed-exceeds preflight) through the seam.
        let cpus = match cpus_override {
            Some(cpus) => cpus,
            None => aya::util::nr_cpus().map_err(|(path, error)| {
                anyhow::Error::new(error)
                    .context(format!("reading possible counter CPUs at {path}"))
            })?,
        };
        ensure!(
            cpus != 0,
            "private counter preparation requires possible CPUs"
        );
        check_counter_endpoints_fit(geometry.mode(), cpus, 1)
            .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
        let terminal_bytes = counter_terminal_reserve_bytes(geometry.mode(), cpus)
            .map_err(|_| anyhow::anyhow!("counter terminal reserve overflow"))?;
        let terminal = reserve
            .reserve(terminal_bytes)
            .map_err(|_| anyhow::anyhow!("counter terminal reserve refused"))?;
        let keepalive = if geometry.is_legacy() {
            CounterKeepalive::precharge(reserve, retained)?
        } else {
            CounterKeepalive::precharge_with_geometry(reserve, retained, geometry)?
        };
        let scratch = reserve
            .reserve(transient)
            .map_err(|_| anyhow::anyhow!("counter load overlap reservation refused"))?;
        // The caller bounds this parser/loader overlap explicitly. A raw byte
        // length is a necessary input bound, never an exact allocator estimate.
        ensure!(
            transient
                >= object
                    .len()
                    .checked_mul(32)
                    .context("counter parser bound overflow")?,
            "counter parser/loader transient reservation is too small"
        );
        let parsed = aya_obj::Object::parse(object).context("parsing selected counter artifact")?;
        // Parse and validate actual maps/template before common loading can
        // attach lifecycle roots. An emitted token alone grants no shape.
        validate_object_maps(geometry, |name| parsed.maps.get(name))
            .map_err(|_| anyhow::anyhow!("unsupported private counter artifact profile"))?;
        ensure!(
            PROGRAMS
                .iter()
                .all(|name| parsed.programs.contains_key(*name)),
            "selected object lacks the exact private counter bank roots"
        );
        let payload = parsed
            .maps
            .values()
            .try_fold(0usize, |total, map| {
                total.checked_add(configured_payload(map, cpus)?)
            })
            .context("unsupported counter payload shape or checked overflow")?;
        let payload = if geometry.is_legacy() {
            payload
                .checked_add(
                    cpus.checked_mul(24 * BANKS)
                        .context("bank payload overflow")?,
                )
                .context("counter payload overflow")?
        } else {
            payload
        }; // Format2 real banks are precharged by each stage.
        let payload_floor = payload
            .checked_add(
                size_of::<CounterBanks>()
                    + size_of::<CounterKeepalive>()
                    + size_of::<Session>()
                    + 16 * OWNED_ALLOCATION_PADDING,
            )
            .context("counter retained bound overflow")?;
        ensure!(
            envelope.retained_bytes >= payload_floor,
            "counter retained reservation is smaller than configured data capacity"
        );
        let combined_floor = payload_floor
            .checked_sub(size_of::<CounterKeepalive>())
            .and_then(|bytes| bytes.checked_add(CounterKeepalive::allocation_bytes(geometry).ok()?))
            .context("counter map/custody overlap bound overflow")?;
        ensure!(
            retained >= combined_floor,
            "counter retained and metadata reservation cannot cover maps and custody together"
        );
        let descriptors = parsed
            .maps
            .len()
            .checked_add(parsed.programs.len())
            .and_then(|n| n.checked_add(cpus.checked_mul(4)?.checked_add(32)?))
            .context("counter descriptor bound overflow")?;
        ensure!(
            envelope.file_descriptors >= descriptors,
            "counter FD reservation is too small"
        );
        drop(parsed);
        Ok(Self {
            object,
            banks: CounterBanks {
                directory: Arc::new(Mutex::new(BankDirectory {
                    geometry,
                    ..BankDirectory::default()
                })),
                keepalive,
                cpus,
                geometry,
                backend,
                link_staging: Arc::new(AtomicU64::new(0)),
                terminal: Some(terminal),
                detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
            },
            _scratch: scratch,
        })
    }

    pub(in crate::attach) fn validate_and_load(
        &self,
        ebpf: &mut Ebpf,
        backend: crate::attach::AttachBackend,
    ) -> Result<()> {
        self.banks
            .validate_backend(backend)
            .map_err(|_| anyhow::anyhow!("private counter preparation backend mismatch"))?;
        validate_maps(ebpf, self.banks.geometry)
            .map_err(|failure| anyhow::anyhow!("private counter map refusal: {failure:?}"))?;
        // No caller or lifecycle link exists yet, and all routing maps are
        // required empty. A foreign/stale key never activates staging early.
        for name in ["COUNTER_BANKS", "COUNTER_BANK_META", "COUNTER_BANK_COMMIT"] {
            let empty = match name {
                "COUNTER_BANKS" => {
                    HashOfMaps::<_, u32>::try_from(ebpf.map(name).context("counter outer map")?)?
                        .keys()
                        .next()
                        .is_none()
                }
                "COUNTER_BANK_META" if self.banks.geometry.is_legacy() => {
                    HashMap::<_, u32, BankMetadata>::try_from(
                        ebpf.map(name).context("counter metadata map")?,
                    )?
                    .keys()
                    .next()
                    .is_none()
                }
                "COUNTER_BANK_META" => HashMap::<_, u32, CountsBankRoute>::try_from(
                    ebpf.map(name).context("counter metadata map")?,
                )?
                .keys()
                .next()
                .is_none(),
                _ if self.banks.geometry.is_legacy() => HashMap::<_, u64, BankCommit>::try_from(
                    ebpf.map(name).context("counter commit map")?,
                )?
                .keys()
                .next()
                .is_none(),
                _ => HashMap::<_, u64, CountsBankCommit>::try_from(
                    ebpf.map(name).context("counter commit map")?,
                )?
                .keys()
                .next()
                .is_none(),
            };
            ensure!(empty, "private counter routing maps must begin empty");
        }
        for program in PROGRAMS {
            let root: &mut UProbe = ebpf
                .program_mut(program)
                .context("private counter root")?
                .try_into()?;
            // Counter roots are never dynamic programs, so the dynamic
            // flag is inert here.
            if crate::attach::loads_with_multi_flag(backend, program, false) {
                root.load_multi()
            } else {
                root.load()
            }
            .with_context(|| format!("loading private counter root {program}"))?;
        }
        Ok(())
    }
}

pub(super) fn map_data(map: &Map, cause: BankShapeCause) -> Result<&MapData, BankRefusal> {
    match map {
        Map::HashOfMaps(data)
        | Map::Array(data)
        | Map::HashMap(data)
        | Map::PerCpuArray(data)
        | Map::PerCpuHashMap(data) => Ok(data),
        _ => Err(BankRefusal::Shape(cause)),
    }
}

pub(super) fn exact_map(
    ebpf: &Ebpf,
    name: &str,
    kind: MapType,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
) -> Result<(), BankRefusal> {
    let cause = profile_map_cause(name);
    let data = map_data(ebpf.map(name).ok_or(BankRefusal::Shape(cause))?, cause)?;
    let actual =
        crate::attach::read_map_metadata(name, data).map_err(|_| BankRefusal::Shape(cause))?;
    crate::attach::compare_map_metadata(
        name,
        actual,
        crate::attach::map_metadata(kind, key, value, entries, flags),
    )
    .map_err(|_| BankRefusal::Shape(cause))
}

pub(super) fn exact_map_metadata(
    map: &Map,
    kind: MapType,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
    cause: BankShapeCause,
) -> Result<(), BankRefusal> {
    let actual = crate::attach::read_map_metadata("retained counter bank", map_data(map, cause)?)
        .map_err(|_| BankRefusal::Native)?;
    crate::attach::compare_map_metadata(
        "retained counter bank",
        actual,
        crate::attach::map_metadata(kind, key, value, entries, flags),
    )
    .map_err(|_| BankRefusal::Shape(cause))
}

pub(super) fn validate_maps(ebpf: &Ebpf, geometry: BankGeometry) -> Result<(), BankRefusal> {
    validate_maps_for(geometry, |name| {
        let cause = profile_map_cause(name);
        let data = map_data(ebpf.map(name).ok_or(BankRefusal::Shape(cause))?, cause)?;
        crate::attach::read_map_metadata(name, data).map_err(|_| BankRefusal::Shape(cause))
    })
}

#[cfg(test)]
pub(super) fn validate_maps_with(
    metadata: impl FnMut(&str) -> Result<crate::attach::ExactMapMetadata, BankRefusal>,
) -> Result<(), BankRefusal> {
    validate_maps_for(BankGeometry::legacy(), metadata)
}

pub(super) fn profile_maps(
    geometry: BankGeometry,
) -> &'static [(&'static str, crate::attach::ExactMapMetadata)] {
    if geometry.is_legacy() {
        &FORMAT1_MAPS
    } else {
        &FORMAT2_MAPS
    }
}

/// The shape cause for a profile-map check, by map name. The
/// name-parameterized validation funnels (live, binding and object-parse)
/// share these per-map causes; the map identity is the diagnostic payload.
pub(super) fn profile_map_cause(name: &str) -> BankShapeCause {
    match name {
        "COUNTER_BANKS" => BankShapeCause::BanksOuterShape,
        "COUNTER_BANK_META" => BankShapeCause::MetaShape,
        "COUNTER_BANK_COMMIT" => BankShapeCause::CommitShape,
        "COUNTER_BANK_FAULT" => BankShapeCause::FaultShape,
        "COUNTER_HEALTH" => BankShapeCause::HealthShape,
        "STATS" => BankShapeCause::StatsShape,
        "RV_COUNTS" => BankShapeCause::RvShape,
        "START" => BankShapeCause::StartShape,
        "SLOT_FILE" => BankShapeCause::SlotFileShape,
        _ => BankShapeCause::UnknownMapShape,
    }
}

pub(super) fn validate_maps_for(
    geometry: BankGeometry,
    mut metadata: impl FnMut(&str) -> Result<crate::attach::ExactMapMetadata, BankRefusal>,
) -> Result<(), BankRefusal> {
    geometry.validate()?;
    for &(name, expected) in profile_maps(geometry) {
        crate::attach::compare_map_metadata(name, metadata(name)?, expected)
            .map_err(|_| BankRefusal::Shape(profile_map_cause(name)))?;
    }
    Ok(())
}

pub(super) const FORMAT1_MAPS: [(&str, crate::attach::ExactMapMetadata); 8] = [
    (
        "COUNTER_BANKS",
        crate::attach::map_metadata(MapType::HashOfMaps, 4, 4, 2, 128),
    ),
    (
        "COUNTER_BANK_META",
        crate::attach::map_metadata(MapType::Hash, 4, 24, 2, 128),
    ),
    (
        "COUNTER_BANK_COMMIT",
        crate::attach::map_metadata(MapType::Hash, 8, 16, 2, 128),
    ),
    (
        "COUNTER_BANK_FAULT",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 1, 0),
    ),
    (
        "COUNTER_HEALTH",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 2, 0),
    ),
    (
        "STATS",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 24, 512, 0),
    ),
    (
        "RV_COUNTS",
        crate::attach::map_metadata(MapType::PerCpuHash, 16, 8, 4096, 0),
    ),
    (
        "START",
        crate::attach::map_metadata(
            MapType::Hash,
            16,
            size_of::<p11scope_ebpf_common::CallStart>() as u32,
            16384,
            0,
        ),
    ),
];

pub(super) const FORMAT2_MAPS: [(&str, crate::attach::ExactMapMetadata); 9] = [
    (
        "COUNTER_BANKS",
        crate::attach::map_metadata(MapType::HashOfMaps, 4, 4, 16, 128),
    ),
    (
        "COUNTER_BANK_META",
        crate::attach::map_metadata(MapType::Hash, 4, 32, 8192, 128),
    ),
    (
        "COUNTER_BANK_COMMIT",
        crate::attach::map_metadata(MapType::Hash, 8, 16, 8192, 128),
    ),
    (
        "COUNTER_BANK_FAULT",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 1, 0),
    ),
    (
        "COUNTER_HEALTH",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 2, 0),
    ),
    (
        "STATS",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 24, 512, 0),
    ),
    (
        "RV_COUNTS",
        crate::attach::map_metadata(MapType::PerCpuHash, 16, 8, 65536, 0),
    ),
    (
        "START",
        crate::attach::map_metadata(MapType::Hash, 16, 288, 16384, 0),
    ),
    (
        "SLOT_FILE",
        crate::attach::map_metadata(MapType::Array, 4, 4, 8192, 128),
    ),
];

#[cfg(test)]
pub(super) fn validate_format1_object_maps<'a>(
    map: impl FnMut(&str) -> Option<&'a aya_obj::Map>,
) -> Result<(), BankRefusal> {
    validate_object_maps(BankGeometry::legacy(), map)
}

pub(super) fn validate_object_maps<'a>(
    geometry: BankGeometry,
    mut map: impl FnMut(&str) -> Option<&'a aya_obj::Map>,
) -> Result<(), BankRefusal> {
    geometry.validate()?;
    for &(name, expected) in profile_maps(geometry) {
        let actual = map(name).ok_or(BankRefusal::Shape(profile_map_cause(name)))?;
        if (
            actual.map_type(),
            actual.key_size(),
            actual.value_size(),
            actual.max_entries(),
            actual.map_flags(),
        ) != (
            expected.map_type as u32,
            expected.key_size,
            expected.value_size,
            expected.max_entries,
            expected.flags,
        ) {
            return Err(BankRefusal::Shape(profile_map_cause(name)));
        }
    }
    let inner = map("COUNTER_BANKS")
        .and_then(aya_obj::Map::inner)
        .ok_or(BankRefusal::Shape(BankShapeCause::InnerTemplateMissing))?;
    if (
        inner.map_type(),
        inner.key_size(),
        inner.value_size(),
        inner.max_entries(),
        inner.map_flags(),
    ) != (
        6,
        4,
        geometry.mode().stats_bytes() as u32,
        geometry.cells,
        0,
    ) || inner.inner().is_some()
    {
        return Err(BankRefusal::Shape(BankShapeCause::InnerTemplateShape));
    }
    Ok(())
}

pub(super) fn observe_route(
    ebpf: &Ebpf,
    geometry: BankGeometry,
    slot: u32,
    expected: CountsBankRoute,
) -> Result<Option<bool>, BankRefusal> {
    let map = ebpf
        .map("COUNTER_BANK_META")
        .ok_or(BankRefusal::Shape(BankShapeCause::MetaMapMissing))?;
    if geometry.is_legacy() {
        let map: HashMap<_, u32, BankMetadata> = HashMap::try_from(map)
            .map_err(|_| BankRefusal::Shape(BankShapeCause::MetaViewLegacy))?;
        match map.get(&slot, 0) {
            Ok(actual) => Ok(Some(actual == legacy_route(slot, expected)?)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(_) => Err(BankRefusal::Native),
        }
    } else {
        let map: HashMap<_, u32, CountsBankRoute> = HashMap::try_from(map)
            .map_err(|_| BankRefusal::Shape(BankShapeCause::MetaViewGrowth))?;
        match map.get(&slot, 0) {
            Ok(actual) => Ok(Some(actual == expected)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(_) => Err(BankRefusal::Native),
        }
    }
}

pub(super) fn observe_native_commit(
    ebpf: &Ebpf,
    geometry: BankGeometry,
    transaction: u64,
    expected: CountsBankCommit,
) -> CommitObservation {
    let Some(map) = ebpf.map("COUNTER_BANK_COMMIT") else {
        return CommitObservation::Unreadable;
    };
    if geometry.is_legacy() {
        let Ok(expected) = legacy_commit(expected) else {
            return CommitObservation::Contradictory;
        };
        let Ok(map): Result<HashMap<_, u64, BankCommit>, _> = HashMap::try_from(map) else {
            return CommitObservation::Contradictory;
        };
        match map.get(&transaction, 0) {
            Ok(actual) if actual == expected => CommitObservation::Exact,
            Ok(_) => CommitObservation::Contradictory,
            Err(MapError::KeyNotFound) => CommitObservation::Absent,
            Err(_) => CommitObservation::Unreadable,
        }
    } else {
        let Ok(map): Result<HashMap<_, u64, CountsBankCommit>, _> = HashMap::try_from(map) else {
            return CommitObservation::Contradictory;
        };
        match map.get(&transaction, 0) {
            Ok(actual) if actual == expected => CommitObservation::Exact,
            Ok(_) => CommitObservation::Contradictory,
            Err(MapError::KeyNotFound) => CommitObservation::Absent,
            Err(_) => CommitObservation::Unreadable,
        }
    }
}

/// The native target gate behind `validate_targets`: session liveness,
/// backend, scope, pin stability and CPU continuity, in short-circuit
/// order. A free function so unit tests can pin every predicate without a
/// Session; the refusal is always a bare `Topology`, named here.
/// Counter staging admits the session scopes whose links it can bound:
/// one process (PID) and all processes (cgroup/system, enforced by the
/// in-BPF scope gate; link counts are offset-based and scope-independent).
/// The diagnostic-only calling-process scope is never a session scope.
pub(super) fn counter_scope_admitted(scope: aya::programs::uprobe::UProbeScope) -> bool {
    use aya::programs::uprobe::UProbeScope::{AllProcesses, OneProcess};
    matches!(scope, OneProcess(_) | AllProcesses)
}

pub(super) fn native_target_gate(
    stopped: bool,
    backend_ok: bool,
    scope_admitted: bool,
    unchanged_ok: bool,
    cpus_now: Option<usize>,
    cpus_expected: usize,
) -> Result<(), &'static str> {
    if stopped {
        return Err(COUNTER_CHECK_SESSION_STOPPED);
    }
    if !backend_ok {
        return Err(COUNTER_CHECK_BACKEND);
    }
    if !scope_admitted {
        return Err(COUNTER_CHECK_SCOPE);
    }
    if !unchanged_ok {
        return Err(COUNTER_CHECK_UNCHANGED);
    }
    if cpus_now != Some(cpus_expected) {
        return Err(COUNTER_CHECK_CPUS);
    }
    Ok(())
}

pub(super) struct NativeIo<'a> {
    pub(super) session: &'a mut Session,
    pub(super) objects: &'a PinnedObjects,
    pub(super) custody: &'a mut NativeCustody,
    pub(super) cpus: usize,
    pub(super) geometry: BankGeometry,
    pub(super) reservation: BankReservation,
    pub(super) last_check: Option<&'static str>,
}

impl NativeIo<'_> {
    /// `validate_targets` with the failing `Topology` gate predicate named.
    /// Non-Topology refusals carry no name.
    pub(super) fn validate_targets_detailed(
        &mut self,
        slots: &[Slot],
        published: &[u32],
        fresh: BankExtent,
        old_capacity: usize,
    ) -> Result<(), (BankRefusal, Option<&'static str>)> {
        let stopped = self.session.mutation_stopped();
        let backend_ok = self
            .session
            .counter_banks
            .as_ref()
            .is_some_and(|banks| banks.validate_backend(self.session.backend).is_ok());
        let scope_admitted = counter_scope_admitted(self.session.uprobe_scope);
        let unchanged_ok = self.objects.check_unchanged() == Ok(true);
        let cpus_now = aya::util::nr_cpus().ok();
        if let Err(check) = native_target_gate(
            stopped,
            backend_ok,
            scope_admitted,
            unchanged_ok,
            cpus_now,
            self.cpus,
        ) {
            return Err((BankRefusal::Topology, Some(check)));
        }
        validate_maps(&self.session.ebpf, self.geometry).map_err(|refusal| (refusal, None))?;
        if self.custody.charges.len() == self.custody.charges.capacity() {
            return Err((BankRefusal::Budget, None));
        }
        let new_banks = (fresh.first / self.geometry.cells..=(fresh.end - 1) / self.geometry.cells)
            .filter(|&bank| self.custody.banks[bank as usize].is_none())
            .count();
        let provider_copies = slots[fresh.first as usize..fresh.end as usize]
            .iter()
            .try_fold(0usize, |bytes, slot| {
                if self.session.has_slot_link(slot.index)
                    || self
                        .custody
                        .providers
                        .get(slot.index as usize)
                        .is_none_or(Option::is_some)
                {
                    return None;
                }
                bytes.checked_add(
                    self.objects
                        .retained_target_copy_allocation_charge(slot.object)?
                        .checked_mul(4)?,
                )
            })
            .ok_or((BankRefusal::Budget, None))?;
        let (retained, transient, metadata, fds) = stage_requirements(
            self.geometry,
            slots,
            fresh,
            old_capacity,
            self.cpus,
            new_banks,
            provider_copies,
            16,
        )
        .map_err(|refusal| (refusal, None))?;
        check_counter_stage_reservation(self.reservation, (retained, transient, metadata, fds))
            .map_err(|refusal| (refusal, None))?;
        if self.session.backend == crate::attach::AttachBackend::Multi {
            check_counter_multi_reservation(
                self.reservation,
                (retained, transient, metadata, fds),
                &slots[fresh.first as usize..fresh.end as usize],
                self.session.links.len(),
                self.session.links.capacity(),
            )
            .map_err(|refusal| (refusal, None))?;
        }
        check_fd_headroom_with(fds, read_fd_snapshot).map_err(|refusal| (refusal, None))?;
        validate_provider_union(slots, published, fresh, self.objects, self.custody, false)
            .map_err(|refusal| (refusal, None))
    }
}

impl BankIo for NativeIo<'_> {
    fn possible_cpus(&self) -> usize {
        self.cpus
    }

    fn validate_targets(
        &mut self,
        slots: &[Slot],
        published: &[u32],
        fresh: BankExtent,
        old_capacity: usize,
    ) -> Result<(), BankRefusal> {
        let result = self.validate_targets_detailed(slots, published, fresh, old_capacity);
        self.last_check = result.as_ref().err().and_then(|(_, check)| *check);
        result.map_err(|(refusal, _)| refusal)
    }

    fn last_check(&self) -> Option<&'static str> {
        self.last_check
    }

    fn retain_charge(&mut self, charge: ResourceLease) {
        self.custody.retain_charge(charge);
    }

    fn allocate_bank(&mut self, bank: u32, _: &[Slot]) -> Result<u32, BankRefusal> {
        let index = bank as usize;
        if bank >= self.geometry.banks {
            return Err(BankRefusal::Shape(BankShapeCause::BankIndexOutsideGeometry));
        }
        if self.custody.banks[index].is_some() {
            return Err(BankRefusal::Allocated);
        }
        let object = aya_obj::Map::new_from_params(
            6,
            4,
            self.geometry.mode().stats_bytes() as u32,
            self.geometry.cells,
            0,
        );
        let data =
            MapData::create(object, "p11_counter_bank", None).map_err(|_| BankRefusal::Native)?;
        let info = data.info().map_err(|_| BankRefusal::Native)?;
        let id = info.id();
        if id == 0 || self.custody.banks.iter().flatten().any(|old| old.id == id) {
            return Err(BankRefusal::Ownership);
        }
        self.custody.banks[index] = Some(Arc::new(BankHandle {
            map: Map::PerCpuArray(data),
            id,
        }));
        Ok(id)
    }

    fn insert_inner(&mut self, bank: u32, expected_id: u32) -> Result<(), BankRefusal> {
        let held = self
            .custody
            .banks
            .get(bank as usize)
            .and_then(Option::as_ref)
            .ok_or(BankRefusal::Ownership)?;
        if held.id != expected_id {
            return Err(BankRefusal::Quarantined);
        }
        let mut outer: HashOfMaps<_, u32> = HashOfMaps::try_from(
            self.session
                .ebpf
                .map_mut("COUNTER_BANKS")
                .ok_or(BankRefusal::Shape(BankShapeCause::InsertInnerOuterMissing))?,
        )
        .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertInnerOuterView))?;
        let result = outer.insert(
            bank,
            map_data(&held.map, BankShapeCause::InsertInnerHeldVariant)?,
            crate::attach::BPF_NOEXIST,
        );
        match outer_id(&self.session.ebpf, self.geometry, bank)? {
            Some(id) if id == expected_id && result.is_ok() => Ok(()),
            None if result.is_err() => {
                // No outer key or links ever exposed this positively created map.
                self.custody.banks[bank as usize] = None;
                Err(BankRefusal::Native)
            }
            _ => Err(BankRefusal::Quarantined),
        }
    }

    fn insert_route(&mut self, slot: u32, route: CountsBankRoute) -> Result<(), BankRefusal> {
        if self
            .custody
            .banks
            .get(route.bank as usize)
            .and_then(Option::as_ref)
            .is_none_or(|bank| bank.id != route.inner_id)
        {
            return Err(BankRefusal::Quarantined);
        }
        let map = self
            .session
            .ebpf
            .map_mut("COUNTER_BANK_META")
            .ok_or(BankRefusal::Shape(BankShapeCause::InsertRouteMetaMissing))?;
        let result = if self.geometry.is_legacy() {
            let mut map: HashMap<_, u32, BankMetadata> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertRouteMetaViewLegacy))?;
            map.insert(slot, legacy_route(slot, route)?, crate::attach::BPF_NOEXIST)
        } else {
            let mut map: HashMap<_, u32, CountsBankRoute> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertRouteMetaViewGrowth))?;
            map.insert(slot, route, crate::attach::BPF_NOEXIST)
        };
        match observe_route(&self.session.ebpf, self.geometry, slot, route) {
            Ok(Some(true)) if result.is_ok() => Ok(()),
            Ok(None) if result.is_err() => Err(BankRefusal::Native),
            _ => Err(BankRefusal::Quarantined),
        }
    }

    fn attach_inactive(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        self.custody.retain_targets(slots, self.objects)?;
        let first = slots.first().ok_or(BankRefusal::Topology)?.index;
        let end = slots
            .last()
            .ok_or(BankRefusal::Topology)?
            .index
            .checked_add(1)
            .ok_or(BankRefusal::Shape(BankShapeCause::AttachEndOverflow))?;
        let banks = self
            .session
            .counter_banks
            .as_ref()
            .ok_or(BankRefusal::Shape(BankShapeCause::AttachWithoutBanks))?;
        let _stage = banks.begin_link_stage((u64::from(first) << 32) | u64::from(end))?;
        // Separate lane, separate watches: the counter session never ends
        // pre-arm watches, so its ended set is always empty.
        let (failed, mut completed) = self
            .session
            .attach_targets(slots, self.objects, &BTreeSet::new())
            .map_err(|_| BankRefusal::Links)?;
        completed.sort_unstable_by_key(|(slot, _)| *slot);
        let sides = self.session.current_static_sides();
        if !failed.is_empty()
            || completed.len() != slots.len()
            || !completed
                .iter()
                .map(|(slot, _)| *slot)
                .eq(slots.iter().map(|slot| slot.index))
            || self.objects.check_unchanged() != Ok(true)
            || slots.iter().any(|slot| {
                !sides.contains(&(slot.index, crate::attach::ProbeSide::Entry))
                    || !sides.contains(&(slot.index, crate::attach::ProbeSide::Return))
            })
        {
            return Err(BankRefusal::Links);
        }
        Ok(())
    }

    fn verify_candidate(
        &mut self,
        expected: &StagedExtent,
        all_slots: &[Slot],
        published: &[u32],
    ) -> CandidateCheck {
        if validate_maps(&self.session.ebpf, self.geometry).is_err()
            || self.session.mutation_stopped()
            || self
                .session
                .counter_banks
                .as_ref()
                .is_none_or(|banks| banks.validate_backend(self.session.backend).is_err())
            || !counter_scope_admitted(self.session.uprobe_scope)
            || self.objects.check_unchanged() != Ok(true)
        {
            return CandidateCheck::Contradictory;
        }
        if aya::util::nr_cpus().ok() != Some(self.cpus) {
            return CandidateCheck::Unreadable;
        }
        let fresh = BankExtent {
            first: expected.commit.first,
            end: expected.commit.end,
        };
        if validate_provider_union(
            all_slots,
            published,
            fresh,
            self.objects,
            self.custody,
            true,
        )
        .is_err()
        {
            return CandidateCheck::Contradictory;
        }
        let sides = self.session.current_static_sides();
        for &(bank, id) in &expected.bank_ids {
            let Some(held) = self
                .custody
                .banks
                .get(bank as usize)
                .and_then(Option::as_ref)
            else {
                return CandidateCheck::Contradictory;
            };
            // The candidate cause never escapes as a refusal here: a foreign
            // variant contradicts the candidate instead.
            let Ok(data) = map_data(&held.map, BankShapeCause::VerifyRetainedBank) else {
                return CandidateCheck::Contradictory;
            };
            let Ok(info) = data.info() else {
                return CandidateCheck::Unreadable;
            };
            if held.id != id
                || info.id() != id
                || exact_map_metadata(
                    &held.map,
                    MapType::PerCpuArray,
                    4,
                    self.geometry.mode().stats_bytes() as u32,
                    self.geometry.cells,
                    0,
                    BankShapeCause::VerifyRetainedBank,
                )
                .is_err()
            {
                return CandidateCheck::Contradictory;
            }
            match outer_id(&self.session.ebpf, self.geometry, bank) {
                Ok(Some(actual)) if actual == id => {}
                Ok(_) => return CandidateCheck::Contradictory,
                Err(_) => return CandidateCheck::Unreadable,
            }
        }
        for &(slot, route) in &expected.routes {
            if !sides.contains(&(slot, crate::attach::ProbeSide::Entry))
                || !sides.contains(&(slot, crate::attach::ProbeSide::Return))
            {
                return CandidateCheck::Contradictory;
            }
            match observe_route(&self.session.ebpf, self.geometry, slot, route) {
                Ok(Some(true)) => {}
                Ok(_) => return CandidateCheck::Contradictory,
                Err(_) => return CandidateCheck::Unreadable,
            }
        }
        CandidateCheck::Exact
    }

    fn insert_commit(
        &mut self,
        transaction: u64,
        commit: CountsBankCommit,
    ) -> Result<(), BankRefusal> {
        let map = self
            .session
            .ebpf
            .map_mut("COUNTER_BANK_COMMIT")
            .ok_or(BankRefusal::Shape(BankShapeCause::InsertCommitMissing))?;
        if self.geometry.is_legacy() {
            let mut map: HashMap<_, u64, BankCommit> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertCommitViewLegacy))?;
            map.insert(
                transaction,
                legacy_commit(commit)?,
                crate::attach::BPF_NOEXIST,
            )
            .map_err(|_| BankRefusal::Commit)
        } else {
            let mut map: HashMap<_, u64, CountsBankCommit> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertCommitViewGrowth))?;
            map.insert(transaction, commit, crate::attach::BPF_NOEXIST)
                .map_err(|_| BankRefusal::Commit)
        }
    }

    fn observe_commit(
        &mut self,
        transaction: u64,
        expected: CountsBankCommit,
    ) -> CommitObservation {
        observe_native_commit(&self.session.ebpf, self.geometry, transaction, expected)
    }

    fn remove_route_owned(
        &mut self,
        slot: u32,
        expected: CountsBankRoute,
    ) -> Result<(), BankRefusal> {
        if self
            .custody
            .banks
            .get(expected.bank as usize)
            .and_then(Option::as_ref)
            .is_none_or(|bank| bank.id != expected.inner_id)
            || observe_route(&self.session.ebpf, self.geometry, slot, expected)? != Some(true)
        {
            return Err(BankRefusal::Ownership);
        }
        let map = self
            .session
            .ebpf
            .map_mut("COUNTER_BANK_META")
            .ok_or(BankRefusal::Shape(BankShapeCause::RemoveRouteMetaMissing))?;
        if self.geometry.is_legacy() {
            let mut map: HashMap<_, u32, BankMetadata> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::RemoveRouteMetaViewLegacy))?;
            map.remove(&slot).map_err(|_| BankRefusal::Ownership)
        } else {
            let mut map: HashMap<_, u32, CountsBankRoute> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::RemoveRouteMetaViewGrowth))?;
            map.remove(&slot).map_err(|_| BankRefusal::Ownership)
        }
    }

    fn remove_new_bank_owned(&mut self, bank: u32, expected_id: u32) -> Result<(), BankRefusal> {
        if self
            .custody
            .banks
            .get(bank as usize)
            .and_then(Option::as_ref)
            .is_none_or(|held| held.id != expected_id)
            || outer_id(&self.session.ebpf, self.geometry, bank)? != Some(expected_id)
        {
            return Err(BankRefusal::Ownership);
        }
        let mut outer: HashOfMaps<_, u32> = HashOfMaps::try_from(
            self.session
                .ebpf
                .map_mut("COUNTER_BANKS")
                .ok_or(BankRefusal::Shape(BankShapeCause::RemoveBankOuterMissing))?,
        )
        .map_err(|_| BankRefusal::Shape(BankShapeCause::RemoveBankOuterView))?;
        outer.remove(&bank).map_err(|_| BankRefusal::Ownership)?;
        if outer_id(&self.session.ebpf, self.geometry, bank)?.is_some() {
            return Err(BankRefusal::Ownership);
        }
        self.custody.banks[bank as usize] = None;
        Ok(())
    }

    fn retire_links(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        let outcome = self
            .session
            .detach_failed_slots(slots)
            .map_err(|_| BankRefusal::Links)?;
        if outcome.pending.is_some()
            || !outcome.rebuild_failures.is_empty()
            || slots
                .iter()
                .any(|slot| self.session.has_slot_link(slot.index))
            || !self.session.detach_failures.is_empty()
        {
            return Err(BankRefusal::Links);
        }
        Ok(())
    }
}

impl Session {
    /// A new private Session only, with its backend fixed before root loading.
    pub(crate) fn prepare_counter_banks_with_backend(
        scope: &Scope,
        object: &[u8],
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
    ) -> Result<Self> {
        match backend {
            crate::attach::AttachBackend::Singles => {
                Self::prepare_counter_banks(scope, object, reservation, reserve)
            }
            crate::attach::AttachBackend::Multi => {
                ensure!(
                    matches!(scope, Scope::Pid(pid) if *pid != 0),
                    "private bank proof requires one PID scope"
                );
                let preparation =
                    CounterPreparation::new_with_backend(object, reservation, reserve, backend)?;
                let selected = crate::attach::select_session_backend(
                    crate::attach::BackendSelection::Multi,
                    true,
                    crate::attach::multi_functional_probe,
                    crate::attach::kernel_multi_pid_filter,
                )?;
                preparation
                    .banks
                    .validate_backend(selected.backend)
                    .map_err(|_| anyhow::anyhow!("private counter preparation backend mismatch"))?;
                let counter_mode = preparation.banks.geometry_mode();
                let (mut session, prepared_instance) = Self::prepare_inner_unlinked_with_object(
                    scope,
                    CapturePolicy::Counter(counter_mode),
                    None,
                    None,
                    None,
                    backend,
                    None,
                    Some(preparation),
                    None,
                    false,
                    // Counter objects carry no count-only switch.
                    false,
                    // Counter objects keep their own fixed STATS: no resize.
                    None,
                )
                .map_err(map_counter_verifier_budget_refusal)?;
                let banks = session
                    .counter_banks
                    .as_ref()
                    .context("private counter owner")?;
                banks
                    .validate_unlinked_backend(session.backend, &session.links)
                    .map_err(|_| {
                        anyhow::anyhow!("private counter backend or active registry mismatch")
                    })?;
                session.selection = crate::attach::BackendSelection::Multi;
                *session.links = crate::attach::activate_after_preparation_with(Ok(()), || {
                    crate::attach::attach_lifecycle_with(
                        &mut session.ebpf,
                        Self::attach_lifecycle_program,
                        |ebpf, _, link| crate::attach::detach_registered_link(ebpf, link),
                    )
                })?;
                session.instance = crate::attach::InstanceTracking::start(
                    &mut session.ebpf,
                    &session.image_coverage,
                    prepared_instance,
                );
                Ok(session)
            }
        }
    }

    /// Private, explicit proof constructor; no Engine/run/selector calls it.
    pub(crate) fn prepare_counter_banks(
        scope: &Scope,
        object: &[u8],
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self> {
        ensure!(
            matches!(scope, Scope::Pid(pid) if *pid != 0),
            "private bank proof requires one PID scope"
        );
        let preparation = CounterPreparation::new(object, reservation, reserve)?;
        let counter_mode = preparation.banks.geometry_mode();
        let (mut session, prepared_instance) = Self::prepare_inner_unlinked_with_object(
            scope,
            CapturePolicy::Counter(counter_mode),
            None,
            None,
            None,
            crate::attach::AttachBackend::Singles,
            None,
            Some(preparation),
            None,
            false,
            // Counter objects carry no count-only switch.
            false,
            // Counter objects keep their own fixed STATS: no resize.
            None,
        )
        .map_err(map_counter_verifier_budget_refusal)?;
        // The keepalive is already in Session before the first real producer.
        *session.links = crate::attach::activate_after_preparation_with(Ok(()), || {
            crate::attach::attach_lifecycle_with(
                &mut session.ebpf,
                Self::attach_lifecycle_program,
                |ebpf, _, link| crate::attach::detach_registered_link(ebpf, link),
            )
        })?;
        session.instance = crate::attach::InstanceTracking::start(
            &mut session.ebpf,
            &session.image_coverage,
            prepared_instance,
        );
        Ok(session)
    }

    /// Check name for the last staging call when it refused a bare
    /// `Topology`, `None` otherwise. Lets an Engine counter start say which
    /// check failed; refusal values are unchanged.
    pub(crate) fn last_counter_stage_check(&self) -> Option<&'static str> {
        self.last_counter_stage_check
    }

    pub(crate) fn stage_counter_banks(
        &mut self,
        plan: &mut AttachPlan,
        objects: &PinnedObjects,
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        self.last_counter_stage_check = None;
        let Some(banks) = &self.counter_banks else {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedWithoutBanks,
            ));
        };
        let directory = Arc::clone(&banks.directory);
        let keepalive = Arc::clone(&banks.keepalive);
        let cpus = banks.cpus;
        let geometry = banks.geometry;
        let Ok(mut directory) = directory.lock() else {
            return BankPublication::Refused(BankRefusal::Quarantined);
        };
        if directory.geometry != geometry {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedGeometryChanged,
            ));
        }
        let Ok(mut custody) = keepalive.custody.lock() else {
            return BankPublication::Refused(BankRefusal::Quarantined);
        };
        let mut native = NativeIo {
            session: self,
            objects,
            custody: &mut custody,
            cpus,
            geometry,
            reservation,
            last_check: None,
        };
        let (publication, check) =
            directory.stage_with_detailed(&mut native, plan, reservation, reserve);
        self.last_counter_stage_check = check;
        publication
    }

    /// Engine-driven growth staging: size this extent's envelope from live
    /// directory, custody and link state (both new-bank counts, provider
    /// copies, Multi link facts) and publish through the standard
    /// transaction. Appends only; refusals leave the published prefix
    /// intact.
    pub(crate) fn stage_counter_growth(
        &mut self,
        plan: &mut AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        self.last_counter_stage_check = None;
        let Some(banks) = self.counter_banks.as_ref() else {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedWithoutBanks,
            ));
        };
        let geometry = banks.geometry;
        let cpus = banks.cpus;
        // Lock order matches stage_with (directory, then custody); both are
        // released before the delegation below re-acquires them.
        let directory = match banks.directory.lock() {
            Ok(directory) => directory,
            Err(_) => return BankPublication::Refused(BankRefusal::Quarantined),
        };
        if directory.geometry != geometry {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedGeometryChanged,
            ));
        };
        // Rebuilt candidate plans start unconsumed; restore the staged
        // prefix from the directory high-water before consuming the tail.
        if plan.counter_consumed_end() == 0 {
            let high_water = directory.allocated_high_water();
            if high_water != 0 && plan.adopt_counter_consumed(high_water as u32).is_err() {
                drop(directory);
                self.last_counter_stage_check = Some(COUNTER_CHECK_ADOPT);
                return BankPublication::Refused(BankRefusal::Topology);
            }
        }
        let first = directory.allocated_high_water();
        let end = plan.slots.len();
        if first == end {
            return BankPublication::Refused(BankRefusal::Allocated);
        }
        // The plan budget precedes the extent shape: growth past the
        // endpoint ceiling refuses with the budget (carrying the
        // requested and ceiling counts) instead of a shape error, so the
        // refusal names the honest cause. ExtentBounds stays for
        // genuinely misshapen extents within the ceiling.
        let crate::plan::AdmissionPolicy::Counters(budget) = plan.admission_policy() else {
            drop(directory);
            return BankPublication::Refused(BankRefusal::Shape(BankShapeCause::PlanNotCounters));
        };
        if let Some(refusal) = counter_growth_ceiling_refusal(plan.slots.len(), budget, geometry) {
            drop(directory);
            return BankPublication::Refused(refusal);
        }
        let extent = match BankExtent::checked(first as u32, end as u32, geometry.limit()) {
            Ok(extent) => extent,
            Err(reason) => return BankPublication::Refused(reason),
        };
        let old_capacity = directory.positions.capacity();
        let directory_new_banks = (0..geometry.banks as usize)
            .filter(|&bank| {
                directory.bank_ids.get(bank).copied().flatten().is_none()
                    && bank >= (extent.first / geometry.cells) as usize
                    && bank <= ((extent.end - 1) / geometry.cells) as usize
            })
            .count();
        let custody = match banks.keepalive.custody.lock() {
            Ok(custody) => custody,
            Err(_) => return BankPublication::Refused(BankRefusal::Quarantined),
        };
        let custody_new_banks = (extent.first / geometry.cells..=(extent.end - 1) / geometry.cells)
            .filter(|&bank| custody.banks[bank as usize].is_none())
            .count();
        let new_banks = directory_new_banks.max(custody_new_banks);
        let provider_copies = plan.slots[extent.first as usize..extent.end as usize]
            .iter()
            .try_fold(0usize, |bytes, slot| {
                if self.has_slot_link(slot.index)
                    || custody
                        .providers
                        .get(slot.index as usize)
                        .is_none_or(Option::is_some)
                {
                    return None;
                }
                bytes.checked_add(
                    objects
                        .retained_target_copy_allocation_charge(slot.object)?
                        .checked_mul(4)?,
                )
            });
        let Some(provider_copies) = provider_copies else {
            return BankPublication::Refused(BankRefusal::Budget);
        };
        let multi_links = (self.backend == crate::attach::AttachBackend::Multi)
            .then(|| (self.links.len(), self.links.capacity()));
        drop(custody);
        drop(directory);
        let reservation = match estimate_counter_stage_reservation(
            geometry.mode(),
            geometry.banks,
            geometry.cells,
            &plan.slots,
            extent.first,
            extent.end,
            old_capacity,
            cpus,
            new_banks,
            provider_copies,
            multi_links,
        ) {
            Ok(reservation) => reservation,
            Err(reason) => {
                // Only the zero-CPU arm yields Topology; Shape and Budget
                // refusals already name themselves.
                if reason == BankRefusal::Topology {
                    self.last_counter_stage_check = Some(COUNTER_CHECK_SIZING_CPUS);
                }
                return BankPublication::Refused(reason);
            }
        };
        self.stage_counter_banks(plan, objects, reservation, reserve)
    }
}
