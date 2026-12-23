//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks.rs

use super::*;

pub(super) use self::map_validation::*;
pub(super) use self::native_io::*;
pub(crate) use self::staged::*;

mod map_validation;
mod native_io;
mod session_stage;
mod staged;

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
        // One formula with production sizing: the table-derived floor
        // below also sizes the production envelope, so a host the cap
        // allows never trips this check. Format2 real banks are
        // precharged by each stage, not here.
        let payload_floor = counter_prepare_retained_floor(&parsed, geometry, cpus)
            .context("unsupported counter payload shape or checked overflow")?;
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
                "COUNTER_BANKS" => HashOfMaps::<_, u32>::try_from(
                    crate::bpf_maps::for_table_read(ebpf, name).context("counter outer map")?,
                )?
                .keys()
                .next()
                .is_none(),
                "COUNTER_BANK_META" if self.banks.geometry.is_legacy() => {
                    HashMap::<_, u32, BankMetadata>::try_from(
                        crate::bpf_maps::for_table_read(ebpf, name)
                            .context("counter metadata map")?,
                    )?
                    .keys()
                    .next()
                    .is_none()
                }
                "COUNTER_BANK_META" => HashMap::<_, u32, CountsBankRoute>::try_from(
                    crate::bpf_maps::for_table_read(ebpf, name).context("counter metadata map")?,
                )?
                .keys()
                .next()
                .is_none(),
                _ if self.banks.geometry.is_legacy() => HashMap::<_, u64, BankCommit>::try_from(
                    crate::bpf_maps::for_table_read(ebpf, name).context("counter commit map")?,
                )?
                .keys()
                .next()
                .is_none(),
                _ => HashMap::<_, u64, CountsBankCommit>::try_from(
                    crate::bpf_maps::for_table_read(ebpf, name).context("counter commit map")?,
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
