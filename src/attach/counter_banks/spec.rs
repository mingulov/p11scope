//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks.rs

use super::*;

pub(crate) const BANK_CONFIG: u64 = 0x1800_0102;
pub(super) const COUNTS_GROWTH_V2_CONFIG: u64 = 0x0200_0018_0010_0200;
pub(super) const TIMESTAMPS_GROWTH_V2_CONFIG: u64 = 0x0200_0028_0010_0200;
pub(super) const LATENCY_GROWTH_V2_CONFIG: u64 = 0x0200_0128_0010_0200;
pub(super) const BANKS: usize = 2;
pub(super) const GROWTH_BANKS: usize = 16;
pub(in crate::attach) const PROGRAMS: [&str; 2] =
    ["p11_counter_bank_entry", "p11_counter_bank_return"];

/// Sticky `COUNTER_BANK_FAULT` bits, matching the native bank programs.
/// Route faults fail the read; an RV-only fault keeps endpoint
/// counts exact while the RV table is a lower bound. The start bit is
/// retired like the scope bit below: the bridges count per-item
/// evidence instead of setting it, and the reader ignores it.
pub(crate) const BANK_ROUTE_FAULT: u64 = 1;
/// Retired (reserved) start-fault bit: the bank programs never set it —
/// a START admission refusal counts a start-insert failure, and a START
/// custody removal failure counts an unmatched return, instead — and the
/// reader ignores it. The value stays reserved so the ABI bit keeps its place.
pub(crate) const BANK_START_FAULT: u64 = 2;
pub(crate) const BANK_RV_FAULT: u64 = 4;
/// Retired (reserved) scope-fault bit: the bank programs never set it —
/// a scope loss counts an unmatched return instead — and the reader
/// ignores it. The value stays reserved so the ABI bit keeps its place.
pub(crate) const BANK_SCOPE_FAULT: u64 = 8;

/// Engine-built counter capture request: the mode to prepare, the
/// preparation envelope, and the capture pool reserver funding the terminal
/// hold, keepalive and load overlap. The Engine mints one per counter
/// capture from its own pool; preparation runs inside the Session start
/// chain so the FD raise covers it.
pub(crate) struct CounterSpec {
    pub(super) mode: CounterMode,
    pub(super) reservation: BankReservation,
    pub(super) reserve: SemanticResourceReserver,
}

impl CounterSpec {
    pub(crate) fn new(
        mode: CounterMode,
        reservation: BankReservation,
        reserve: SemanticResourceReserver,
    ) -> Self {
        Self {
            mode,
            reservation,
            reserve,
        }
    }

    /// Production envelope: the proven growth-cell base (retained,
    /// transient, metadata) with FDs for the host CPU count plus the
    /// 512-endpoint stage. Retained resumes above the base from the
    /// table-derived floor preparation enforces, so a host the memory
    /// cap allows never aborts the start here; the cap preflight (ahead
    /// of this call) and preparation (after it) still gate impossible
    /// hosts with `counter-memory-limit`. Preparation validates the
    /// floors; the capture pool funds the charges.
    pub(crate) fn for_production(
        mode: CounterMode,
        cpus: usize,
        reserve: SemanticResourceReserver,
    ) -> Result<Self, BankRefusal> {
        if cpus == 0 {
            return Err(BankRefusal::Topology);
        }
        let file_descriptors = cpus
            .checked_mul(4)
            .and_then(|n| n.checked_add(512))
            .ok_or(BankRefusal::Budget)?;
        // Omitted builds keep the fixed base: preparation refuses them
        // with the exact build token, and sizing runs only where the
        // embedded objects exist.
        let retained_bytes = if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
            let object = counter_object_for_mode(mode);
            let geometry =
                super::production_geometry_for(object, env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"))?;
            let parsed = aya_obj::Object::parse(object)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::ObjectUnknown))?;
            super::validate_object_maps(geometry, |name| parsed.maps.get(name))?;
            COUNTER_PRODUCTION_RETAINED_BASE.max(
                counter_prepare_retained_floor(&parsed, geometry, cpus)
                    .ok_or(BankRefusal::Budget)?,
            )
        } else {
            COUNTER_PRODUCTION_RETAINED_BASE
        };
        Ok(Self::new(
            mode,
            BankReservation {
                retained_bytes,
                transient_bytes: 64 * 1024 * 1024,
                metadata_bytes: 32 * 1024 * 1024,
                file_descriptors,
            },
            reserve,
        ))
    }

    pub(crate) fn mode(self) -> CounterMode {
        self.mode
    }

    /// Production preparation: the embedded object for the spec mode with
    /// the real kernel probe and the real CPU count.
    pub(in crate::attach) fn prepare(
        &self,
        backend: crate::attach::AttachBackend,
    ) -> Result<CounterPreparation<'static>> {
        self.prepare_with_probe_and_cpus(backend, crate::attach::kernel_bpf_loop_probe, None)
    }

    /// Preparation with an injected probe verdict and CPU count, so tests
    /// pin the envelope deterministically on any kernel.
    pub(in crate::attach) fn prepare_with_probe_and_cpus(
        &self,
        backend: crate::attach::AttachBackend,
        probe: impl FnOnce() -> BpfLoopVerdict,
        cpus_override: Option<usize>,
    ) -> Result<CounterPreparation<'static>> {
        CounterPreparation::new_with_backend_probe_and_cpus(
            counter_object_for_mode(self.mode),
            self.reservation,
            &self.reserve,
            backend,
            probe,
            cpus_override,
        )
    }
}

// Mirrors the already-verified native proof layouts, without changing that ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BankMetadata {
    pub(crate) transaction: u64,
    pub(crate) mask: u64,
    pub(crate) logical_slot: u32,
    pub(crate) cells: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BankCommit {
    pub(crate) mask: u64,
    pub(crate) configuration: u64,
}

// SAFETY: repr(C), fully initialized integer fields, with no padding or pointers.
unsafe impl aya::Pod for BankMetadata {}
// SAFETY: repr(C), two initialized u64 fields, with no padding or pointers.
unsafe impl aya::Pod for BankCommit {}
const _: () = {
    assert!(size_of::<BankMetadata>() == 24);
    assert!(size_of::<BankCommit>() == 16);
};

/// Format2 records remain distinct from the independently validated format1 ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CountsBankRoute {
    pub(super) transaction: u64,
    pub(super) first: u32,
    pub(super) end: u32,
    pub(super) bank: u32,
    pub(super) cell: u32,
    pub(super) inner_id: u32,
    pub(super) reserved_zero: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CountsBankCommit {
    pub(super) first: u32,
    pub(super) end: u32,
    pub(super) configuration: u64,
}

// SAFETY: repr(C), initialized integers only; the checks below exclude padding.
unsafe impl aya::Pod for CountsBankRoute {}
// SAFETY: repr(C), initialized integers only; the checks below exclude padding.
unsafe impl aya::Pod for CountsBankCommit {}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<CountsBankRoute>() == 32);
    assert!(offset_of!(CountsBankRoute, transaction) == 0);
    assert!(offset_of!(CountsBankRoute, first) == 8);
    assert!(offset_of!(CountsBankRoute, end) == 12);
    assert!(offset_of!(CountsBankRoute, bank) == 16);
    assert!(offset_of!(CountsBankRoute, cell) == 20);
    assert!(offset_of!(CountsBankRoute, inner_id) == 24);
    assert!(offset_of!(CountsBankRoute, reserved_zero) == 28);
    assert!(size_of::<CountsBankCommit>() == 16);
    assert!(offset_of!(CountsBankCommit, first) == 0);
    assert!(offset_of!(CountsBankCommit, end) == 4);
    assert!(offset_of!(CountsBankCommit, configuration) == 8);
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BankExtent {
    pub(crate) first: u32,
    pub(crate) end: u32,
}

impl BankExtent {
    pub(super) fn checked(first: u32, end: u32, limit: u32) -> Result<Self, BankRefusal> {
        if first >= end || end > limit {
            return Err(BankRefusal::Shape(BankShapeCause::ExtentBounds));
        }
        Ok(Self { first, end })
    }

    pub(super) fn len(self) -> usize {
        (self.end - self.first) as usize
    }

    pub(super) fn legacy_mask(self) -> Result<u64, BankRefusal> {
        Self::checked(self.first, self.end, BANKS as u32)?;
        Ok(((1u64 << self.end) - 1) & !((1u64 << self.first) - 1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BankGeometry {
    pub(super) mode: CounterMode,
    pub(super) banks: u32,
    pub(super) cells: u32,
    pub(super) configuration: u64,
}

impl BankGeometry {
    pub(super) fn legacy() -> Self {
        Self {
            mode: CounterMode::Counts,
            banks: 2,
            cells: 1,
            configuration: BANK_CONFIG,
        }
    }

    pub(super) fn checked(mode: CounterMode, banks: u32, cells: u32) -> Result<Self, BankRefusal> {
        if (banks, cells) != (16, 512) || banks.checked_mul(cells) != Some(8192) {
            return Err(BankRefusal::Shape(BankShapeCause::GeometryDims));
        }
        Ok(Self {
            mode,
            banks,
            cells,
            configuration: match mode {
                CounterMode::Counts => COUNTS_GROWTH_V2_CONFIG,
                CounterMode::Timestamps => TIMESTAMPS_GROWTH_V2_CONFIG,
                CounterMode::Latency => LATENCY_GROWTH_V2_CONFIG,
            },
        })
    }

    pub(super) fn mode(self) -> CounterMode {
        self.mode
    }

    pub(super) fn is_legacy(self) -> bool {
        self == Self::legacy()
    }

    pub(super) fn validate(self) -> Result<(), BankRefusal> {
        if self.is_legacy() || Self::checked(self.mode, self.banks, self.cells) == Ok(self) {
            Ok(())
        } else {
            Err(BankRefusal::Shape(BankShapeCause::GeometryInvalid))
        }
    }

    pub(super) fn selected(profile: &str) -> Result<Self, BankRefusal> {
        match profile {
            "counts-bank-proof" => Ok(Self::legacy()),
            "counts-bank-growth-v2" => Self::checked(CounterMode::Counts, 16, 512),
            "timestamps-bank-growth-v2" => Self::checked(CounterMode::Timestamps, 16, 512),
            "latency-bank-growth-v2" => Self::checked(CounterMode::Latency, 16, 512),
            _ => Err(BankRefusal::Shape(BankShapeCause::UnknownProfile)),
        }
    }

    pub(super) fn logical_slots(self) -> usize {
        if self.is_legacy() {
            512
        } else {
            self.limit() as usize
        }
    }

    pub(super) fn rv_keys(self) -> usize {
        if self.is_legacy() { 4096 } else { 65536 }
    }

    pub(super) fn limit(self) -> u32 {
        // Both constructors accept only the two closed, checked geometries.
        self.banks * self.cells
    }

    pub(super) fn locate(self, slot: u32) -> Result<(u32, u32), BankRefusal> {
        if slot >= self.limit() {
            return Err(BankRefusal::Shape(BankShapeCause::SlotOutsideLimit));
        }
        Ok((slot / self.cells, slot % self.cells))
    }

    pub(super) fn bank_payload_bytes(self, cpus: usize) -> Result<usize, BankRefusal> {
        if cpus == 0 {
            return Err(BankRefusal::Topology);
        }
        (self.cells as usize)
            .checked_mul(self.mode.stats_bytes() as usize)
            .and_then(|bytes| bytes.checked_mul(cpus))
            .ok_or(BankRefusal::Budget)
    }
}

/// The emitted growth token for a counter mode. Preparation admits a mode
/// only when its token is among the emitted outputs.
pub(super) fn bank_growth_token(mode: CounterMode) -> &'static str {
    match mode {
        CounterMode::Counts => "counts-bank-growth-v2",
        CounterMode::Timestamps => "timestamps-bank-growth-v2",
        CounterMode::Latency => "latency-bank-growth-v2",
    }
}

/// Deterministic build gate, checked before the kernel probe (and before
/// the CLI policy resolves any object bytes): builds that omit counter
/// objects (`=0`, SMALL) refuse every mode with
/// `counter-mode-unavailable-in-build`. build.rs already folds the
/// profile into the emitted `ENABLED` flag, so this gate reads only the
/// emitted pair. P0 and unsafe-compiled builds embed identical bytes
/// and pass.
pub(crate) fn check_counter_build(enabled: &str, outputs: &str) -> Result<(), String> {
    if enabled != "1" {
        return Err("counter-mode-unavailable-in-build: this build omits counter objects".into());
    }
    if outputs.is_empty() {
        return Err("counter-mode-unavailable-in-build: counter objects were not emitted".into());
    }
    Ok(())
}

/// The embedded bank object for a counter mode. The Session pins its
/// selected object bytes to this embedded copy; omitted builds carry empty
/// statics and refuse through [`check_counter_build`] before any use.
pub(crate) fn counter_object_for_mode(mode: CounterMode) -> &'static [u8] {
    match mode {
        CounterMode::Counts => crate::EBPF_COUNTER_COUNTS_OBJECT,
        CounterMode::Timestamps => crate::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        CounterMode::Latency => crate::EBPF_COUNTER_LATENCY_OBJECT,
    }
}

/// Wide-build twin for privileged counter cells: builds that omit
/// counter objects (WIDE, SMALL) pin the exact documented build refusal
/// instead of running the positive path. The FULL-512 counter campaign
/// (`privileged-counter-flavor`) runs the positive arms on every push;
/// when 0.7.x restores wide companions, the `!= "1"` guards fall through
/// and these cells flip back to positive without edits.
#[cfg(test)]
pub(crate) fn assert_counter_build_omitted_twin(cell: &str) {
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
        "0",
        "{cell}: an omitted build emits ENABLED=0"
    );
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "",
        "{cell}: an omitted build emits no counter outputs"
    );
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert!(
            counter_object_for_mode(mode).is_empty(),
            "{cell}: {mode:?} must be omitted when disabled"
        );
    }
    assert_eq!(
        check_counter_build(
            env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        )
        .unwrap_err(),
        "counter-mode-unavailable-in-build: this build omits counter objects",
        "{cell}: the omitted build refuses with its exact finite reason"
    );
    eprintln!("COUNTER_OMITTED cell={cell}");
}
