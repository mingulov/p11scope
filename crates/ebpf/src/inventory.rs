//! SPDX-License-Identifier: GPL-2.0-only
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Ordinary endpoint-use entries. The optional caller flavor additionally
//! records exact image/object witnesses. No ordinary arguments or returns.
use super::*;
use p11scope_ebpf_common::{
    InventoryUsageConfig, USAGE_EVIDENCE_CELLS, USAGE_EVIDENCE_INVALID_CONFIG,
    USAGE_EVIDENCE_INVALID_COOKIE, USAGE_EVIDENCE_INVALID_STATE, inventory_cookie_endpoint,
    inventory_mark_used_with,
};

/// Placeholder only: the loader must set the approved nonzero N before load.
#[map]
static USAGE: Array<u64> = Array::with_max_entries(1, 0);
#[map]
pub(super) static USAGE_CONFIG: Array<InventoryUsageConfig> =
    Array::with_max_entries(1, BPF_F_RDONLY_PROG);
#[map]
static USAGE_EVIDENCE: PerCpuArray<u64> = PerCpuArray::with_max_entries(USAGE_EVIDENCE_CELLS, 0);

pub(super) fn bump_usage_evidence(index: u32) {
    if let Some(value) = USAGE_EVIDENCE.get_ptr_mut(index) {
        // Atomic: uprobes are preemptible, so a plain load/store increment
        // loses a preempting program's increment on this CPU.
        counter_add(value, 1);
    }
}

#[uprobe]
pub fn p11_usage_entry_lp64(ctx: ProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    let _ = usage_entry(ctx, LinuxLayout::Lp64);
    0
}

#[uprobe]
pub fn p11_usage_entry_ia32(ctx: ProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    let _ = usage_entry(ctx, LinuxLayout::Ilp32);
    0
}

/// The single admission for usage and info entries: scope, layout,
/// config and cookie evaluate once, each refusal counts once, and
/// `Some(endpoint)` attests the admitted (scope, endpoint, config).
/// The info entry binds this return instead of re-evaluating the
/// gates, so one bad call counts exactly once per probe firing.
#[inline(always)]
pub(super) fn usage_entry(ctx: ProbeContext, declared_layout: LinuxLayout) -> Option<u32> {
    // Even malformed config/cookie evidence must not become an unscoped signal.
    #[cfg(not(feature = "inventory-callers"))]
    if scope_auth().is_none() {
        return None;
    }
    #[cfg(feature = "inventory-callers")]
    let Some(scope) = scope_auth() else {
        return None;
    };
    if probe_layout(&ctx) != Some(declared_layout) {
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return None;
    }
    let Some(config) = USAGE_CONFIG
        .get(0)
        .copied()
        .filter(|config| config.is_valid())
    else {
        bump_usage_evidence(USAGE_EVIDENCE_INVALID_CONFIG);
        return None;
    };
    let Some(endpoint) = inventory_cookie_endpoint(cookie_of(&ctx), config.endpoint_capacity)
    else {
        bump_usage_evidence(USAGE_EVIDENCE_INVALID_COOKIE);
        return None;
    };
    // No v081 nesting suppression here: usage probes are entry-only,
    // so call extents never pair — a pushed frame would stick and
    // suppress every later same-object call on the thread, strictly
    // worse than the legacy double observation. Caller-attributed
    // entry counts keep the legacy shape; return-paired lanes
    // (Detailed, counter) suppress.
    #[cfg(not(feature = "inventory-callers"))]
    if !mark_usage(endpoint) {
        bump_usage_evidence(USAGE_EVIDENCE_INVALID_STATE);
    }
    #[cfg(feature = "inventory-callers")]
    if let Err(error) = inventory_callers::record(endpoint, config.endpoint_capacity, scope.tgid) {
        use p11scope_ebpf_common::inventory_callers::entry::CallerEntryFailure;
        match error {
            CallerEntryFailure::GlobalStateInvalid => {
                bump_usage_evidence(USAGE_EVIDENCE_INVALID_STATE);
            }
            CallerEntryFailure::Caller(kind) => inventory_callers::bump_evidence(kind),
        }
    }
    Some(endpoint)
}

#[inline(always)]
pub(super) fn mark_usage(endpoint: u32) -> bool {
    let Some(cell) = USAGE.get_ptr_mut(endpoint) else {
        return false;
    };
    // This aligned map cell is never reset or recycled in a retained session.
    // The pinned generic BPF backend cannot lower Rust AtomicLoad. As in the
    // native owner helpers, an aligned volatile u64 read emits one BPF LDXDW;
    // the shared kernel map is not Rust-owned memory. CAS performs the only
    // transition, using the same intrinsic as the existing pause writer.
    inventory_mark_used_with(
        || unsafe { core::ptr::read_volatile(cell) },
        || unsafe {
            core::intrinsics::atomic_cxchg::<
                u64,
                { core::intrinsics::AtomicOrdering::Relaxed },
                { core::intrinsics::AtomicOrdering::Relaxed },
            >(cell, 0, 1)
            .0
        },
    )
}
