//! SPDX-License-Identifier: GPL-2.0-only
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Unselected format2 Counts roots. Current Session preparation refuses them.

use super::*;

#[map]
pub(super) static RV_COUNTS: PerCpuHashMap<RvKey, u64> = PerCpuHashMap::with_max_entries(65_536, 0);

unsafe extern "C" {
    fn p11_bank_enter(slot: u32, pid_tgid: u64, open_start: u32) -> u32;
    fn p11_bank_complete(slot: u32, pid_tgid: u64, rv: u64, account: u32) -> u32;
}

#[uprobe]
#[cfg(feature = "counts-bank-proof")] pub fn p11_counter_bank_entry(ctx: ProbeContext) -> u32 { // Keep on this line (byte control).
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let cookie = cookie_of(&ctx);
    let slot = cookie_slot(cookie);
    if slot < 8192 && scope_flags().is_some() {
        if let Some(layout) = probe_layout(&ctx) {
            // v081 nesting suppression: a nested same-object entry is
            // internal to the outer call (no bank enter). The gate
            // leaves on the early return, like the shared foot.
            // Counter banks emit no length rows, so the descriptor
            // narrows to 0 (kind none stored on the frame). An
            // untracked tail wrapper (`TailGap`) never returns: the
            // bank counts it and opens no START, like the main root.
            let object = slot_object_cell(slot);
            let mut open_start = 1;
            if object & SLOT_OBJECT_ID_MASK != SLOT_OBJECT_UNKNOWN {
                match nest_entry(
                    helpers::bpf_get_current_pid_tgid(),
                    slot,
                    object,
                    entry_ret_sp(&ctx, layout),
                    length_entry_descriptor(cookie_descriptor(cookie), true),
                ) {
                    NestEntryAction::Suppress => {
                        stop_gate_leave();
                        return 0;
                    }
                    NestEntryAction::TailGap => open_start = 0,
                    NestEntryAction::Count | NestEntryAction::Untracked => {}
                }
            }
            // All publication checks precede native START/STATS mutation.
            unsafe { p11_bank_enter(slot, helpers::bpf_get_current_pid_tgid(), open_start) };
        } else {
            bump_evidence(EVIDENCE_ABI_REFUSALS);
        }
    }
    stop_gate_leave();
    0
}

#[uretprobe]
#[cfg(feature = "counts-bank-proof")] pub fn p11_counter_bank_return(ctx: RetProbeContext) -> u32 { // Keep on this line (byte control).
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let slot = slot_of(&ctx);
    if slot < 8192 {
        // v081 nesting suppression: a suppressed inner's return pops
        // its frame and leaves silently (its entry already counted
        // the suppression); a tail-jump cascade completes the
        // app-called wrapper, crediting its slot to the native bank
        // below. The gate leaves on the early return too.
        let slot = match nest_return(helpers::bpf_get_current_pid_tgid(), slot, return_sp(&ctx)) {
            NestReturnAction::Silent => {
                stop_gate_leave();
                return 0;
            }
            NestReturnAction::Complete(credit) => credit,
            NestReturnAction::Legacy => slot,
        };
        let scoped = scope_flags().is_some();
        let layout = ret_probe_layout(&ctx);
        if layout.is_none() {
            bump_evidence(EVIDENCE_ABI_REFUSALS);
        }
        let rv = layout
            .map(|layout| normalize_target_word(ctx.ret::<u64>(), layout))
            .unwrap_or(0);
        // The native return first performs optional START lookup, before
        // publication/route checks (bit0 account, bit1 layout_ok).
        unsafe {
            p11_bank_complete(
                slot,
                helpers::bpf_get_current_pid_tgid(),
                rv,
                u32::from(scoped && layout.is_some()) | (u32::from(layout.is_some()) << 1),
            )
        };
    }
    stop_gate_leave();
    0
}

// Timing bank roots, appended so the counts lines above never move. The
// counts roots are gated on their signature lines: the #[uprobe] lines must
// stay byte-identical (the macro embeds them into BTF strings) and no lines
// may be added (line info records every line). Timing builds share the counts
// Rust shape; the native bank unit selected by -DP11SCOPE_BANK_MODE_* owns
// the per-mode maps, config word and bucket accounting. The clock (helper 5)
// is read only here, once per root, immediately before the timed bridge, so
// the fresh value flows straight into ts/now.
#[cfg(any(feature = "timestamps-bank-proof", feature = "latency-bank-proof"))]
unsafe extern "C" {
    fn p11_bank_enter_timed(slot: u32, pid_tgid: u64, ts: u64, open_start: u32) -> u32;
    fn p11_bank_complete_timed(slot: u32, pid_tgid: u64, rv: u64, account: u32, now: u64) -> u32;
}

#[cfg(any(feature = "timestamps-bank-proof", feature = "latency-bank-proof"))]
#[uprobe]
pub fn p11_counter_bank_entry(ctx: ProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let cookie = cookie_of(&ctx);
    let slot = cookie_slot(cookie);
    if slot < 8192 && scope_flags().is_some() {
        if let Some(layout) = probe_layout(&ctx) {
            // v081 nesting suppression: a nested same-object entry is
            // internal to the outer call (no bank enter). Decided
            // before the clock read, so a suppressed entry reads no
            // clock. The gate leaves on the early return. Counter
            // banks emit no length rows: descriptor narrows to 0
            // (kind none stored on the frame). An untracked tail
            // wrapper (`TailGap`) never returns: counted, no START.
            let object = slot_object_cell(slot);
            let mut open_start = 1;
            if object & SLOT_OBJECT_ID_MASK != SLOT_OBJECT_UNKNOWN {
                match nest_entry(
                    helpers::bpf_get_current_pid_tgid(),
                    slot,
                    object,
                    entry_ret_sp(&ctx, layout),
                    length_entry_descriptor(cookie_descriptor(cookie), true),
                ) {
                    NestEntryAction::Suppress => {
                        stop_gate_leave();
                        return 0;
                    }
                    NestEntryAction::TailGap => open_start = 0,
                    NestEntryAction::Count | NestEntryAction::Untracked => {}
                }
            }
            // All publication checks precede native START/STATS mutation.
            // The clock is read last so it reaches the bridge unspilled.
            let pid_tgid = helpers::bpf_get_current_pid_tgid();
            let ts = unsafe { helpers::bpf_ktime_get_ns() };
            unsafe { p11_bank_enter_timed(slot, pid_tgid, ts, open_start) };
        } else {
            bump_evidence(EVIDENCE_ABI_REFUSALS);
        }
    }
    stop_gate_leave();
    0
}

#[cfg(any(feature = "timestamps-bank-proof", feature = "latency-bank-proof"))]
#[uretprobe]
pub fn p11_counter_bank_return(ctx: RetProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let slot = slot_of(&ctx);
    if slot < 8192 {
        // v081 nesting suppression: a suppressed inner's return pops
        // its frame and leaves silently, before the clock read; a
        // tail-jump cascade completes the app-called wrapper,
        // crediting its slot to the native bank below. The gate
        // leaves on the early return too.
        let slot = match nest_return(helpers::bpf_get_current_pid_tgid(), slot, return_sp(&ctx)) {
            NestReturnAction::Silent => {
                stop_gate_leave();
                return 0;
            }
            NestReturnAction::Complete(credit) => credit,
            NestReturnAction::Legacy => slot,
        };
        let scoped = scope_flags().is_some();
        let layout = ret_probe_layout(&ctx);
        if layout.is_none() {
            bump_evidence(EVIDENCE_ABI_REFUSALS);
        }
        let rv = layout
            .map(|layout| normalize_target_word(ctx.ret::<u64>(), layout))
            .unwrap_or(0);
        // The native return first performs optional START lookup, before
        // publication/route checks (bit0 account, bit1 layout_ok).
        // The clock is read last so it reaches the bridge unspilled.
        let pid_tgid = helpers::bpf_get_current_pid_tgid();
        let now = unsafe { helpers::bpf_ktime_get_ns() };
        unsafe {
            p11_bank_complete_timed(
                slot,
                pid_tgid,
                rv,
                u32::from(scoped && layout.is_some()) | (u32::from(layout.is_some()) << 1),
                now,
            )
        };
    }
    stop_gate_leave();
    0
}
