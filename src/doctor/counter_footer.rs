//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

use super::*;

/// Counter-mode capability footer for `p11scope doctor`: one line naming
/// bpf_loop (helper 181) support. A footer, not a table row: the probed-row
/// contract (pinned count, tier inputs, verdict gates) stays unchanged
/// because this capability gates only counter preparation, never ordinary
/// capture. The old-kernel refusal names the same token the footer carries.
pub(crate) fn counter_modes_footer(verdict: &crate::attach::BpfLoopVerdict) -> String {
    match verdict {
        crate::attach::BpfLoopVerdict::Available => {
            if cfg!(p11scope_counter_objects) {
                "counter modes: available (counts, timestamps, latency; subject to the kernel verifier accepting the counter programs; the kernel provides bpf_loop (helper 181))\n"
                    .to_string()
            } else {
                "counter modes: not enabled in this build (the kernel provides bpf_loop (helper 181))\n"
                    .to_string()
            }
        }
        crate::attach::BpfLoopVerdict::Unavailable(reason) => {
            format!("counter modes: counter-mode-unavailable-on-kernel ({reason})\n")
        }
        crate::attach::BpfLoopVerdict::Unknown(reason) => {
            format!("counter modes: {reason}\n")
        }
    }
}

/// Counter-mode line with load-preflight verdicts (one per mode,
/// `Ok(())` when the object loads and releases). A proven named
/// refusal (the old-kernel token or the memory-limit preflight)
/// replaces the availability sentence, as does any other load failure
/// with its mode and text: only a clean all-modes load keeps an
/// availability sentence.
pub(crate) fn counter_modes_footer_with_preflight(
    verdict: &crate::attach::BpfLoopVerdict,
    preflight: Option<&[(p11scope_ebpf_common::CounterMode, Result<(), String>)]>,
) -> String {
    if let (crate::attach::BpfLoopVerdict::Available, Some(loads)) = (verdict, preflight)
        && cfg!(p11scope_counter_objects)
    {
        if let Some((_, Err(refusal))) = loads.iter().find(|(_, result)| {
            result.as_ref().is_err_and(|s| {
                s.starts_with("counter-mode-") || s.starts_with("counter-memory-limit")
            })
        }) {
            return format!("counter modes: {refusal}\n");
        }
        // A failed load that is not a proven refusal still names its
        // mode and failure: falling back to the "available" sentence here
        // hid a real gate-1 load error behind "subject to the kernel
        // verifier".
        if let Some((mode, Err(failure))) = loads.iter().find(|(_, result)| result.is_err()) {
            return format!("counter modes: {}: {failure}\n", mode.name());
        }
        if loads.iter().all(|(_, result)| result.is_ok()) {
            return "counter modes: available (counts, timestamps, latency; the kernel provides bpf_loop (helper 181); counter objects load on this kernel)\n"
                .to_string();
        }
    }
    counter_modes_footer(verdict)
}

pub(super) fn counter_modes_for_host(
    host: crate::attach::MultiHostVerdict,
    loop_probe: impl FnOnce() -> crate::attach::BpfLoopVerdict,
    mut object_preflight: impl FnMut(p11scope_ebpf_common::CounterMode) -> Result<(), String>,
) -> String {
    if let Err(refusal) = host {
        return format!("counter modes: {refusal}\n");
    }
    let loop_probe = loop_probe();
    let loads;
    let preflight = if matches!(loop_probe, crate::attach::BpfLoopVerdict::Available)
        && cfg!(p11scope_counter_objects)
    {
        loads = [
            p11scope_ebpf_common::CounterMode::Counts,
            p11scope_ebpf_common::CounterMode::Timestamps,
            p11scope_ebpf_common::CounterMode::Latency,
        ]
        .map(|mode| (mode, object_preflight(mode)));
        Some(loads.as_slice())
    } else {
        None
    };
    counter_modes_footer_with_preflight(&loop_probe, preflight)
}
