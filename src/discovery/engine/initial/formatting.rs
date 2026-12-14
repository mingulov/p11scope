//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Attach-refusal and slot-sizing report lines.
use super::*;

pub(crate) fn format_module_refusal(subject: &str, reason: &str) -> String {
    // The stderr verdict agrees with the report: a partially covered
    // module (growth kept, closure prefix, provider prefix) is named
    // partial, never refused. Whole refusals keep their verb.
    let verb = if crate::plan::is_partial_coverage(reason) {
        "module partially covered"
    } else {
        "module refused"
    };
    format!(
        "p11scope: {verb}: {} - {}",
        render::escape_controls(subject),
        render::escape_controls(reason)
    )
}

/// The default-verbosity aggregate for whole capacity refusals: one line
/// naming the provider files no slot watched, so a reader without `-v`
/// still sees the real gaps. `None` when nothing was refused whole.
pub(crate) fn format_capacity_refusal_summary(refused: &[&str]) -> Option<String> {
    if refused.is_empty() {
        return None;
    }
    let names: Vec<String> = refused
        .iter()
        .take(3)
        .map(|name| render::escape_controls(name).into_owned())
        .collect();
    let mut line = format!(
        "p11scope: {} provider file(s) not watched (attach slots): {}",
        refused.len(),
        names.join(", ")
    );
    if refused.len() > 3 {
        line.push_str(&format!(" and {} more", refused.len() - 3));
    }
    line.push_str(" - see Module gaps in the report");
    Some(line)
}

/// The default-verbosity line for a host-sized attach-slot ceiling: one
/// plain line naming the effective ceiling, the compiled ceiling and the
/// budget inputs. `None` when the ceiling loaded unchanged.
pub(crate) fn format_slot_sizing_summary(sizing: &crate::capacity::SlotSizing) -> Option<String> {
    if !sizing.downsized() {
        return None;
    }
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    Some(format!(
        "p11scope: attach slots sized to {} of {} (STATS budget {} MiB at {} possible CPUs, {} GiB RAM)",
        sizing.effective_slots,
        sizing.requested_slots,
        sizing.budget_bytes / MIB,
        sizing.possible_cpus,
        sizing.mem_total_bytes / GIB,
    ))
}
