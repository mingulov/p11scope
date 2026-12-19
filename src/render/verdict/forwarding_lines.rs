//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render/verdict.rs
//!
//! Forwarding-layer per-layer lines. Lives outside the parent
//! ratchet row; included via `mod`.

use super::{Evidence, ModuleId, SlotReport, escape_controls, row_is_forwarding};

pub(super) fn forwarding_layer_lines(
    reports: &[SlotReport],
    ev: &Evidence,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    (fwd_calls, fwd_errors, fwd_open): (u64, u64, u64),
) -> String {
    if fwd_calls == 0 && fwd_errors == 0 && fwd_open == 0 {
        return String::new();
    }
    let mut per_layer = std::collections::BTreeMap::<ModuleId, (u64, u64, u64)>::new();
    for report in reports {
        if !row_is_forwarding(report, forwarding, &ev.discovery.modules) {
            continue;
        }
        // Attributed rows group under their module; unattributed rows
        // group under the forwarding layer their attach target
        // identifies (the same file-identity match as
        // `row_is_forwarding`), so the per-layer line names the
        // matched layer.
        let key = report
            .module
            .or_else(|| {
                report.target_object.as_ref().and_then(|target| {
                    ev.discovery
                        .modules
                        .iter()
                        .filter(|module| {
                            forwarding.contains(&module.id)
                                && module.dev == target.dev
                                && module.ino == target.ino
                        })
                        .map(|module| module.id)
                        .next()
                })
            })
            .unwrap_or(ModuleId(u32::MAX));
        let slot = per_layer.entry(key).or_insert((0, 0, 0));
        slot.0 = slot.0.saturating_add(report.calls);
        slot.1 = slot.1.saturating_add(report.errors);
        slot.2 = slot.2.saturating_add(report.in_flight);
    }
    let mut layers: Vec<String> = per_layer
        .iter()
        .filter(|(_, (calls, errors, open))| *calls > 0 || *errors > 0 || *open > 0)
        .map(|(id, (calls, errors, open))| {
            let path = ev
                .discovery
                .modules
                .iter()
                .find(|module| module.id == *id)
                .map(|module| escape_controls(&module.path).into_owned())
                .unwrap_or_else(|| "an unattributed forwarding target".into());
            let mut detail = format!("{path} recorded {calls} completed forwarding-layer calls");
            if *errors > 0 {
                detail.push_str(&format!(", {errors} returned errors"));
            }
            if *open > 0 {
                detail.push_str(&format!(", {open} entries without an observed return"));
            }
            detail
        })
        .collect();
    layers.sort();
    if layers.is_empty() {
        return String::new();
    }
    format!(
        "Forwarding layers counted separately (not in the totals above): {}.\n\
         The totals above count calls at the attached providers; \
         calls a layer answered itself or forwarded to a provider that was not attached, \
         including its errors, appear only here, \
         and a layer call that reaches several providers counts at each.\n",
        layers.join("; ")
    )
}
