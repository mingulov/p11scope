//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//!
//! `--module-only` discovery: pin exactly the operator-listed provider
//! files through the pre-arm worker and build the initial plan with no
//! process enumeration, sweep, selection or deep scan. File uprobes on
//! the pinned inodes fire for any later mapper (kernel-enforced scope),
//! so processes born after startup that load a listed file are covered
//! without scanning. Also holds the shared `discover_plan` tail and the
//! trusted-reservation count the pin-only path reuses.

use super::*;

/// Count the trusted reservation rows: the full trusted-object total
/// across every manifest plus pin-list paths, with no 512 clamp (several
/// manifests are allowed, so the total can exceed it). Parse-only — no
/// opens, no retained state. Unparseable manifests contribute nothing
/// here; the pin path reports them through its own errors and gaps.
pub(crate) fn count_trusted_reservation_rows(
    manifests: &[PathBuf],
    pin_modules: &[PathBuf],
) -> usize {
    let mut total = pin_modules.len();
    for path in manifests {
        if let Ok(manifest) = read_manifest_file(path) {
            total = total.saturating_add(manifest.objects.len());
        }
    }
    total
}

impl Engine {
    /// Module-only mode is active exactly when the operator listed
    /// provider files: the stored list is the mode, never a stale flag.
    pub(crate) fn module_only_active(&self) -> bool {
        !self.module_only.is_empty()
    }
}

/// The module-only initial plan: retain the pin-only named view for
/// `--pid` path resolution, reserve trusted rows for the listed files,
/// pin them through the shared pre-arm worker, and leave every scan
/// counter at zero. Per-path failures become named gaps exactly like
/// `--prearm-module`; an unusable listed file fails startup naming
/// `--module-only`, never `--prearm-module`.
pub(super) fn pin_module_only(
    a: &CaptureArgs,
    scope: &Scope,
    discovered: &mut Engine,
    named_view: Option<ProcessView>,
) -> Result<()> {
    eprintln!(
        "p11scope: discovery: module-only, {} file(s); processes are not scanned",
        a.module_only.len()
    );
    if let Scope::Pid(pid) = scope {
        match named_view {
            Some(view) if view.pid() == *pid => discovered.views.push(view),
            Some(_) => {
                return Err(anyhow!(
                    "named process view was not retained from scope resolution"
                ));
            }
            None => {
                if crate::process::generation_gone(*pid) {
                    let skipped = Skipped {
                        subject: "process view".into(),
                        reason: "the named process exited before discovery; module-only capture retained no view of it"
                            .into(),
                    };
                    attribution::note(&skipped);
                    discovered.base_counters.object_skips.push(skipped);
                } else {
                    return Err(anyhow!(
                        "named process view was not retained from scope resolution"
                    ));
                }
            }
        }
    }
    let trusted_reserved = count_trusted_reservation_rows(&a.manifests, &a.module_only)
        .min(discovered.handle_table.cap());
    discovered.handle_table.reserve_rows(trusted_reserved);
    let named_pid = match scope {
        Scope::Pid(pid) => Some(*pid),
        Scope::Cgroup { .. } | Scope::System => None,
    };
    let pinning = pin_prearm_objects_in_views_with_budget_and_filing(
        &a.module_only,
        &discovered.views,
        named_pid,
        0,
        0,
        &mut discovered.budget,
        Filing::Acquire(&mut discovered.handle_table, DeferredReason::Trusted),
    )
    .map_err(|error| {
        for problem in error.problems() {
            eprintln!("p11scope: {problem}");
        }
        anyhow!("--module-only inputs are not usable trusted inputs; refusing to attach")
    })?;
    // The shared worker names `--prearm-module` in one reason; in
    // module-only mode the operator's own flag name replaces it.
    let skipped: Vec<Skipped> = pinning
        .skipped
        .iter()
        .map(|skip| Skipped {
            subject: skip.subject.clone(),
            reason: skip.reason.replace(
                "--prearm-module paths must be absolute",
                "--module-only paths must be absolute",
            ),
        })
        .collect();
    for skip in &skipped {
        eprintln!(
            "p11scope: discovery skipped {} - {}",
            crate::render::escape_controls(&skip.subject),
            crate::render::escape_controls(&skip.reason)
        );
        attribution::note(skip);
    }
    discovered.base_counters.object_skips.extend(skipped);
    discovered.prearm_input = Some(PrearmInput {
        pins: pinning.pins,
        inputs: pinning.inputs,
    });
    discovered.handle_table.release_rows(trusted_reserved);
    Ok(())
}

/// The shared `discover_plan` tail: rebuild, record the initial module
/// set, and report. Both the scanning plan and the pin-only module-only
/// plan end here, so the two paths cannot drift in what they publish.
pub(super) fn finish_discovered_plan(discovered: &mut Engine) -> Result<()> {
    rebuild_discovered(discovered)?;
    // The initial build's module set: assembly reads late discovery off it.
    // Recorded once here (not in the rebuild: stale-view re-runs must not
    // re-mark the set).
    discovered
        .prearm
        .record_initial_modules(discovered.plan.modules.iter().map(|module| module.object));
    discovered.counters.report_notes();
    // Task 3.2 (S1): one categorical summary per noise class instead of one
    // line per skipped view. Cleared here so live accumulation starts fresh
    // and a later rebuild cannot re-merge initial noise. The rebuild above
    // already folded base and scan-input noise into the aggregate, so one
    // merge retains the whole initial breakdown for the report.
    if crate::run::capture_diagnostics_on() {
        discovered.counters.noise.report();
    }
    flush_rebuilt_noise_to_totals(discovered);
    // The concise report already names refused providers with the
    // `--module` remedy; the per-module repeats are diagnostics.
    if crate::run::capture_diagnostics_on() {
        for refused in &discovered.plan.modules_skipped {
            eprintln!(
                "{}",
                format_module_refusal(&refused.subject, &refused.reason)
            );
        }
    }
    // Default verbosity still names whole capacity refusals once,
    // aggregated by merge-time kind (never by wording).
    {
        let refused: Vec<&str> = discovered
            .plan
            .refused_modules_typed()
            .filter(|(_, _, kind)| matches!(kind, plan::RefusalKind::CapacityWhole))
            .map(|(_, skipped, _)| skipped.subject.as_str())
            .collect();
        if let Some(line) = format_capacity_refusal_summary(&refused) {
            eprintln!("{line}");
        }
    }
    // A host-sized ceiling says so once, in one plain line; an unchanged
    // ceiling stays silent.
    if let Some(sizing) = discovered.slot_sizing.as_ref()
        && let Some(line) = format_slot_sizing_summary(sizing)
    {
        eprintln!("{line}");
    }
    discovered.counters.report(&discovered.plan);
    Ok(())
}
