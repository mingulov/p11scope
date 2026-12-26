//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/setup.rs

use super::*;

/// Opens the native usage lane `mode` asks for. `native` that cannot start
/// is an error naming why; `auto` falls back to the scan lane with the gap
/// `native usage feed unavailable` (plan ruling D1). The interactive
/// dashboard services the lane through the same loop as the classic path
/// (C5.3). In a foreign PID namespace `--system` runs native (cookies bind
/// callers, never PID numbers) but no watch is ever claimed (ruling D1:
/// the run stays lossy).
pub(in crate::inventory) fn open_native_lane(
    mode: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    scope: impl Into<Scope>,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
) -> Result<Option<NativeLane<FacadeLane>>> {
    // The run's `--provider-info` request was recorded on the
    // coordinator before this open: the lane loads (and opens)
    // the INFO programs and ring only when it is set.
    let provider_info = coordinator.provider_info_requested();
    open_native_lane_with(
        mode,
        attach_backend,
        scope,
        coordinator,
        |scope, budget, backend| {
            #[cfg(test)]
            if let Some(prepare) = native_preparation_test::take() {
                return prepare(scope, budget, backend, provider_info);
            }
            FacadeLane::prepare(scope, budget, backend, provider_info)
        },
    )
}

/// Whether a grant is what is missing for live capture: `CAP_SYS_ADMIN`
/// counts, and unknown rights are no evidence of a missing one.
pub(in crate::inventory) fn lacks_live_set(rights: &crate::caps::Rights) -> bool {
    rights
        .missing(&crate::caps::MINIMAL_LIVE.map(|cap| cap.bit))
        .is_some_and(|missing| !missing.is_empty())
}

/// The auto-PID scan-fallback gap reason, pure over typed facts. The
/// grant advice rides only when a `Denied` refusal meets capabilities
/// actually missing outside a proven child user namespace: in one, no
/// grant inside it counts for BPF, and the summary already names the
/// host remedy (the refusal line embeds the stable userns code, so the
/// JSON `reason` carries it).
pub(in crate::inventory) fn pid_fallback_gap_reason(
    denied: bool,
    lacking: bool,
    init_user_ns: Option<bool>,
    summary: &str,
) -> String {
    // A host summary opens with its own verdict; only other text needs one.
    let stands_alone = [
        "live capture refused: ",
        "live capture did not start: ",
        "live capture unavailable: ",
    ]
    .iter()
    .any(|verdict| summary.starts_with(verdict));
    let refusal = if stands_alone {
        summary.trim_end_matches('.').to_string()
    } else {
        format!("live capture refused ({summary})")
    };
    if denied && lacking && init_user_ns != Some(false) {
        format!(
            "{refusal}; grant the minimal capability set for full capture (see 'p11scope doctor')"
        )
    } else {
        refusal
    }
}

/// Shed the transient startup grant once attach completes, mirroring
/// `Session::drop_post_setup_capabilities`: a multi lane drops
/// `CAP_SYS_ADMIN` (no `perf_event_open` remains past attach), a singles
/// lane keeps it for dynamic perf re-attach. The native lane has no
/// perf-dynamic case (a PID scope with an unproven pid filter falls back
/// to singles before this point), so multi alone decides. The sets come
/// from `capget`, never `/proc`. Sets already at keep skip the drop, like
/// the session shed. Fail-closed like the startup drop.
///
/// Private, with one caller: removing that call fails the strict lint.
fn shed_after_attach(multi: bool) -> Result<()> {
    if !multi {
        return Ok(());
    }
    let sets = crate::caps::read_sets_via_capget()
        .map_err(|error| anyhow::anyhow!("post-setup capability drop: {error}"))?;
    // Inventory lanes are never owned `run` sessions.
    let keep = crate::caps::post_setup_keep(multi, true, false, sets.effective);
    if crate::caps::post_setup_shed_needed(keep, sets) {
        crate::caps::drop_to_keep(keep)
            .map_err(|error| anyhow::anyhow!("post-setup capability drop: {error}"))?;
    }
    Ok(())
}

/// The preparation boundary permits testing its actual arguments and startup
/// refusal without loading BPF. An active lane's later refusals stay native.
pub(in crate::inventory) fn open_native_lane_with(
    mode: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    scope: impl Into<Scope>,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    prepare: impl FnOnce(
        crate::attach::capture::CaptureScope,
        InventoryBudget,
        crate::attach::BackendSelection,
    ) -> Result<FacadeLane>,
) -> Result<Option<NativeLane<FacadeLane>>> {
    let unavailable =
        |coordinator: &mut InventoryCoordinator<OsProcessSource>, reason: String| match mode {
            CaptureMode::Native => Err(anyhow::anyhow!(
                "--capture native: the native usage lane cannot run: {reason}"
            )),
            _ => {
                inventory_diagnostic(&format!(
                    "p11scope: native usage feed unavailable, continuing with the scan lane: {}",
                    crate::render::escape_controls(&reason)
                ));
                coordinator.note_scope_gap("native usage feed unavailable".into(), reason);
                Ok(None)
            }
        };
    if mode == CaptureMode::Scan {
        return Ok(None);
    }
    let scope = scope.into();
    let pid_scope = matches!(scope, Scope::Pid(_));
    let capture_scope = match scope {
        Scope::Pid(pid) => match PidPin::open(pid) {
            Ok(pin) => crate::attach::capture::CaptureScope::Pid(pin),
            Err(reason) => return unavailable(coordinator, reason),
        },
        Scope::System => crate::attach::capture::CaptureScope::System,
        scope @ Scope::Cgroup { .. } => crate::attach::capture::CaptureScope::cgroup(scope)?,
    };
    let capture = match prepare(
        capture_scope,
        coordinator.attach_set().budget(),
        attach_backend,
    ) {
        Ok(capture) => capture,
        Err(error)
            if error
                .downcast_ref::<crate::attach::MultiHostRefusal>()
                .is_some() =>
        {
            // An auto capture on a host without live support (old
            // kernels) falls back on every scope: counting is
            // impossible there, but the inventory still answers. The
            // gap names the host (ENOSYS may be a seccomp mask rather
            // than kernel age) and carries the short host summary
            // without the scan advice the fatal refusal prints: this
            // run already continued on the scan lane.
            if mode == CaptureMode::Auto
                && let Some(summary) = error
                    .downcast_ref::<crate::attach::MultiHostRefusal>()
                    .filter(|refusal| refusal.scan_fallback_eligible())
                    .map(crate::attach::MultiHostRefusal::unsupported_host_summary)
            {
                let reason = format!("call counts unavailable on this host: {summary}");
                return unavailable(coordinator, reason);
            }
            // A host-wide BPF refusal stays fatal, except that an auto PID
            // capture without root falls back to the scan lane with a named
            // gap (never-stop): the scan still answers which providers the
            // process maps, and the gap names the missing live capture.
            if mode == CaptureMode::Auto && pid_scope {
                let summary = crate::attach::summarize_native_preparation_error(&error);
                // The grant advice is gated on the typed cause, the live
                // mask, and the live user namespace (below): only a
                // `Denied` refusal with capabilities actually missing can
                // the setcap grant fix. An old kernel, a verifier-shaped
                // refusal, a denial with the set complete (lockdown/LSM),
                // or any refusal in a proven child user namespace (no
                // grant inside it counts for BPF) points at doctor — or
                // the host remedy — through the summary itself.
                let denied = error
                    .downcast_ref::<crate::attach::MultiHostRefusal>()
                    .is_some_and(crate::attach::MultiHostRefusal::needs_privilege_hint);
                let rights = crate::caps::Rights::current();
                let lacking = lacks_live_set(&rights);
                let reason =
                    pid_fallback_gap_reason(denied, lacking, rights.init_user_ns, &summary);
                return unavailable(coordinator, reason);
            }
            return Err(error);
        }
        Err(error) => {
            return unavailable(
                coordinator,
                crate::attach::summarize_native_preparation_error(&error),
            );
        }
    };
    let backend = crate::inventory_capture::CaptureLane::<PidPin>::backend(&capture);
    let numbering = crate::pidns::numbering();
    let lossy = (!numbering.agrees()).then(|| {
        format!(
            "observer PID namespace {}, /proc numbering {}: native witnesses bind callers \
             through pidfd cookies, but a caller's absence of use cannot be proven \
             (pid_namespace)",
            numbering.observer.label(),
            numbering.proc_view.label()
        )
    });
    match NativeLane::start(capture, coordinator, LaneWindows::PROVISIONAL, lossy) {
        Ok(lane) => {
            shed_after_attach(backend.backend == crate::attach::AttachBackend::Multi)?;
            inventory_diagnostic(&lane_active_line(&backend));
            Ok(Some(lane))
        }
        Err((mut capture, reason)) => {
            crate::inventory_capture::retire_refused(&mut capture, Duration::from_secs(2));
            drop(capture);
            unavailable(coordinator, reason)
        }
    }
}

/// The stderr line a native lane starts with: its attach mechanism and,
/// under `auto`, why it fell back to per-offset links.
pub(in crate::inventory) fn lane_active_line(
    backend: &crate::inventory_capture::LaneBackend,
) -> String {
    let fallback = backend.fallback.as_deref().map_or(String::new(), |reason| {
        format!(
            "; uprobe-multi fallback: {}",
            crate::render::escape_controls(reason)
        )
    });
    format!(
        "p11scope: native usage lane active (Inventory capture activated, {} links, \
         --attach-backend {}{fallback})",
        backend.mechanism(),
        backend.selection_label()
    )
}

/// The stage-timings suffix for a lifecycle-ring high-water: bytes and
/// share of this build's ring. Timings output only, never schema.
pub(in crate::inventory) fn lifecycle_high_water_suffix(high_water_bytes: u64) -> String {
    let ring = u64::from(crate::attach::EXPECTED_INVENTORY_DISCOVERY_BYTES);
    let percent = high_water_bytes.saturating_mul(100) / ring.max(1);
    format!("; lifecycle ring high-water: {high_water_bytes} B ({percent}% of {ring} B)")
}

/// The stderr line a native run ends with: what it attached, how its
/// retirement ended, and its settlement (plus, under stage timings, the
/// run's lifecycle-ring high-water).
/// The INFO teardown clause for a closed retirement: nothing when
/// the scrub proved an empty stash, else the unproven flag and the
/// concrete cause beside the detach counts (spec §17.4).
pub(in crate::inventory) fn info_teardown_suffix(
    cleanup: &crate::attach::capture::CleanupSummary,
) -> String {
    let mut suffix = String::new();
    if cleanup.info_teardown_unproven {
        suffix.push_str("; info teardown unproven");
    }
    if let Some(error) = &cleanup.info_scrub_error {
        suffix.push_str(if cleanup.info_teardown_unproven {
            ": "
        } else {
            "; info scrub error: "
        });
        suffix.push_str(&crate::render::escape_controls(error));
    }
    suffix
}

/// Told only when the difference is one a reader would notice: the calls were
/// counted until the requested end, the probes took longer to remove.
pub(in crate::inventory) fn counting_end_line(summary: &LaneSummary) -> Option<String> {
    (summary.removal > Duration::from_secs(1)).then(|| {
        format!(
            "p11scope: calls were counted until {:.1} s before this point; the time since then \
             went into removing the probes",
            summary.removal.as_secs_f64()
        )
    })
}

pub(in crate::inventory) fn stop_line(summary: &LaneSummary) -> String {
    let retirement = match &summary.retirement {
        crate::inventory_capture::Retirement::Closed(cleanup) => format!(
            "retirement closed ({} of {} links closed{}{})",
            cleanup.closed,
            cleanup.attempted,
            if cleanup.failures.is_empty() {
                String::new()
            } else {
                format!(", {} close failures", cleanup.failures.len())
            },
            info_teardown_suffix(cleanup),
        ),
        crate::inventory_capture::Retirement::Unsettled(reason) => format!(
            "retirement unsettled: {}",
            crate::render::escape_controls(reason)
        ),
    };
    let mut line = format!(
        "p11scope: native capture stopped after {} pass{}: {} endpoints attached ({} links), \
         {} failed; {retirement}; settlement {}",
        summary.passes,
        if summary.passes == 1 { "" } else { "es" },
        summary.attached,
        summary.backend.mechanism(),
        summary.failed,
        crate::inventory_capture::SETTLEMENT,
    );
    if crate::inspect_system::stage_timings_requested()
        && let Some(high_water) = summary.lifecycle_high_water_bytes
    {
        line.push_str(&lifecycle_high_water_suffix(high_water));
    }
    line
}
