//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

#[path = "dashboard_run/finish_output.rs"]
mod finish_output;
pub(crate) use finish_output::*;
#[path = "dashboard_run/stream_views.rs"]
mod stream_views;
pub(crate) use stream_views::*;
#[path = "dashboard_run/interactive.rs"]
mod interactive;
pub(in crate::inventory) use interactive::*;
#[path = "dashboard_run/report_json.rs"]
mod report_json;
pub(crate) use report_json::*;
#[path = "dashboard_run/report_render.rs"]
mod report_render;
pub(crate) use report_render::*;

#[allow(clippy::too_many_arguments)]
pub fn run(
    scope: impl Into<crate::cli::ScopeArg>,
    modules: &[PathBuf],
    excludes: &[PathBuf],
    manifests: &[PathBuf],
    prearm_modules: &[PathBuf],
    forwarding_modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    max_endpoints: Option<u64>,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    diagnostics: Option<&Path>,
    diagnostics_pid: Option<u32>,
    identity_backend: crate::cli::IdentityBackendSelection,
    identity_backend_explicit: bool,
    caller_metadata: crate::cli::CallerMetadataMode,
    key_operations: bool,
    // `--key-sizes`: opt-in length capture and size inference beside
    // `--key-operations` (spec §10.5). Programmatic callers face the
    // same refusals as the CLI (below); the run records it on the
    // coordinator.
    key_sizes: bool,
    // `--provider-info`: opt-in provider, token and mechanism info
    // capture (spec §17). Programmatic callers face the same
    // refusals as the CLI (below); the run records it on the
    // coordinator.
    provider_info: bool,
    quiet: bool,
) -> Result<i32> {
    if !manifests.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--manifest requires --capture auto or native");
    }
    if !prearm_modules.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--prearm-module requires --capture auto or native");
    }
    // The opt-in gate before any load: a scan pairing refuses by
    // name (mirroring the parse refusal for programmatic callers).
    // A build without the journal object does NOT refuse here
    // (F-08): `start_semantic_lane` owns that refusal, naming the
    // finite build reason as a key-operations gap while broad S1
    // inventory continues. Never silently ignored.
    if key_operations && capture == CaptureMode::Scan {
        anyhow::bail!("--key-operations requires --capture auto or native");
    }
    // The opt-in gates before any load, mirroring the parse refusals
    // for programmatic callers (spec §10.5).
    if key_sizes && cfg!(feature = "stub-object-attributes") {
        anyhow::bail!("--key-sizes requires key-size capture (this build was made without it)");
    }
    if key_sizes && !key_operations {
        anyhow::bail!("--key-sizes requires --key-operations");
    }
    if provider_info && cfg!(feature = "stub-object-attributes") {
        anyhow::bail!(
            "--provider-info requires provider-info capture (this build was made without it)"
        );
    }
    if provider_info && capture == CaptureMode::Scan {
        anyhow::bail!("--provider-info requires --capture auto or native");
    }
    let scope: crate::cli::ScopeArg = scope.into();
    if identity_backend_explicit && !matches!(scope, crate::cli::ScopeArg::System) {
        anyhow::bail!(
            "--identity-backend cannot be used outside system inventory (use inventory --system)"
        );
    }
    // A named pid with no live process fails here with the one operator
    // line, before budgets, sinks, or scans: there is nothing to observe.
    // The inner run fns keep their own flows for unit-test seams.
    if let crate::cli::ScopeArg::Pid(pid) = &scope
        && crate::process::generation_gone(*pid)
    {
        return Err(crate::process::MissingNamedProcess { pid: *pid }.into());
    }
    let endpoint_budget = inventory_endpoint_budget(max_endpoints).map_err(anyhow::Error::msg)?;
    // Past the usage refusals: arm display shaping for the whole run.
    let _quiet = QuietGuard::arm(quiet);
    let stdout_tty = crate::inventory_dashboard::fd_is_tty(1);
    // SIGINT/SIGTERM/SIGHUP end the loop, classic or dashboard, through
    // its stop path (the final sinks are still written).
    let stop = StopFlag::install()?;
    let signals = || stop.signal_count();
    let mut stdout = FdStdout::new(1, &signals);
    let identity = matches!(scope, crate::cli::ScopeArg::System).then_some(identity_backend);
    run_with_terminal_budget(
        scope,
        modules,
        excludes,
        manifests,
        prearm_modules,
        forwarding_modules,
        hooks,
        json,
        max_scan_pids,
        max_gaps,
        endpoint_budget,
        duration,
        out,
        dashboard,
        event_log,
        event_rotate_bytes,
        event_max_files,
        event_interval,
        capture,
        attach_backend,
        identity,
        caller_metadata == crate::cli::CallerMetadataMode::Cgroup,
        &|| stop.stopped(),
        &|| stop.note_outputs_attempted(),
        stdout_tty,
        &mut stdout,
        &DashboardIo::stdio(),
        DiagnosticRequest {
            path: diagnostics,
            pid_filter: diagnostics_pid,
            second_signal: &|| stop.signal_count() >= 2,
        },
        Some(stop.signal_source()),
        &crate::attach::require_multi_capable_host,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
        key_operations,
        key_sizes,
        provider_info,
        #[cfg(test)]
        None,
    )
}
