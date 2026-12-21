//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

/// The native lane's attach backend and how it was chosen (disclosed in
/// every native document, like the classic `evidence.attach_mechanisms`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaneBackend {
    pub selection: BackendSelection,
    pub backend: AttachBackend,
    /// Why `auto` runs Singles: the functional probe (or, under PID
    /// scope, the pid-filter probe) or the Multi preparation failed.
    pub fallback: Option<String>,
    /// How the kernel keeps other processes out of a PID-scoped capture.
    pub scope_filter: ScopeFilter,
}

/// What restricts the entry probes to the scope, besides `scope_auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeFilter {
    /// System scope: every process is in scope.
    None,
    /// PID scope, Singles: each perf event is bound to the target's task
    /// (`OneProcess`), plus the in-BPF PID_FILTER guard.
    PerfTaskAndBpf,
    /// PID scope, Multi: each group names the target (the proven kernel
    /// uprobe-multi pid filter), plus the in-BPF PID_FILTER guard.
    KernelPidAndBpf,
    /// Cgroup scope: all-process links plus the frozen retained-root filter.
    BpfCgroup,
}

impl ScopeFilter {
    pub(crate) fn label(self) -> Option<&'static str> {
        match self {
            ScopeFilter::None => None,
            ScopeFilter::PerfTaskAndBpf => Some("perf-task+bpf"),
            ScopeFilter::KernelPidAndBpf => Some("kernel-pid+bpf"),
            ScopeFilter::BpfCgroup => Some("bpf-cgroup"),
        }
    }
}

impl LaneBackend {
    /// The mechanism label, as the classic `attach_mechanisms` spells it.
    pub(crate) fn mechanism(&self) -> &'static str {
        match self.backend {
            AttachBackend::Multi => "uprobe-multi",
            AttachBackend::Singles => "per-offset",
        }
    }

    pub(crate) fn selection_label(&self) -> &'static str {
        match self.selection {
            BackendSelection::Auto => "auto",
            BackendSelection::Multi => "multi",
            BackendSelection::Singles => "singles",
        }
    }

    /// A forced Singles capture (the scripted lanes' default).
    pub(crate) fn singles() -> Self {
        Self {
            selection: BackendSelection::Singles,
            backend: AttachBackend::Singles,
            fallback: None,
            scope_filter: ScopeFilter::None,
        }
    }
}

/// After required host admission, picks the scoped backend and prepares it
/// before capture object loads (session granularity, the classic rule).
/// This selector alone grants no host proof. `probe` links a uprobe-multi
/// probe once (the capability check: no kernel-version policy); `prepare`
/// builds the capture on one backend.
///
/// - `singles`: Singles, never probed.
/// - `multi`: Multi, or the probe's refusal as an error (never a fallback).
/// - `auto`: Multi when the probe links, else Singles with the probe's
///   reason; a failed Multi preparation is retried once on Singles with
///   its reason.
pub(crate) fn prepare_on_backend<T>(
    selection: BackendSelection,
    probe: impl FnOnce() -> std::result::Result<(), String>,
    mut prepare: impl FnMut(AttachBackend) -> Result<T>,
) -> Result<(T, LaneBackend)> {
    let chosen = |backend, fallback| LaneBackend {
        selection,
        backend,
        fallback,
        scope_filter: ScopeFilter::None,
    };
    match selection {
        BackendSelection::Singles => Ok((
            prepare(AttachBackend::Singles)?,
            chosen(AttachBackend::Singles, None),
        )),
        BackendSelection::Multi => {
            probe().map_err(|reason| {
                anyhow!("--attach-backend multi: uprobe-multi is unavailable: {reason}")
            })?;
            Ok((
                prepare(AttachBackend::Multi)?,
                chosen(AttachBackend::Multi, None),
            ))
        }
        BackendSelection::Auto => {
            let reason = match probe() {
                Err(reason) => format!("the uprobe-multi functional probe failed: {reason}"),
                Ok(()) => match prepare(AttachBackend::Multi) {
                    Ok(capture) => return Ok((capture, chosen(AttachBackend::Multi, None))),
                    Err(error)
                        if error
                            .downcast_ref::<crate::attach::MultiHostRefusal>()
                            .is_some() =>
                    {
                        return Err(error);
                    }
                    Err(error) => format!("the uprobe-multi preparation failed: {error:#}"),
                },
            };
            let capture = prepare(AttachBackend::Singles)
                .map_err(|error| error.context(format!("after Multi fallback ({reason})")))?;
            Ok((capture, chosen(AttachBackend::Singles, Some(reason))))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MultiScopeProbe {
    General,
    PidFilter,
}

/// The facade's backend selection with its retained scope carried through
/// every attempt. Cgroup uses the general probe and never becomes System on
/// retry; only PID links need the functional kernel PID-filter probe.
pub(super) fn prepare_scoped_on_backend<T>(
    host: crate::attach::MultiHostVerdict,
    selection: BackendSelection,
    scope: &CaptureScope,
    mut probe: impl FnMut(MultiScopeProbe) -> std::result::Result<(), String>,
    mut prepare: impl FnMut(CaptureScope, AttachBackend) -> Result<T>,
) -> Result<(T, LaneBackend)> {
    let _host = host?;
    let coverage = scope.scope_coverage();
    let probe_kind = match coverage {
        CaptureScopeCoverage::Pid(_) => MultiScopeProbe::PidFilter,
        CaptureScopeCoverage::System | CaptureScopeCoverage::Cgroup => MultiScopeProbe::General,
    };
    let (capture, mut backend) = prepare_on_backend(
        selection,
        || probe(probe_kind),
        |backend| prepare(scope.clone_for_prepare()?, backend),
    )?;
    backend.scope_filter = match (coverage, backend.backend) {
        (CaptureScopeCoverage::System, _) => ScopeFilter::None,
        (CaptureScopeCoverage::Cgroup, _) => ScopeFilter::BpfCgroup,
        (CaptureScopeCoverage::Pid(_), AttachBackend::Multi) => ScopeFilter::KernelPidAndBpf,
        (CaptureScopeCoverage::Pid(_), AttachBackend::Singles) => ScopeFilter::PerfTaskAndBpf,
    };
    Ok((capture, backend))
}
