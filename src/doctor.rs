//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `p11scope doctor`: host and target capability probes with a verdict (spec §4.6).
//! Tells an operator *before* a capture attempt which lanes this host and this
//! target support, and what to change when one does not. `probe` runs the real
//! checks (I/O, temporary BPF loads and attaches); `render` and `verdict` are pure
//! functions over the resulting rows, so the table layout and exit-code logic
//! are both testable without any of the probes running.
//!
//! No BPF program stays loaded after `doctor` returns: `bpf_checks` owns the
//! probe handles are locally owned and drop before `probe` returns.

use anyhow::{Context as _, Result};
use aya::programs::ProgramError;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

mod bpf_checks;
mod capability_checks;
mod counter_footer;
mod eperm;
mod error_text;
mod host_checks;
mod live_discovery;
mod next_step;
mod report_text;
mod summary;
mod target_checks;
#[cfg(test)]
use crate::caps::in_container;
use crate::caps::{
    CAP_BPF_BIT, CAP_CHECKPOINT_RESTORE_BIT, CAP_DAC_READ_SEARCH_BIT, CAP_PERFMON_BIT,
    CAP_SYS_ADMIN_BIT, CAP_SYS_PTRACE_BIT, CONTAINER_FLAGS, with_admin_cover,
};
use bpf_checks::{
    INVENTORY_PREFLIGHT_ROW, JOURNAL_PAIR_ROW, JOURNAL_UNAVAILABLE_IN_BUILD,
    UPROBE_ATTACH_SELF_ROW, UPROBE_MULTI_ROW, attach_preflight_checks, bpf_checks,
    capture_loads_assessed, journal_pair_check, loader_facts, premulti_bpf_checks,
    premulti_preflight_checks,
};
#[cfg(test)]
use bpf_checks::{
    bpf_checks_with, bpf_checks_with_seccomp, uprobe_multi_check, uretprobe_seccomp_check,
};
use capability_checks::{
    BUILD_LIMIT_NOT_IN_BUILD, EFFECTIVE_CAPS_ROW, FILE_LEARNING_NEEDS_ADMIN, FILE_LEARNING_ROW,
    MINIMAL_SETCAP_ROW, OBJECT_CAPTURE_P0, capabilities_check, file_learning_check,
    object_capture_check, process_access_check, setcap_check,
};
#[cfg(test)]
use capability_checks::{
    capabilities_status, container_flags_status, file_learning_status, recipe_status, setcap_status,
};
use counter_footer::counter_modes_for_host;
#[cfg(test)]
pub(crate) use counter_footer::{counter_modes_footer, counter_modes_footer_with_preflight};
#[cfg(test)]
use eperm::bounded_verifier_diagnostic;
use eperm::bounded_verifier_diagnostic_with_budget;
pub use eperm::{EpermEvidence, EpermOrigin, classify_eperm_origin};
use error_text::{decode_caps, format_preflight_error, read_cap_eff};
#[cfg(test)]
use error_text::{format_operation_error, format_operation_error_with};
#[cfg(test)]
use host_checks::paranoid_in_child_user_ns;
#[cfg(test)]
pub(crate) use host_checks::parse_major_minor;
#[cfg(test)]
use host_checks::{PID_NAMESPACE_ROW, USER_NAMESPACE_ROW, paranoid_status, sysctl_status};
use host_checks::{
    SysctlLift, btf_check, is_pid_namespace_row, is_userns_row, kernel_release_check,
    lockdown_check, not_applicable, paranoid_check, pid_namespace_check, sysctl_check,
    user_namespace_check, userns_cause_proven,
};
pub(crate) use live_discovery::self_probe_anchor;
pub use live_discovery::target_readability_proven;
#[cfg(test)]
use live_discovery::{libc_path_in_maps, loader_sample_at, static_probe_anchor};
use live_discovery::{live_discovery_checks, loader_facts_from, loader_sample_exes};
#[cfg(test)]
use next_step::{ACTIONABLE_NEXT, next_step_for, next_step_with_host, process_is_privileged};
use next_step::{doctor_conclusion, next_line, summary_with_host};
pub use report_text::{
    extra_strict_violations, render, render_concise, render_extra_strict, render_quiet, verdict,
    verdict_extra_strict,
};
use report_text::{
    is_build_limit, render_concise_with_host, render_extra_strict_with_host, render_with_host,
};
pub use summary::summary;
#[cfg(test)]
use summary::verdict_inventory_reason;
use summary::{
    binary_line, capability_tier, capability_tier_line, is_process_access_row, is_requested_lane,
    verdict_line, verdict_line_concise,
};
#[cfg(test)]
use target_checks::assess_target_readability;
use target_checks::{
    cgroup_check, cgroup_version_check_at, proc_maps_check, proc_mem_check,
    target_readability_check,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Ok(String),
    Warn(String),
    Fail(String),
    NotApplicable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub status: Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapabilityTier {
    T0,
    T1,
    T2,
    T3,
    T4,
}

impl CapabilityTier {
    fn label(self) -> &'static str {
        match self {
            Self::T0 => "T0 offline",
            Self::T1 => "T1 host attach",
            Self::T2 => "T2 target readable",
            Self::T3 => "T3 lifecycle",
            Self::T4 => "T4 current full",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CapabilityTierInput {
    host_attach: bool,
    target_readable: Option<bool>,
    lifecycle: bool,
    scope: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CapabilityTierResult {
    tier: CapabilityTier,
    target_assessed: bool,
}

fn classify_capability_tier(input: CapabilityTierInput) -> CapabilityTierResult {
    let tier = if !input.host_attach {
        CapabilityTier::T0
    } else if input.target_readable != Some(true) {
        CapabilityTier::T1
    } else if !input.lifecycle {
        CapabilityTier::T2
    } else if !input.scope {
        CapabilityTier::T3
    } else {
        CapabilityTier::T4
    };
    CapabilityTierResult {
        tier,
        target_assessed: input.target_readable.is_some(),
    }
}

/// Named diagnostic bits decoded from `CapEff` in `/proc/self/status`.
const CAP_BITS: [(u32, &str); 6] = [
    (CAP_DAC_READ_SEARCH_BIT, "CAP_DAC_READ_SEARCH"),
    (CAP_SYS_PTRACE_BIT, "CAP_SYS_PTRACE"),
    (CAP_SYS_ADMIN_BIT, "CAP_SYS_ADMIN"),
    (CAP_PERFMON_BIT, "CAP_PERFMON"),
    (CAP_BPF_BIT, "CAP_BPF"),
    (CAP_CHECKPOINT_RESTORE_BIT, "CAP_CHECKPOINT_RESTORE"),
];

/// Every probe this slice's lanes need. Pure formatting is separate (`render`,
/// `verdict`) so the table layout and exit code are testable without any of
/// these probes running.
pub fn probe(pid: Option<u32>, cgroup: Option<&Path>) -> Vec<Check> {
    probe_with_host(
        pid,
        cgroup,
        crate::attach::require_multi_capable_host(),
        DoctorProgress::for_state(false, false),
    )
}

fn probe_with_host(
    pid: Option<u32>,
    cgroup: Option<&Path>,
    host: crate::attach::MultiHostVerdict,
    progress: DoctorProgress,
) -> Vec<Check> {
    let held = |bit: u32| read_cap_eff().is_ok_and(|mask| mask & (1u64 << bit) != 0);
    let rights = crate::caps::Rights::current();
    let mut checks = vec![
        kernel_release_check(),
        btf_check(),
        lockdown_check(),
        paranoid_check(held(CAP_SYS_ADMIN_BIT), host.is_ok(), rights.init_user_ns),
        sysctl_check(
            "kernel.yama.ptrace_scope",
            "/proc/sys/kernel/yama/ptrace_scope",
            1,
            "same-uid non-descendants need CAP_SYS_PTRACE",
            // Yama 1 and 2 yield to CAP_SYS_PTRACE; 3 forbids attach to all.
            Some(SysctlLift {
                capability: "CAP_SYS_PTRACE",
                up_to: 2,
                held: held(CAP_SYS_PTRACE_BIT),
            }),
        ),
        capabilities_check(),
        setcap_check(),
        file_learning_check(),
        pid_namespace_check(crate::pidns::numbering(), pid.is_some()),
        user_namespace_check(crate::userns::observer()),
        object_capture_check(),
        process_access_check(),
    ];
    let loads_capture = capture_loads_assessed(host);
    progress.announce(DoctorPhase::BpfSelfProbe);
    checks.extend(if loads_capture {
        bpf_checks(host, progress)
    } else {
        premulti_bpf_checks(host)
    });
    progress.announce(DoctorPhase::AttachPreflight);
    let attach_preflight = if loads_capture {
        attach_preflight_checks(pid, cgroup, progress)
    } else {
        premulti_preflight_checks(
            pid.is_some() || cgroup.is_some(),
            journal_pair_check(crate::attach::journal_pair_preflight()),
        )
    };
    let capture_lane = !checks
        .iter()
        .chain(attach_preflight.iter())
        .any(|c| is_capture_row(&c.name) && matches!(c.status, Status::Fail(_)));
    progress.announce(DoctorPhase::Target);
    checks.extend(live_discovery_checks(pid, capture_lane));
    checks.push(match pid {
        Some(pid) => target_readability_check(pid),
        None => not_applicable("target readability", "no --pid"),
    });
    checks.push(match pid {
        Some(pid) => proc_maps_check(pid),
        None => not_applicable("/proc/<pid>/maps", "no --pid"),
    });
    checks.push(match pid {
        Some(pid) => proc_mem_check(pid),
        None => not_applicable("/proc/<pid>/mem", "no --pid"),
    });
    checks.push(cgroup_version_check_at(
        Path::new("/sys/fs/cgroup/cgroup.controllers"),
        Path::new("/proc/self/cgroup"),
    ));
    checks.push(match cgroup {
        Some(cgroup) => cgroup_check(cgroup),
        None => not_applicable("cgroup path", "no --cgroup"),
    });
    checks.extend(attach_preflight);
    checks
}

const NAME_WIDTH: usize = 34;
const STATUS_WIDTH: usize = 6;

fn status_word(status: &Status) -> &'static str {
    match status {
        Status::Ok(_) => "ok",
        Status::Warn(_) => "warn",
        Status::Fail(_) => "FAIL",
        Status::NotApplicable(_) => "n/a",
    }
}

fn status_detail(status: &Status) -> &str {
    match status {
        Status::Ok(s) | Status::Warn(s) | Status::Fail(s) | Status::NotApplicable(s) => s,
    }
}

fn is_capture_row(name: &str) -> bool {
    name == "BPF map create"
        || name == "host program preflight"
        // `inventory --system` needs the Inventory object: its load row
        // gates the exit code with the other capture rows.
        || name == INVENTORY_PREFLIGHT_ROW
        // A flavor mismatch fails the object row, and no capture lane can
        // work then, so it gates the exit code with the other capture rows.
        || name == "object-attribute capture"
        || name == UPROBE_MULTI_ROW
        || name.starts_with("uprobe attach")
}

fn is_scan_row(name: &str) -> bool {
    name.starts_with("/proc/") && name.ends_with("/mem")
}

fn is_target_row(name: &str) -> bool {
    name == "target readability"
}

fn is_cgroup_row(name: &str) -> bool {
    name == "cgroup path"
}

/// The one live-discovery lane that gates the exit code: a `run` that asked
/// for initial-set capture and cannot have it is a requested lane that is
/// unavailable (§10.1). The timing rows warn instead — a degraded timing value
/// must not make every capture lane fatal.
fn is_run_capture_row(name: &str) -> bool {
    name == "run initial-set capture"
}

/// One slow stretch of `p11scope doctor`, announced on an interactive
/// stderr so a 10 s BPF preflight does not read as a hang. Labels are
/// short fixed strings; only the phase varies, never any target detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DoctorPhase {
    Host,
    BpfSelfProbe,
    UretprobeConfinement,
    AttachPreflight,
    InventoryPreflight,
    Target,
    CounterModes,
}

impl DoctorPhase {
    fn label(self) -> &'static str {
        match self {
            Self::Host => "host checks",
            Self::BpfSelfProbe => "BPF self-probe",
            Self::UretprobeConfinement => "uretprobe confinement probe",
            Self::AttachPreflight => "attach preflight",
            Self::InventoryPreflight => "inventory preflight",
            Self::Target => "target checks",
            Self::CounterModes => "counter modes",
        }
    }
}

/// Progress announcements for the multi-second BPF preflights: one short
/// stderr line per check phase on an interactive stderr, silence anywhere
/// else (pipes, files, `--quiet`). Best-effort like every stderr note; a
/// lost line never changes the verdict, the table, or the exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DoctorProgress {
    enabled: bool,
}

impl DoctorProgress {
    /// The live decision: interactive stderr, unless `--quiet` silenced it.
    #[allow(clippy::disallowed_methods)] // Asks whether it is a terminal; writes nothing.
    pub(crate) fn for_stderr() -> Self {
        use std::io::IsTerminal as _;
        Self::for_state(
            std::io::stderr().is_terminal(),
            crate::cli::text_verbosity() == crate::cli::TextVerbosity::Quiet,
        )
    }

    /// The pure seam: enabled only on a terminal outside `--quiet`.
    pub(crate) fn for_state(stderr_is_terminal: bool, quiet: bool) -> Self {
        Self {
            enabled: stderr_is_terminal && !quiet,
        }
    }

    /// The bytes one phase announcement writes, or `None` for silence.
    pub(crate) fn phase_line(self, phase: DoctorPhase) -> Option<String> {
        self.enabled
            .then(|| format!("p11scope: doctor: {}...", phase.label()))
    }

    /// Best-effort announce through the bounded stderr sink: a full or
    /// closed descriptor drops the line, never the verdict.
    pub(crate) fn announce(self, phase: DoctorPhase) {
        if let Some(line) = self.phase_line(phase) {
            let _ = crate::sink::try_stderr_line(&line);
        }
    }
}

/// `p11scope doctor`: probes, prints the table, returns the exit code.
/// With `extra_strict`, any `Warn`/`Fail` row refuses (exit 1) and the
/// render names every violating row; otherwise the default gated verdict
/// applies. Both modes put the matching conclusion before the checks.
///
/// The table is written without `print!`: a reader that went away
/// (`p11scope doctor | head`, EPIPE) must not turn the verdict into a panic
/// (HIGH-4), so a broken pipe still exits with the verdict code.
pub fn run(pid: Option<u32>, cgroup: Option<&Path>, extra_strict: bool) -> Result<i32> {
    let progress = DoctorProgress::for_stderr();
    progress.announce(DoctorPhase::Host);
    let host = crate::attach::require_multi_capable_host();
    let checks = probe_with_host(pid, cgroup, host, progress);
    let verbosity = crate::cli::text_verbosity();
    let (mut text, code) = if extra_strict {
        (
            render_extra_strict_with_host(&checks, Some(host)),
            verdict_extra_strict(&checks),
        )
    } else {
        match verbosity {
            crate::cli::TextVerbosity::Quiet => (render_quiet(&checks), verdict(&checks)),
            crate::cli::TextVerbosity::Concise => (
                render_concise_with_host(&checks, Some(host)),
                verdict(&checks),
            ),
            crate::cli::TextVerbosity::Verbose => {
                (render_with_host(&checks, host), verdict(&checks))
            }
        }
    };
    // The preflight loads each counter object and releases it without
    // attaching; only a proven bpf_loop host can answer, and omitted
    // builds refuse at the probe sentence. Full detail only: the concise
    // and quiet renders stay short.
    if extra_strict || matches!(verbosity, crate::cli::TextVerbosity::Verbose) {
        progress.announce(DoctorPhase::CounterModes);
        text.push_str(&counter_modes_for_host(
            host,
            crate::attach::kernel_bpf_loop_probe,
            crate::attach::counter_banks::counter_object_preflight,
        ));
    }
    write_report(&mut std::io::stdout().lock(), &text)?;
    Ok(code)
}

fn write_report(out: &mut dyn std::io::Write, text: &str) -> Result<()> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error).context("writing the doctor report to stdout"),
    }
}

#[cfg(test)]
mod tests;
