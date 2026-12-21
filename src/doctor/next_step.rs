//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

use super::*;

/// The summary with the typed host verdict: the Next step for the
/// uprobe-multi row comes from the typed probe refusal, never from
/// re-parsing the rendered row text. Without a typed verdict (callers
/// with synthetic checks) no kernel-age claim is made.
pub(super) fn summary_with_host(
    checks: &[Check],
    extra_strict: bool,
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let mut out = format!("Doctor: {}.\n", doctor_conclusion(checks, extra_strict));
    let _ = writeln!(out, "{}", binary_line());
    let _ = writeln!(out, "{}", capability_tier_line(capability_tier(checks)));
    let target = lane_assessment(checks, "target readability");
    let scope = scope_assessment(checks);
    let _ = writeln!(out, "Target: {target}.\nScope: {scope}.");
    out.push_str(&next_line(checks, extra_strict, host));
    out
}

/// The summary's headline conclusion, shared by every render so all
/// verbosity levels agree on the verdict.
pub(super) fn doctor_conclusion(checks: &[Check], extra_strict: bool) -> &'static str {
    let assessed = checks.iter().any(|check| {
        is_requested_lane(&check.name) && !matches!(check.status, Status::NotApplicable(_))
    });
    if extra_strict && verdict_extra_strict(checks) != 0 {
        "extra-strict qualification refused"
    } else if !assessed {
        "no requested lanes assessed"
    } else if extra_strict {
        "extra-strict qualification passed"
    } else if verdict(checks) == 0 {
        "requested-lane checks passed"
    } else {
        "requested lane unavailable"
    }
}

/// One lane's assessed state for the summary: available, unavailable, or
/// unassessed when nobody requested it.
pub(super) fn lane_assessment(checks: &[Check], name: &str) -> &'static str {
    match checks
        .iter()
        .find(|check| check.name == name)
        .map(|check| &check.status)
    {
        Some(Status::Ok(_)) => "available",
        Some(Status::Warn(_) | Status::Fail(_)) => "unavailable",
        Some(Status::NotApplicable(_)) | None => "unassessed",
    }
}

/// The assessed scope state for the summary: a PID-namespace refusal or
/// an unreadable cgroup path reads unavailable, otherwise the scope
/// preflight's own state.
pub(super) fn scope_assessment(checks: &[Check]) -> &'static str {
    if checks
        .iter()
        .any(|check| is_pid_namespace_row(&check.name) && matches!(check.status, Status::Fail(_)))
    {
        "unavailable"
    } else {
        match lane_assessment(checks, "cgroup path") {
            "unavailable" => "unavailable",
            _ => lane_assessment(checks, "scope preflight"),
        }
    }
}

/// The summary's `Next:` line, shared by the full and concise renders so
/// both point at the same step.
pub(super) fn next_line(
    checks: &[Check],
    extra_strict: bool,
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let problem = if extra_strict {
        extra_strict_violations(checks).first().copied()
    } else {
        checks
            .iter()
            .find(|check| is_requested_lane(&check.name) && matches!(check.status, Status::Fail(_)))
            .or_else(|| {
                checks
                    .iter()
                    .find(|check| matches!(check.status, Status::Warn(_)) && !is_build_limit(check))
            })
    };
    let scope = scope_assessment(checks);
    let privileged = process_is_privileged();
    // Render stays pure: the lacking set is read back from the recipe
    // row the probe already rendered, never from a fresh CapEff read.
    let caps_lacking = checks
        .iter()
        .any(|check| check.name == MINIMAL_SETCAP_ROW && matches!(check.status, Status::Warn(_)));
    let pid_scope_unavailable = checks.iter().any(|check| {
        is_pid_namespace_row(&check.name)
            && matches!(check.status, Status::Warn(_) | Status::Fail(_))
    });
    // A proven userns cause wins over every per-row step, in both modes:
    // no grant, sudo, or kernel upgrade inside that namespace can fix
    // the failures below, so naming any of them would mislead.
    let next = if userns_cause_proven(checks) {
        crate::userns::NEXT_STEP.to_string()
    } else {
        match problem {
        Some(check) if matches!(check.status, Status::Fail(_)) || extra_strict => {
            next_step_with_host(check, host, privileged, caps_lacking)
        }
        // No requested lane failed: point at the capture to run next,
        // not at the warning rows below. A nested observer cannot use
        // PID scope, so it gets the cgroup capture instead of --pid.
        Some(_) if pid_scope_unavailable => NESTED_ACTIONABLE_NEXT.into(),
        Some(_) => ACTIONABLE_NEXT.into(),
        None if scope == "unassessed" =>
            "choose --pid <PID> or --cgroup <PATH> to assess a target scope".into(),
        None => "choose a capture mode with p11scope profile --help; these checks do not prove provider activity".into(),
        }
    };
    format!("Next: {}.\n", crate::render::escape_controls(&next))
}

/// The Next step when every requested lane passed: the capture to
/// run. No `sudo`: the lanes passed, so this process's grant already
/// captures; a deprived operator never sees this line.
pub(super) const ACTIONABLE_NEXT: &str =
    "p11scope profile --pid <PID> (or doctor --pid <PID> to check a target)";

/// The Next step when every requested lane passed but PID scope is
/// unavailable (a nested observer): the same capture via --cgroup,
/// which does not depend on PID numbering. The verdict line above
/// already names the unavailable scope.
pub(super) const NESTED_ACTIONABLE_NEXT: &str =
    "p11scope profile --cgroup <PATH> (or doctor --cgroup <PATH> to check a target)";

/// Whether this process runs as uid 0. Only used to pick operator
/// guidance, never to prove capability.
pub(super) fn process_is_privileged() -> bool {
    // SAFETY: geteuid takes no arguments and always succeeds.
    (unsafe { libc::geteuid() }) == 0
}

/// The Next step with the typed host verdict. Only a probe refusal that
/// proves the kernel itself lacks Multi names a Multi host; every other
/// Multi refusal falls through to the generic guidance below, and the
/// loads that ran ahead of it keep their own rows.
pub(super) fn next_step_with_host(
    check: &Check,
    host: Option<crate::attach::MultiHostVerdict>,
    privileged: bool,
    caps_lacking: bool,
) -> String {
    if check.name == UPROBE_MULTI_ROW
        && matches!(host, Some(Err(refusal)) if refusal.is_premulti_kernel())
    {
        return "use a host with uprobe-multi (normally Linux 6.6+) for live capture; \
                p11scope inspect --pid <PID> works here without live capture"
            .into();
    }
    next_step_for(check, privileged, caps_lacking)
}

pub(super) fn next_step_for(check: &Check, privileged: bool, caps_lacking: bool) -> String {
    let detail = status_detail(&check.status);
    // These suffixes come from the existing independent EPERM classifier.
    // Seccomp mode or CapEff alone must never select a causal recommendation.
    if detail.ends_with("(origin: controlled seccomp denial)") {
        return "review the specific denied operation in the launcher seccomp policy".into();
    }
    if detail.ends_with("(origin: missing required capability)") {
        return "review the required capabilities for the failed operation".into();
    }
    // A permission-shaped denial while the recipe row warns names the
    // grant, never root: the row carries the exact command.
    if caps_lacking
        && ["EPERM", "EACCES", "permitted", "denied"]
            .iter()
            .any(|cause| detail.contains(cause))
    {
        return "grant the minimal capability set (see 'minimal setcap') and retry".into();
    }
    if is_process_access_row(&check.name) && matches!(check.status, Status::Fail(_)) {
        return crate::process_access::FIX.into();
    }
    if is_pid_namespace_row(&check.name) {
        return "use an observer in the initial PID namespace with a matching /proc view".into();
    }
    if is_cgroup_row(&check.name) || check.name == "cgroup version" {
        return "choose a cgroup v2 directory with cgroup.procs and check access to it".into();
    }
    if is_target_row(&check.name) || is_scan_row(&check.name) {
        if detail == "generation unavailable" {
            return "verify the target is live and readable, then rerun p11scope doctor --pid <PID>".into();
        }
        if ["generation changed", "ESRCH", "ENOENT"]
            .iter()
            .any(|cause| detail.contains(cause))
        {
            return "select a live target and rerun p11scope doctor --pid <PID>".into();
        }
        return "check access to the target's maps, memory, root and provider files; rerun p11scope doctor --pid <PID>".into();
    }
    if detail.contains("EPERM") || detail.contains("Operation not permitted") {
        if privileged {
            return "denial cause is unclassified; inspect the failed operation and launcher policy before changing privileges".into();
        }
        return "run as root: sudo p11scope doctor".into();
    }
    if is_capture_row(&check.name)
        && ["unsupported", "not supported", "ENOSYS", "EOPNOTSUPP"]
            .iter()
            .any(|cause| detail.contains(cause))
    {
        return "use a host with the required BPF/uprobe support; check the failed feature below"
            .into();
    }
    if detail.contains("verifier:") {
        return "review the verifier diagnostic and use a build supported by this kernel".into();
    }
    format!(
        "review {} in the checks below before retrying qualification or capture",
        check.name
    )
}
