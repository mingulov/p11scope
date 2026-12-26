//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

use super::*;

/// Name of the observer's PID namespace row (DR-K8S-1/2).
pub(super) const PID_NAMESPACE_ROW: &str = "PID namespace";

/// Whether `/proc` PIDs are the kernel's PIDs (DR-K8S-1/2). Outside the
/// initial PID namespace every PID-scoped capture is refused
/// (`pid-namespace-mismatch`) and cgroup/system captures stay `PARTIAL`
/// (`pid_namespace`), so this row warns, and FAILs when `--pid` was asked.
pub(super) fn pid_namespace_check(
    numbering: &crate::pidns::PidNumbering,
    pid_requested: bool,
) -> Check {
    use crate::pidns::{ObserverPidNs, ProcView};
    let status = if numbering.agrees() {
        Status::Ok("initial - /proc PIDs are the kernel's PIDs".to_string())
    } else {
        let mut why = Vec::new();
        if let ObserverPidNs::Unknown(reason) = &numbering.observer {
            why.push(reason.clone());
        }
        match &numbering.proc_view {
            ProcView::Foreign(reason) => why.push(format!("/proc numbering foreign: {reason}")),
            ProcView::Unserved(reason) => why.push(format!(
                "/proc numbering foreign, no entry for this process: {reason}"
            )),
            ProcView::Own => {}
        }
        let why = if why.is_empty() {
            String::new()
        } else {
            format!(" ({})", why.join("; "))
        };
        let detail = if matches!(numbering.proc_view, ProcView::Unserved(_)) {
            format!(
                "{}{why} - this observer cannot read its own /proc/self, so every capture \
                 except inventory --system is refused ({}; inventory --system warns \
                 and carries the pid namespace gap)",
                numbering.observer.label(),
                crate::pidns::MISMATCH_CODE,
            )
        } else {
            format!(
                "{}{why} - the kernel numbers tasks in the initial PID namespace: --pid, run and \
                 inventory --pid are refused ({}); --cgroup/--system captures stay PARTIAL \
                 (pid_namespace / proc_namespace_mismatch)",
                numbering.observer.label(),
                crate::pidns::MISMATCH_CODE,
            )
        };
        // An unserved /proc refuses every capture except inventory
        // --system, so the row fails for every scope, not only a --pid
        // one: doctor cannot know which capture the operator will run.
        if pid_requested || matches!(numbering.proc_view, ProcView::Unserved(_)) {
            Status::Fail(detail)
        } else {
            Status::Warn(detail)
        }
    };
    Check {
        name: PID_NAMESPACE_ROW.into(),
        status,
    }
}

pub(super) fn is_pid_namespace_row(name: &str) -> bool {
    name == PID_NAMESPACE_ROW
}

/// Name of the observer's user namespace row.
pub(super) const USER_NAMESPACE_ROW: &str = "user namespace";

/// Whether BPF judges this process's capabilities here (the initial user
/// namespace) or ignores them (a child namespace: a rootless container or
/// any userns without host capabilities). A proven child namespace fails:
/// every capture lane is unavailable there, and the row carries the one
/// plain cause line the concise render groups the other failures under.
/// Unknown warns without naming the cause: an unreadable link proves
/// nothing, so the capture rows below stand on their own.
pub(super) fn user_namespace_check(numbering: &crate::userns::ObserverUserNs) -> Check {
    use crate::userns::ObserverUserNs;
    let status = match numbering {
        ObserverUserNs::Initial => {
            Status::Ok("initial - capabilities held here count for BPF and uprobes".to_string())
        }
        ObserverUserNs::Nested => Status::Fail(crate::userns::CAUSE_LINE.to_string()),
        ObserverUserNs::Unknown(reason) => Status::Warn(format!(
            "unknown ({reason}) - cannot prove which user namespace this is; \
             capture rows below stand on their own"
        )),
    };
    Check {
        name: USER_NAMESPACE_ROW.into(),
        status,
    }
}

pub(super) fn is_userns_row(name: &str) -> bool {
    name == USER_NAMESPACE_ROW
}

/// Whether the checks prove the userns cause: a failed user-namespace
/// row. Pure over the rows, so render and Next stay testable without
/// reading the live namespace.
pub(super) fn userns_cause_proven(checks: &[Check]) -> bool {
    checks
        .iter()
        .any(|check| is_userns_row(&check.name) && matches!(check.status, Status::Fail(_)))
}

pub(super) fn not_applicable(name: &str, reason: &str) -> Check {
    Check {
        name: name.to_string(),
        status: Status::NotApplicable(reason.to_string()),
    }
}

#[cfg(test)]
pub(crate) fn parse_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

pub(super) fn kernel_release_check() -> Check {
    let name = "kernel release".to_string();
    let status = match std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(raw) => {
            let release = raw.trim().to_string();
            Status::Ok(format!(
                "{release} (informational; live support is capability-tested)"
            ))
        }
        Err(e) => Status::Warn(format!("/proc/sys/kernel/osrelease: {e}")),
    };
    Check { name, status }
}

pub(super) fn btf_check() -> Check {
    let path = "/sys/kernel/btf/vmlinux";
    let status = match std::fs::File::open(path) {
        Ok(_) => Status::Ok(String::new()),
        Err(e) => Status::Warn(format!("{path}: {e}")),
    };
    Check {
        name: format!("BTF {path}"),
        status,
    }
}

pub(super) fn parse_lockdown(content: &str) -> String {
    content
        .split_whitespace()
        .find(|word| word.starts_with('[') && word.ends_with(']'))
        .map(|word| word.trim_matches(|c| c == '[' || c == ']').to_string())
        .unwrap_or_else(|| content.trim().to_string())
}

pub(super) fn lockdown_check() -> Check {
    let path = "/sys/kernel/security/lockdown";
    let status = match std::fs::read_to_string(path) {
        Ok(content) => Status::Ok(parse_lockdown(&content)),
        // Absent means no lockdown LSM loaded — genuinely "none", not unknown.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Status::Ok("none".to_string()),
        Err(e) => Status::Warn(format!("{path}: {e}")),
    };
    Check {
        name: "lockdown".to_string(),
        status,
    }
}

/// Shared shape for the two `/proc/sys` integer sysctls this slice reads:
/// `Ok` below `warn_at`, `Warn` at or above it (with the actionable reason),
/// and `Ok` when the file is absent — an absent restriction is permissive,
/// not a problem.
pub(super) fn sysctl_check(
    name: &str,
    path: &str,
    warn_at: i64,
    warn_msg: &str,
    lift: Option<SysctlLift>,
) -> Check {
    Check {
        name: name.to_string(),
        status: sysctl_status(std::fs::read_to_string(path), path, warn_at, warn_msg, lift),
    }
}

/// The capability that lifts a restrictive sysctl value (for values up to
/// `up_to`), and whether this process holds it. A restriction this process
/// is exempt from does not limit its captures, so it is not a warning — and
/// must not fail `--extra-strict` for `sudo p11scope doctor` on a stock
/// Ubuntu host (`perf_event_paranoid=4`, `ptrace_scope=1`) (HIGH-5).
pub(super) struct SysctlLift {
    pub(super) capability: &'static str,
    pub(super) up_to: i64,
    pub(super) held: bool,
}

pub(super) fn sysctl_status(
    read: std::io::Result<String>,
    path: &str,
    warn_at: i64,
    warn_msg: &str,
    lift: Option<SysctlLift>,
) -> Status {
    match read {
        Ok(content) => {
            let trimmed = content.trim();
            match trimmed.parse::<i64>() {
                Ok(v) if v >= warn_at => match lift {
                    Some(lift) if lift.held && v <= lift.up_to => Status::Ok(format!(
                        "{v} - {warn_msg}; this process has {}",
                        lift.capability
                    )),
                    _ => Status::Warn(format!("{v} - {warn_msg}")),
                },
                Ok(v) => Status::Ok(v.to_string()),
                Err(_) => Status::Warn(format!("{trimmed}: unparsable value")),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Status::Ok("not present".to_string()),
        Err(e) => Status::Warn(format!("{path}: {e}")),
    }
}

/// The `kernel.perf_event_paranoid` row, backend-aware. Uprobe-multi
/// links on an eligible host never call
/// `perf_event_open`, so a restrictive paranoid does not limit them
/// (measured 136/136 at paranoid=4 with the minimal set, no
/// `CAP_SYS_ADMIN`). Every probe attaches through links now; only the
/// per-probe singles fallback still opens perf events, and at paranoid
/// ≥ 3 those need `CAP_SYS_ADMIN` (DR-K8S-3), so the row warns there
/// unless it is held. The Multi fact comes from the functional
/// load/self-link, never a release number. A failed fact does not promise
/// the per-offset fallback is eligible.
pub(super) fn paranoid_check(
    held_sysadmin: bool,
    multi_capable: bool,
    init_user_ns: Option<bool>,
) -> Check {
    let read = std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid");
    Check {
        name: "kernel.perf_event_paranoid".to_string(),
        status: if init_user_ns == Some(false) {
            paranoid_in_child_user_ns(read)
        } else {
            paranoid_status(
                read,
                "/proc/sys/kernel/perf_event_paranoid",
                held_sysadmin,
                multi_capable,
            )
        },
    }
}

/// In a child user namespace no capability held counts for perf or BPF, so
/// the value is reported without saying what it would allow.
pub(super) fn paranoid_in_child_user_ns(read: std::io::Result<String>) -> Status {
    let value = read.map_or_else(|error| error.to_string(), |text| text.trim().to_string());
    Status::NotApplicable(format!(
        "{value} - nothing held in a child user namespace counts for perf events or BPF"
    ))
}

/// Pure over the sysctl read and the backend decision, mirroring
/// `sysctl_status` outcomes: on a multi-capable kernel a value below 3 is
/// `Ok` and 3 or above warns unless CAP_SYS_ADMIN is held (the singles
/// fallback is the only remaining perf_event_open user); without a
/// proven Multi fact the restrictive perf-event rule stays visible as a
/// separate diagnostic.
pub(super) fn paranoid_status(
    read: std::io::Result<String>,
    path: &str,
    held_sysadmin: bool,
    multi_capable: bool,
) -> Status {
    if !multi_capable {
        return sysctl_status(
            read,
            path,
            3,
            "uprobes need CAP_SYS_ADMIN on this host",
            // Every paranoid level leaves perf events to CAP_SYS_ADMIN.
            Some(SysctlLift {
                capability: "CAP_SYS_ADMIN",
                up_to: i64::MAX,
                held: held_sysadmin,
            }),
        );
    }
    match read {
        Ok(content) => {
            let trimmed = content.trim();
            match trimmed.parse::<i64>() {
                Ok(v) if v >= crate::uretprobe_hazard::PERF_OPEN_RESTRICT_PARANOID => {
                    if held_sysadmin {
                        Status::Ok(format!(
                            "{v} - uprobe-multi links are not gated; this process holds \
                             CAP_SYS_ADMIN for the singles fallback"
                        ))
                    } else {
                        Status::Warn(format!(
                            "{v} - refuses perf_event_open without CAP_SYS_ADMIN (CAP_PERFMON does \
                             not lift it); the default uprobe-multi lane is unaffected, only \
                             --attach-backend singles needs it"
                        ))
                    }
                }
                Ok(v) => Status::Ok(format!(
                    "{v} - does not limit uprobe attach for CAP_PERFMON; CAP_BPF+CAP_PERFMON \
                     suffice"
                )),
                Err(_) => Status::Warn(format!("{trimmed}: unparsable value")),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Status::Ok("not present".to_string()),
        Err(e) => Status::Warn(format!("{path}: {e}")),
    }
}
