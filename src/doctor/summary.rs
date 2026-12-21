//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

use super::*;

/// The confinement row gates the verdict: a confined observer that cannot
/// read other processes must not report "requested-lane checks passed".
pub(super) fn is_process_access_row(name: &str) -> bool {
    name == crate::process_access::CHECK_NAME
}

pub(super) fn scan_pid_suffix(name: &str) -> String {
    name.strip_prefix("/proc/")
        .and_then(|rest| rest.strip_suffix("/mem"))
        .map(|pid| format!(" for pid {pid}"))
        .unwrap_or_default()
}

pub(super) fn capability_tier(checks: &[Check]) -> CapabilityTierResult {
    let row_ok = |name: &str| {
        checks
            .iter()
            .find(|check| check.name == name)
            .is_some_and(|check| matches!(check.status, Status::Ok(_)))
    };
    let target_readable = checks
        .iter()
        .find(|check| check.name == "target readability")
        .and_then(|check| match &check.status {
            Status::Ok(_) => Some(true),
            Status::Fail(_) | Status::Warn(_) => Some(false),
            Status::NotApplicable(_) => None,
        });
    classify_capability_tier(CapabilityTierInput {
        // Deliberately not `row_ok("kernel release")`. That row compares
        // `uname` against a floor, and a version number is a proxy for the
        // capability; the required functional rows below test the operations:
        // they create a map, load every program, and attach a real uprobe.
        // RHEL 9 reports 5.14 with the cookie and perf-link support
        // backported, and was measured attaching 136/136 probes while this
        // function called it T0 offline on the strength of the version string
        // alone. A kernel that genuinely lacks the support fails these three
        // rows, so nothing is lost by trusting them instead.
        host_attach: row_ok("BPF map create")
            && row_ok(UPROBE_ATTACH_SELF_ROW)
            && row_ok("host program preflight")
            && row_ok(UPROBE_MULTI_ROW),
        target_readable,
        lifecycle: row_ok("lifecycle preflight"),
        // A requested --pid lane refused for its PID namespace is not a
        // preflighted scope, whatever the filter publication proved.
        scope: row_ok("scope preflight")
            && !checks.iter().any(|check| {
                is_pid_namespace_row(&check.name) && matches!(check.status, Status::Fail(_))
            }),
    })
}

pub(super) fn capability_tier_line(capability: CapabilityTierResult) -> String {
    format!(
        "capability tier: {} (target {})",
        capability.tier.label(),
        if capability.target_assessed {
            "assessed"
        } else {
            "unassessed"
        }
    )
}

/// The inventory part of the verdict line names the failure's reason, not
/// the BPF map the loader happened to attempt first: aya drains its map
/// table (a per-process `HashMap`) in an unspecified order, so two runs
/// on one host fail on different maps for the same refusal. Backticked
/// spans carry those unstable map names; the per-row diagnostic keeps
/// them, while the verdict drops them and stays categorical. The output
/// is always shorter than the input, so the row's bound still holds.
pub(super) fn verdict_inventory_reason(detail: &str) -> String {
    let mut out = String::with_capacity(detail.len());
    let mut rest = detail;
    while let Some(open) = rest.find('`') {
        let (head, tail) = rest.split_at(open);
        let Some(close) = tail[1..].find('`') else {
            // Unbalanced backtick: keep the remainder verbatim.
            out.push_str(rest);
            rest = "";
            break;
        };
        let after = &tail[1 + close + 1..];
        // Drop a space left dangling before ':' or the end, so
        // "create map `X`:" reads "create map:".
        let head = head
            .strip_suffix(' ')
            .filter(|_| after.starts_with(':') || after.is_empty())
            .unwrap_or(head);
        out.push_str(head);
        rest = after;
    }
    out.push_str(rest);
    out
}

pub(super) fn verdict_line(checks: &[Check]) -> String {
    verdict_line_with(checks, false)
}

/// The concise verdict: [`verdict_line`] without the run-startup-capture
/// build-limit note — a user of the image is not alarmed by `not in
/// this build` on the default line; `-v` keeps it. Real run failures
/// and warnings still show.
pub(super) fn verdict_line_concise(checks: &[Check]) -> String {
    verdict_line_with(checks, true)
}

pub(super) fn verdict_line_with(checks: &[Check], concise: bool) -> String {
    // The inventory lane gets its own part below: an inventory-only
    // failure must not read as "capture unavailable" when the Detailed
    // lanes work. Exit gating is unchanged (`verdict` still counts the
    // inventory row as a requested lane).
    let capture_ok = !checks.iter().any(|c| {
        is_capture_row(&c.name)
            && c.name != INVENTORY_PREFLIGHT_ROW
            && matches!(c.status, Status::Fail(_))
    });
    let mut parts = vec![format!(
        "capture {}",
        if capture_ok {
            "available"
        } else {
            "unavailable"
        }
    )];
    if let Some(check) = checks.iter().find(|c| c.name == INVENTORY_PREFLIGHT_ROW)
        && let Status::Fail(detail) = &check.status
    {
        parts.push(format!(
            "inventory capture unavailable ({})",
            verdict_inventory_reason(detail)
        ));
    }

    if let Some(check) = checks.iter().find(|c| is_scan_row(&c.name)) {
        match &check.status {
            Status::NotApplicable(_) => {}
            Status::Fail(detail) => parts.push(format!(
                "memory scan unavailable{} ({detail})",
                scan_pid_suffix(&check.name)
            )),
            _ => parts.push("memory scan available".to_string()),
        }
    }
    if let Some(check) = checks.iter().find(|c| is_target_row(&c.name)) {
        match &check.status {
            Status::NotApplicable(_) => {}
            Status::Fail(detail) => parts.push(format!("target unavailable ({detail})")),
            _ => parts.push("target available".to_string()),
        }
    }
    if let Some(check) = checks.iter().find(|c| is_cgroup_row(&c.name)) {
        match &check.status {
            Status::NotApplicable(_) => {}
            Status::Fail(detail) => parts.push(format!("cgroup scope unavailable ({detail})")),
            _ => parts.push("cgroup scope available".to_string()),
        }
    }
    if let Some(check) = checks.iter().find(|c| is_pid_namespace_row(&c.name))
        && let Status::Warn(detail) | Status::Fail(detail) = &check.status
    {
        parts.push(format!("PID scope unavailable ({detail})"));
    }
    if let Some(check) = checks.iter().find(|c| is_run_capture_row(&c.name)) {
        match &check.status {
            // The probe reads n/a while the timing catalog is empty
            // ("never eligible"): that is not availability — but `run`
            // itself still works. What the limit removes is the proof that
            // the child's initial provider set was captured from its first
            // constructor, which keeps every `run` report partial (HIGH-5).
            // Plain words, lowercase partial like the coverage lines; the
            // -v row keeps the technical check name.
            Status::NotApplicable(detail) if detail == BUILD_LIMIT_NOT_IN_BUILD => {
                if !concise {
                    parts.push(format!(
                        "run startup capture {detail} (run reports stay partial; run itself works)"
                    ));
                }
            }
            Status::NotApplicable(_) => {}
            Status::Fail(detail) => parts.push(format!("run capture unavailable ({detail})")),
            Status::Warn(detail) => parts.push(format!(
                "run startup capture {detail} (run reports stay partial; run itself works)"
            )),
            Status::Ok(_) => parts.push("run capture available".to_string()),
        }
    }
    if file_learning_unavailable_on_sufficient_set(checks) {
        parts.push(format!(
            "file learning unavailable ({FILE_LEARNING_NEEDS_ADMIN})"
        ));
    }
    format!("verdict: {}", parts.join("; "))
}

/// Whether the verdict names file learning once: the capabilities row
/// reads sufficient while the file-learning row needs `CAP_SYS_ADMIN`
/// (the five-capability set). Admin-held and caps-lacking shapes stay
/// silent — the former can mark, the latter already warns. While the
/// userns cause is proven the verdict belongs to it: a secondary
/// unavailability fragment would read as grant advice where no grant
/// helps.
pub(super) fn file_learning_unavailable_on_sufficient_set(checks: &[Check]) -> bool {
    let caps_sufficient = checks
        .iter()
        .any(|check| check.name == EFFECTIVE_CAPS_ROW && matches!(check.status, Status::Ok(_)));
    let learning_needs_admin = checks.iter().any(|check| {
        check.name == FILE_LEARNING_ROW
            && matches!(&check.status, Status::NotApplicable(detail) if detail == FILE_LEARNING_NEEDS_ADMIN)
    });
    caps_sufficient && learning_needs_admin && !userns_cause_proven(checks)
}

pub(super) fn is_requested_lane(name: &str) -> bool {
    is_capture_row(name)
        || is_target_row(name)
        || is_scan_row(name)
        || is_cgroup_row(name)
        || is_run_capture_row(name)
        || is_pid_namespace_row(name)
        || is_userns_row(name)
        || is_process_access_row(name)
}

/// Explain the existing requested-lane verdict and capability tier before the
/// diagnostic rows. This is pure over probe results; missing rows cannot prove
/// a target or scope ready, and copy does not change qualification or exits.
pub fn summary(checks: &[Check], extra_strict: bool) -> String {
    summary_with_host(checks, extra_strict, None)
}

/// The running binary's own path and version. Doctor is the installed
/// troubleshooting surface, so it names which `p11scope` actually answered
/// (an old `/usr/local/bin` shadow is otherwise invisible next to a package
/// in `/usr/bin`). The path is render-escaped like every other path.
pub(super) fn binary_line() -> String {
    format!(
        "Binary: {} (p11scope {}).",
        crate::render::escape_controls(&crate::caps::current_binary()),
        env!("CARGO_PKG_VERSION")
    )
}
