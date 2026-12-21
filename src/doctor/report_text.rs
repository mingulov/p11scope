//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

use super::*;

/// Summary first, then every diagnostic row and the unchanged lane verdict.
/// Pure: no probe or lookup runs while formatting.
pub fn render(checks: &[Check]) -> String {
    render_with_mode(checks, false)
}

pub(super) fn render_with_host(checks: &[Check], host: crate::attach::MultiHostVerdict) -> String {
    render_with_mode_and_host(checks, false, Some(host))
}

pub(super) fn render_with_mode(checks: &[Check], extra_strict: bool) -> String {
    render_with_mode_and_host(checks, extra_strict, None)
}

pub(super) fn render_with_mode_and_host(
    checks: &[Check],
    extra_strict: bool,
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let mut out = summary_with_host(checks, extra_strict, host);
    for check in checks {
        render_row(&mut out, check);
    }
    let _ = writeln!(out, "{}", verdict_line(checks));
    out
}

/// One dotted diagnostic row. Details carry target-controlled bytes
/// (paths, errors): a newline must never let one check forge a second
/// output line (SYSPLAN residual F-59). The same escape the capture
/// renderers use.
pub(super) fn render_row(out: &mut String, check: &Check) {
    let dots = NAME_WIDTH.saturating_sub(check.name.chars().count());
    let word = status_word(&check.status);
    let detail = status_detail(&check.status);
    let flattened = detail.replace('\n', "\\n");
    let detail = crate::render::escape_controls(&flattened);
    let _ = write!(out, "{} {} {word}", check.name, ".".repeat(dots));
    if !detail.is_empty() {
        let pad = STATUS_WIDTH.saturating_sub(word.len());
        let _ = write!(out, "{}{detail}", " ".repeat(pad));
    }
    out.push('\n');
}

/// The concise default: the verdict, the failing and warning rows, the
/// next step, and the `-v` hint. Passing and not-applicable rows stay in
/// the verbose render. While the userns cause is proven, the one plain
/// cause line heads the output and the other FAIL rows group beneath it.
/// Pure like [`render`].
pub fn render_concise(checks: &[Check]) -> String {
    render_concise_with_host(checks, None)
}

pub(super) fn render_concise_with_host(
    checks: &[Check],
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let mut out = format!("Doctor: {}.\n", doctor_conclusion(checks, false));
    let _ = writeln!(out, "{}", binary_line());
    let _ = writeln!(out, "{}", verdict_line_concise(checks));
    if userns_cause_proven(checks) {
        // The proven userns cause, stated once: the user-namespace row
        // itself is promoted to this header (it carries the same line),
        // and every other FAIL row stays beneath it. Warnings follow
        // flat, as without the cause. Full detail lives under -v.
        let _ = writeln!(out, "cause: {}", crate::userns::CAUSE_LINE);
        let others: Vec<&Check> = checks
            .iter()
            .filter(|check| !is_userns_row(&check.name) && matches!(check.status, Status::Fail(_)))
            .collect();
        // No dangling header: a nested namespace with working BPF shows
        // the cause with no empty group beneath it.
        if !others.is_empty() {
            out.push_str("failing checks:\n");
            for check in others {
                render_row(&mut out, check);
            }
        }
        for check in checks
            .iter()
            .filter(|check| matches!(check.status, Status::Warn(_)))
        {
            render_row(&mut out, check);
        }
    } else {
        for check in checks
            .iter()
            .filter(|check| matches!(check.status, Status::Fail(_) | Status::Warn(_)))
        {
            render_row(&mut out, check);
        }
    }
    out.push_str(&next_line(checks, false, host));
    out.push_str(crate::cli::VERBOSE_HINT);
    out.push('\n');
    out
}

/// The `--quiet` render for scripts: the headline conclusion only. The
/// exit code carries the verdict.
pub fn render_quiet(checks: &[Check]) -> String {
    format!("Doctor: {}.\n", doctor_conclusion(checks, false))
}

/// Exit code: 0 when no requested lane reports `Fail` (capture, target,
/// scan, cgroup, and run initial-set capture rows), 1 otherwise. Takes no
/// pid/cgroup parameter: a lane that was not requested is always recorded
/// `Status::NotApplicable`, never `Fail`, so "any `Fail` in a requested
/// lane" reduces to "any `Fail` among these fixed row names".
pub fn verdict(checks: &[Check]) -> i32 {
    let gated = checks.iter().any(|c| {
        (is_capture_row(&c.name)
            || is_target_row(&c.name)
            || is_scan_row(&c.name)
            || is_cgroup_row(&c.name)
            || is_run_capture_row(&c.name)
            || is_pid_namespace_row(&c.name)
            || is_userns_row(&c.name)
            || is_process_access_row(&c.name))
            && matches!(c.status, Status::Fail(_))
    });
    if gated { 1 } else { 0 }
}

/// Rows that are a limit of this build, identical on every host: the
/// compiled-in loader timing catalog is exactly empty (D3 amendment §3),
/// so the two timing rows and `run initial-set capture` read `n/a`, and
/// an owned `run` can never prove it captured its child's initial
/// provider set (which keeps `run` reports `PARTIAL`). No host can clear
/// them, so `--extra-strict` — a host qualification — lists them without
/// counting them (HIGH-5). Only these exact by-design values are exempt:
/// any other value (a future catalog) counts as usual.
pub(super) const BUILD_LIMIT_ROWS: [(&str, &[&str]); 5] = [
    ("loader timing (initial_set)", &["unproven", "none"]),
    ("loader timing (dlopen)", &["unproven", "none"]),
    ("run initial-set capture", &["none"]),
    ("object-attribute capture", &[OBJECT_CAPTURE_P0]),
    // A build that omits the production journal object (`P11SCOPE_JOURNAL=0`,
    // or a SMALL or unsafe build) reports this one token on every
    // host; only this exact value is exempt.
    (JOURNAL_PAIR_ROW, &[JOURNAL_UNAVAILABLE_IN_BUILD]),
];

/// Whether a row is a by-design build limit: today's `n/a` shape, or the
/// legacy warning shapes the same rows used to carry (kept exempt so
/// synthetic checks and older harnesses keep their meaning).
pub(super) fn is_build_limit(check: &Check) -> bool {
    match &check.status {
        Status::NotApplicable(detail) if detail == BUILD_LIMIT_NOT_IN_BUILD => {
            BUILD_LIMIT_ROWS.iter().any(|(name, _)| check.name == *name)
        }
        Status::Warn(detail) => BUILD_LIMIT_ROWS
            .iter()
            .any(|(name, values)| check.name == *name && values.contains(&detail.as_str())),
        _ => false,
    }
}

/// Extra-strict qualification (T2): every `Warn` or `Fail` row is a
/// qualification violation, in any lane — not just the gated rows — except
/// the by-design [`BUILD_LIMIT_ROWS`] values, which no host can clear.
/// `NotApplicable` rows (lanes nobody requested) never violate.
pub fn extra_strict_violations(checks: &[Check]) -> Vec<&Check> {
    checks
        .iter()
        .filter(|c| matches!(c.status, Status::Warn(_) | Status::Fail(_)) && !is_build_limit(c))
        .collect()
}

/// Extra-strict exit code: 0 only when no row violates, 1 otherwise.
pub fn verdict_extra_strict(checks: &[Check]) -> i32 {
    if extra_strict_violations(checks).is_empty() {
        0
    } else {
        1
    }
}

/// Extra-strict render: the standard table plus one trailing line that
/// either names every violating row (refusal) or states explicitly that
/// no qualification violation was found. Row names are static probe
/// labels, never target-controlled bytes, so the refusal line cannot be
/// forged the way a detail could (F-59).
pub fn render_extra_strict(checks: &[Check]) -> String {
    render_extra_strict_with_host(checks, None)
}

pub(super) fn render_extra_strict_with_host(
    checks: &[Check],
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let mut out = render_with_mode_and_host(checks, true, host);
    let violations = extra_strict_violations(checks);
    let exempt: Vec<&str> = checks
        .iter()
        .filter(|c| is_build_limit(c))
        .map(|c| c.name.as_str())
        .collect();
    if !exempt.is_empty() {
        let _ = writeln!(
            out,
            "extra-strict: not counted (limits of this build, the same on every host): {}",
            exempt.join("; ")
        );
    }
    if violations.is_empty() {
        out.push_str("extra-strict: no qualification violations\n");
    } else {
        let names: Vec<&str> = violations.iter().map(|c| c.name.as_str()).collect();
        let noun = if violations.len() == 1 {
            "violation"
        } else {
            "violations"
        };
        let _ = writeln!(
            out,
            "extra-strict refusal: {} qualification {noun}: {}",
            violations.len(),
            names.join("; ")
        );
    }
    out
}
