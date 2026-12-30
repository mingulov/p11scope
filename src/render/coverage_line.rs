//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The coverage line and the totals line that end a text report.

use super::causes::{cause_fragments, missed_provider_load};
use super::verdict::{
    UNPROVEN_END, escape_controls, identity_refusal_fragment, verdict_reason_body,
};
use super::{Evidence, counted_note};
use crate::discovery::engine::{UNPAID_SKIP_REASON, UNPAID_SKIP_SUBJECT};

/// The totals line shared by the profile summary and the trace tail.
pub(crate) fn totals_line(calls: u64, errors: u64, open: u64) -> String {
    let call_noun = if calls == 1 { "call" } else { "calls" };
    let error_noun = if errors == 1 { "error" } else { "errors" };
    let entry_noun = if open == 1 { "entry" } else { "entries" };
    format!(
        "{calls} completed {call_noun}; {errors} returned {error_noun}; {open} {entry_noun} \
         without an observed return."
    )
}

/// Nothing lost since the hooks were placed. Calls made before that (a
/// table fetch of a program that was already running, say) are not seen,
/// so the words never claim more.
const COUNTS_COMPLETE: &str = "counts complete since probes attached";

/// The one coverage line shared by the profile summary and the trace
/// tail: `coverage: complete since the probes attached`; `coverage: partial — counts complete since
/// probes attached; …` when names are the only gap (the text states the same PARTIAL verdict
/// as JSON, with counts complete in plain words); the owned-run
/// missed-load remedy, with an active identity-refusal fragment
/// appended at default verbosity; or `coverage: partial — <reasons>`.
/// Verbose keeps the full grouped reasons beside the special cases.
pub(crate) fn coverage_line(ev: &Evidence, verbose: bool) -> String {
    let mut line = coverage_line_base(ev, verbose);
    if ev.completeness == "PARTIAL" && ev.discovery.unpaid_export_hook_skip {
        line.push_str("; ");
        line.push_str(UNPAID_SKIP_SUBJECT);
        line.push_str(": ");
        line.push_str(UNPAID_SKIP_REASON);
    }
    line.push_str(&counted_note(
        ev.counted_until_ns,
        ev.scheduling.phase_mono_ns.attach_mono_ns,
        ev.sealed_ns,
        verbose,
        "after the probes attached",
    ));
    line
}

fn coverage_line_base(ev: &Evidence, verbose: bool) -> String {
    if ev.completeness == "COMPLETE" {
        // Whatever ran before the hooks may have called: say from when.
        return "coverage: complete since the probes attached".to_string();
    }
    if missed_provider_load(ev) {
        let mut line = "coverage: partial - the command loaded its provider before probes \
             attached; rerun with --pause auto"
            .to_string();
        if verbose {
            if let Some(reasons) = verdict_reason_body(ev, true) {
                line.push_str("; ");
                line.push_str(&escape_controls(&reasons));
            }
        } else if let Some(fragment) = identity_refusal_fragment(&ev.kernel_control) {
            line.push_str("; ");
            line.push_str(&escape_controls(&fragment));
        }
        if !verbose && ev.end_unproven() {
            line.push_str("; ");
            line.push_str(UNPROVEN_END);
        }
        return line;
    }
    let classes = &ev.gap_classes;
    if !ev.end_unproven()
        && classes.observation.causes.is_empty()
        && classes.semantics.causes.is_empty()
        && !classes.attribution.causes.is_empty()
    {
        let fragments = cause_fragments(ev, &classes.attribution.causes, verbose);
        if fragments.is_empty() {
            return format!("coverage: partial - {COUNTS_COMPLETE}");
        }
        return format!(
            "coverage: partial - {COUNTS_COMPLETE}; {}",
            escape_controls(&fragments.join("; "))
        );
    }
    match verdict_reason_body(ev, verbose) {
        Some(body) => format!("coverage: partial - {}", escape_controls(&body)),
        None => "coverage: partial".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::coverage_line;
    use crate::render::tests;

    /// A table whose functions are all there is read, even when its version is
    /// not: `run`, `profile` and `trace` say nothing is missing for it.
    #[test]
    fn a_table_without_a_version_is_not_incompletely_read() {
        let with = |walk: &str| {
            let mut ev = tests::evidence();
            ev.surfaces[0].walk = walk.into();
            ev.verdict();
            coverage_line(&ev, false)
        };
        assert_eq!(with("full; version metadata unavailable"), with("full"));
        for walk in ["known_prefix", "known_prefix; version metadata unavailable"] {
            let line = with(walk);
            assert!(line.contains("incompletely read"), "{walk}: {line}");
        }
    }
}
