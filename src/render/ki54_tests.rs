//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::super::{
    Evidence, SkippedOut, metrics_evidence_base_value, scope_summary_with_verbosity, tests,
    versioned_evidence,
};
use crate::cli::TextVerbosity;
use crate::report_reasons::DISCOVERY_UNAVAILABLE;

const SUBJECT: &str = "live export hook";
const REASON: &str =
    "export hooks skipped while additions were closed were not attached again before capture end";

fn report(rows: &[(&str, &str)], missed_provider_load: bool) -> Evidence {
    let mut ev = tests::evidence();
    ev.skipped = rows
        .iter()
        .map(|_| SkippedOut {
            name: "discovery subject".into(),
            reason: DISCOVERY_UNAVAILABLE.into(),
        })
        .collect();
    ev.discovery = ev
        .discovery
        .with_export_gap_from_pairs(rows.iter().copied());
    if missed_provider_load {
        ev.child_still_running = Some(false);
        ev.pause = "none";
        ev.pause_attempts = 0;
        ev.unprotected_live_windows = 1;
        ev.slots = 0;
        ev.discovery_truncated = 1;
    }
    ev.verdict();
    ev
}

#[test]
fn unpaid_export_hook_is_named_once_without_changing_report_json_or_remedy() {
    for remedy in [false, true] {
        let exact = report(&[(SUBJECT, REASON), (SUBJECT, REASON)], remedy);
        let generic = report(&[("discovery subject", DISCOVERY_UNAVAILABLE); 2], remedy);
        assert_eq!(exact.completeness, "PARTIAL");
        assert_eq!(exact.completeness, generic.completeness);
        assert_eq!(exact.skipped.len(), 2);
        assert_eq!(exact.skipped, generic.skipped);
        assert_eq!(
            serde_json::to_vec(&versioned_evidence(&exact)).unwrap(),
            serde_json::to_vec(&versioned_evidence(&generic)).unwrap()
        );
        assert_eq!(
            serde_json::to_vec(&metrics_evidence_base_value(&exact)).unwrap(),
            serde_json::to_vec(&metrics_evidence_base_value(&generic)).unwrap()
        );
        for verbosity in [
            TextVerbosity::Quiet,
            TextVerbosity::Concise,
            TextVerbosity::Verbose,
        ] {
            let named = scope_summary_with_verbosity("pid", &[], &exact, verbosity);
            let unchanged = scope_summary_with_verbosity("pid", &[], &generic, verbosity);
            let gap = format!("; {SUBJECT}: {REASON}");
            assert_eq!(
                named.matches(&gap).count(),
                1,
                "{verbosity:?}; remedy={remedy}"
            );
            assert_eq!(named.replacen(&gap, "", 1), unchanged);
            assert_eq!(named.contains("rerun with --pause auto"), remedy);
        }
    }
}

#[test]
fn unpaid_export_hook_near_misses_keep_the_generic_quiet_summary() {
    let generic = report(&[("discovery subject", DISCOVERY_UNAVAILABLE)], false);
    let unchanged = scope_summary_with_verbosity("pid", &[], &generic, TextVerbosity::Quiet);
    assert!(!unchanged.contains(SUBJECT));
    for (subject, reason) in [
        ("export hook", REASON.into()),
        (SUBJECT, format!("{REASON}.")),
        (SUBJECT, format!("{REASON}; /private/fixture\n\x1b")),
        ("/private/fixture/live export hook", REASON.into()),
        (SUBJECT, format!("untrusted prefix: {REASON}")),
    ] {
        let ev = report(&[(subject, &reason)], false);
        assert_eq!(ev.skipped, generic.skipped);
        assert_eq!(
            scope_summary_with_verbosity("pid", &[], &ev, TextVerbosity::Quiet),
            unchanged
        );
    }
    let complete = report(&[], false);
    let quiet = scope_summary_with_verbosity("pid", &[], &complete, TextVerbosity::Quiet);
    assert!(!quiet.contains(SUBJECT));
    assert!(!quiet.contains("rerun with --pause auto"));

    // Even inconsistent in-memory input must not append a partial gap to COMPLETE.
    let mut counterfactual = report(&[(SUBJECT, REASON)], false);
    counterfactual.completeness = crate::render::VerdictWord::forced("COMPLETE");
    let quiet = scope_summary_with_verbosity("pid", &[], &counterfactual, TextVerbosity::Quiet);
    assert!(quiet.contains("coverage: complete"));
    assert!(!quiet.contains(SUBJECT));
}
