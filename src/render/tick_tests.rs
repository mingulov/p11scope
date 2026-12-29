//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Skip-projection tests: finite reasons under their own subjects.

use super::*;

/// Run-tree gaps project under their own subject with their finite
/// reason intact; anything else under the subject fails closed to the
/// generic discovery skip instead of breaking the closed vocabulary.
#[cfg(test)]
#[test]
fn run_tree_gaps_project_under_their_own_subject_with_finite_reasons() {
    for reason in [
        RUN_TREE_SURVIVORS,
        RUN_TREE_DEGRADED,
        RUN_TREE_MEMBERSHIP_UNKNOWN,
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: "run process tree".into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "run process tree");
        assert_eq!(projected.reason, reason);
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("discovery unavailable"), "{json}");
    }
    for reason in [
        "1 process-tree member was still present",
        "the run cgroup could not be created (permission denied)",
        "anything else under this subject",
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: "run process tree".into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{reason}");
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("permission denied"), "{json}");
    }
}

/// Tick-quantum and admission-window deferrals project to their
/// finite public reasons; near misses (wrong subject, reworded or
/// count-bearing-but-unshaped text) fail closed to the generic
/// discovery skip instead of breaking the closed vocabulary.
#[test]
fn tick_deferrals_project_to_their_finite_reasons() {
    for (reason, public) in [
        (
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
            "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick",
        ),
        (
            "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick",
            "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick",
        ),
        (
            "new processes pending beyond the tick admission limit; deferred to the next tick",
            "tick admission window exhausted; pending new processes were deferred to the next tick",
        ),
        (
            "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
            "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick",
        ),
        (
            "1 new process pending; tick admitted 0 for deep scanning (tick limit 64)",
            "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick",
        ),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: "live discovery tick".into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, public, "{reason}");
    }
    for (subject, reason) in [
        (
            "live discovery work budget",
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
        ),
        (
            "live discovery tick",
            "tick deep-scan quantum exhausted; refreshed views deferred",
        ),
        (
            "live discovery tick",
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick ",
        ),
        (
            "live discovery tick",
            "new processes pending beyond the tick admission limit",
        ),
        (
            "live discovery tick",
            "3 new processes pending; tick admitted 2 for deep scanning (tick limit many)",
        ),
        ("live discovery tick", "anything else under this subject"),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} :: {reason}");
        assert_eq!(
            projected.reason, DISCOVERY_UNAVAILABLE,
            "{subject} :: {reason}"
        );
    }
}

/// Production-shaped cause check: the real newcomer-isolation
/// producer sentence (trials stopped when the tick quantum was
/// spent) projects the quantum reason, never the admission-window
/// one; the real admission-cap sentence projects the admission
/// reason, never the quantum one. A cross-wire in either
/// direction is wrong public data.
#[test]
fn tick_deferral_causes_project_from_their_producers() {
    use crate::discovery::engine::skip_dedup::DeferralReason;
    let isolation = DeferralReason::NewcomerIsolation {
        pending: 3,
        admitted: 2,
        limit: 64,
    }
    .render();
    let projected = capture_skipped_out(&Skipped {
        subject: "live discovery tick".into(),
        reason: isolation.clone(),
    });
    assert_eq!(projected.name, "discovery subject", "{isolation}");
    assert_eq!(
        projected.reason,
        "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick",
        "{isolation}"
    );
    let hold = "new processes pending beyond the tick admission limit; deferred to the next tick";
    let projected = capture_skipped_out(&Skipped {
        subject: "live discovery tick".into(),
        reason: hold.into(),
    });
    assert_eq!(projected.name, "discovery subject", "{hold}");
    assert_eq!(
        projected.reason,
        "tick admission window exhausted; pending new processes were deferred to the next tick",
        "{hold}"
    );
}

#[test]
fn what_keeps_hooks_out_is_said_in_the_coverage_line() {
    use crate::cli::TextVerbosity;
    let reasons = [
        ("live loader arming", LOADER_HOOK_UNSET_REASON),
        ("/home/me/lib.so", OPEN_FOR_WRITING),
    ];
    for (subject, reason) in reasons {
        let mut ev = super::tests::evidence();
        let row = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(row.reason, reason);
        ev.skipped = vec![row];
        ev.verdict();
        for verbosity in [TextVerbosity::Concise, TextVerbosity::Verbose] {
            let text = scope_summary_with_verbosity("pid", &[], &ev, verbosity);
            // The verbose line has the capture's state between the two.
            let said = match verbosity {
                TextVerbosity::Concise => format!("calls may be missing ({reason})"),
                _ => format!("({reason} (skipped)"),
            };
            assert!(text.contains(&said), "{text}");
            assert!(!text.contains(&format!("{reason}: 1")), "{text}");
            assert!(!text.contains("discovery step"), "{text}");
            assert!(!text.contains("/home/me"), "{text}");
        }
    }
}
