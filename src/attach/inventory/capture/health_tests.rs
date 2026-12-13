//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/capture/tests.rs
//! Health-assessment contracts: counter rises regress once,
//! unreadable health is unproven but never sticky, and owner
//! poison names the entries it sheds.
use super::*;

#[test]
fn a_watch_counter_rise_is_one_regression_and_unreadable_health_is_unproven_not_sticky() {
    let mut book = test_book(8, 8, None);
    assert_eq!(regression(&mut book, &health([0; 4], [0; 3], 0)), None);
    let rose = regression(&mut book, &health([0, 0, 2, 0], [0; 3], 0)).unwrap();
    assert!(rose.contains("CALLER_EVIDENCE[2] 0->2"), "{rose}");
    // The same elevated counters are not a second regression.
    assert_eq!(
        regression(&mut book, &health([0, 0, 2, 0], [0; 3], 0)),
        None
    );
    let identity = regression(&mut book, &health([0, 0, 2, 0], [0, 1, 0], 4)).unwrap();
    assert!(identity.contains("USAGE_EVIDENCE[1]") && identity.contains("COOKIE_CTL"));
    // I5: unreadable health is unproven for that read only — never a
    // regression, never sticky — and the baseline stays, so a rise hidden
    // behind it is reported by the next readable read.
    let unreadable = CaptureHealth {
        failures: vec!["CALLER_EVIDENCE[0]: denied".into()],
        ..health([0, 0, 2, 0], [0, 1, 0], 4)
    };
    let assessed = assess_health(&mut book, &unreadable);
    assert_eq!(assessed.regression, None);
    assert!(
        assessed
            .unproven
            .as_deref()
            .is_some_and(|reason| reason.contains("unreadable")),
        "{assessed:?}"
    );
    let missing = CaptureHealth {
        owner: None,
        ..health([0, 0, 2, 0], [0, 1, 0], 4)
    };
    assert!(assess_health(&mut book, &missing).unproven.is_some());
    assert_eq!(
        assess_health(&mut book, &health([0, 0, 2, 0], [0, 1, 0], 4)),
        HealthAssessment::default(),
        "readable again: proven, nothing rose"
    );
    let _ = assess_health(&mut book, &unreadable);
    let hidden = assess_health(&mut book, &health([0, 0, 3, 0], [0, 1, 0], 4));
    assert!(
        hidden
            .regression
            .as_deref()
            .is_some_and(|reason| reason.contains("CALLER_EVIDENCE[2] 2->3")),
        "{hidden:?}"
    );
    assert_eq!(hidden.unproven, None);
}

/// A poisoned OWNER_CTL is a named regression on its transition and
/// unproven while it lasts: `scope_auth` refuses every entry while
/// poisoned, so shed lifecycle records are never silent. The twin
/// pins that a clean owner stays quiet and the transition fires once.
#[test]
fn owner_poison_transition_names_shed_entries_and_stays_unproven() {
    let mut book = test_book(8, 8, None);
    assert_eq!(
        assess_health(&mut book, &health([0; 4], [0; 3], 0)),
        HealthAssessment::default()
    );
    let mut poisoned = health([0; 4], [0; 3], 0);
    let owner = poisoned
        .owner
        .as_mut()
        .expect("health carries an owner row");
    owner.poison = p11scope_ebpf_common::OWNER_BAD_RECORD;
    owner.reclamation_failures = 1;
    let assessed = assess_health(&mut book, &poisoned);
    let regression = assessed
        .regression
        .as_ref()
        .expect("poison transition regresses");
    assert!(regression.contains("OWNER_CTL.poison set"), "{regression}");
    assert!(
        assessed
            .unproven
            .as_deref()
            .is_some_and(|reason| reason.contains("OWNER_CTL is poisoned")),
        "{assessed:?}"
    );
    // Still poisoned: unproven, but no second regression.
    let again = assess_health(&mut book, &poisoned);
    assert_eq!(again.regression, None);
    assert!(again.unproven.is_some());
}
