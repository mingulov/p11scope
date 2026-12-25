//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! O2c deferred-arm site tracing and attribution-ledger counts.

use super::super::loader_arm::outcome::deferred_arm_attribution;
use super::*;

/// B3-live twin: with the table full, loader arming defers for a
/// refresh with one gap; after release the next arming succeeds.
#[test]
fn handle_table_loader_arming_defers_for_refresh_on_budget_wait() {
    let (mut fixture, mut engine, _first, _record, mut session) = armed_seed_route(0);
    let pid = fixture.spawn_peer();
    engine
        .view_table
        .views
        .push(ProcessView::open(ProcessViewId::for_test(1), pid).unwrap());
    // Pid scope: the arming gate passes (the budget deferral is
    // scope-independent) and the refresh template below runs.
    engine.inputs.scope = Scope::Pid(engine.view_table.views[0].pid());
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let gaps_pre_first = engine.publish.counters.object_skips.len();
    let direct = engine.arm_loader_for_view(
        1,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    assert!(
        matches!(
            direct,
            Err(LoaderArmFailure::Deferred {
                changed: false,
                site: ArmDeferralSite::PinsWait
            })
        ),
        "a full table defers arming: {direct:?}"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_pre_first,
        1,
        "the first budget-stop filing adds exactly one row"
    );
    let gaps_before = engine.publish.counters.object_skips.len();
    let outcome = engine
        .arm_loader_or_partial(
            1,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(!outcome, "a deferred arming changes nothing: {outcome:?}");
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the refresh pends for the next tick"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_before,
        0,
        "the repeat deferral adds no new row"
    );
    let waits = engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT
                && skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE
        })
        .count();
    assert_eq!(
        waits, 1,
        "the one live wait row exists exactly once: {:?}",
        engine.publish.counters.object_skips
    );
    engine.set_table_cap_for_test(1000);
    engine
        .arm_loader_or_partial(
            1,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert_eq!(
        session.dynamic_loader_links.len(),
        2,
        "the next tick re-arms after release"
    );
    drop(live);
}

/// A pins-wait deferral traces its site: the arm the handle budget
/// deferred records `Deferred` with the pins-wait site, so the
/// throughput loss it represents is measured per cause, not inferred
/// from bound-context deltas.
#[test]
fn deferred_pin_wait_arm_traces_the_pins_wait_site() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let pin_wait_skip = || Skipped {
        subject: crate::discovery::identity::PIN_WAIT_SUBJECT.into(),
        reason: format!(
            "opening object within retained target root: {}",
            crate::discovery::identity::PIN_BUDGET_STOP_DETAIL
        ),
    };
    let floor = engine.arm_outcomes().len();
    engine.loader.inject_loader_pin_skip_for_test = Some(pin_wait_skip());
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    child.close();
    let trace = &engine.arm_outcomes()[floor..];
    assert_eq!(
        trace.len(),
        1,
        "the deferred attempt records exactly one outcome: {trace:?}"
    );
    assert_eq!(trace[0].view, view, "the outcome names the armed view");
    assert_eq!(
        trace[0].kind,
        ArmOutcomeKind::Deferred {
            site: ArmDeferralSite::PinsWait
        },
        "a pins-wait deferral traces the pins-wait site: {trace:?}"
    );
}

/// An apply-denied deferral traces its site: the arm a sibling's
/// silent proven-exit abort denied records `Deferred` with the
/// apply-denied site, distinct from the pins-wait shape above.
#[test]
fn deferred_apply_denied_arm_traces_the_apply_denied_site() {
    let (mut sibling, mut engine, _modules) = engine_with_one_accepted_provider();
    let mut victim = SettledChild::spawn();
    let victim_pid = victim.id();
    let victim_id = ProcessViewId::for_test(4);
    engine
        .view_table
        .views
        .push(ProcessView::open(victim_id, victim_pid).unwrap());
    engine.view_table.ids.set_next(5);
    engine.inputs.scope = Scope::Pid(victim_pid);
    sibling.inner_mut().kill().unwrap();
    let sibling_pid = sibling.pid();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !process::main_thread_finished(sibling_pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        process::main_thread_finished(sibling_pid),
        "the killed sibling is unreaped"
    );
    assert!(
        engine.view_table.views[1].still_the_same(),
        "the victim stays a live generation"
    );
    let floor = engine.arm_outcomes().len();
    let mut session = ScriptedSession::default();
    let mut pending = PendingViewRetirements::new();
    let mut additions_allowed = true;
    engine
        .arm_loader_or_partial(1, &mut session, &mut additions_allowed, &mut pending)
        .expect("a sibling-denied arm of a live view defers, it does not fail");
    victim.kill().unwrap();
    victim.wait().unwrap();
    sibling.inner_mut().wait().unwrap();
    let trace = &engine.arm_outcomes()[floor..];
    assert_eq!(
        trace.len(),
        1,
        "the denied attempt records exactly one outcome: {trace:?}"
    );
    assert_eq!(trace[0].view, victim_id, "the outcome names the victim");
    assert_eq!(
        trace[0].kind,
        ArmOutcomeKind::Deferred {
            site: ArmDeferralSite::ApplyDenied
        },
        "an apply-denied deferral traces the apply-denied site: {trace:?}"
    );
}

/// The outcome funnel preserves the deferral site both when the
/// generation holds and when it is lost: neither shape may drop the
/// site or swap the two causes.
#[test]
fn loader_arm_outcome_carries_the_deferral_site() {
    for site in [ArmDeferralSite::PinsWait, ArmDeferralSite::ApplyDenied] {
        for (generation_valid, changed) in
            [(true, false), (true, true), (false, false), (false, true)]
        {
            let outcome = loader_arm_outcome(
                generation_valid,
                Err(LoaderArmFailure::Deferred { changed, site }),
                crate::discovery::attribution::global_ledger(),
            );
            if generation_valid {
                assert!(
                    matches!(
                        outcome,
                        LoaderArmOutcome::Deferred {
                            changed: kept,
                            site: kept_site
                        } if kept == changed && kept_site == site
                    ),
                    "a held generation keeps the {site:?} deferral with its change bit: {outcome:?}"
                );
            } else {
                assert!(
                    matches!(
                        outcome,
                        LoaderArmOutcome::GenerationLost {
                            changed: kept,
                            failure: Some(LoaderArmFailure::Deferred {
                                changed: failed,
                                site: kept_site
                            })
                        } if kept == changed && failed == changed && kept_site == site
                    ),
                    "a lost generation keeps the {site:?} deferral failure with its change bit: {outcome:?}"
                );
            }
        }
    }
}

/// Each deferral site files its own finite attribution pair under
/// the arm path's subject: the ledger count carries the cause, and
/// no count, pid or path rides in the text.
#[test]
fn deferred_arm_attribution_names_each_site() {
    let pins = deferred_arm_attribution(ArmDeferralSite::PinsWait);
    let denied = deferred_arm_attribution(ArmDeferralSite::ApplyDenied);
    assert_eq!(pins.subject, "live loader arming");
    assert_eq!(
        pins.reason,
        "the loader arm deferred while its pins waited for the handle budget"
    );
    assert_eq!(denied.subject, "live loader arming");
    assert_eq!(
        denied.reason,
        "the loader arm deferred on a silently denied apply"
    );
    assert_ne!(
        pins.reason, denied.reason,
        "the two sites count separately on the ledger"
    );
}

/// Both deferral sites count on the attribution ledger: a real
/// pins-wait arm and an apply-denied outcome each file their pair
/// with the funnel's site and a rendered count. The lost-generation
/// half notes to an owned ledger and pins exact counts.
#[cfg(feature = "skip-attribution")]
#[test]
fn deferred_arms_count_on_the_attribution_ledger() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    engine.loader.inject_loader_pin_skip_for_test = Some(Skipped {
        subject: crate::discovery::identity::PIN_WAIT_SUBJECT.into(),
        reason: format!(
            "opening object within retained target root: {}",
            crate::discovery::identity::PIN_BUDGET_STOP_DETAIL
        ),
    });
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    child.close();
    // The apply-denied note fires at the same funnel the silent-abort
    // twin above proves attempts reach; file it directly here.
    let _ = loader_arm_outcome(
        true,
        Err(LoaderArmFailure::Deferred {
            changed: false,
            site: ArmDeferralSite::ApplyDenied,
        }),
        crate::discovery::attribution::global_ledger(),
    );
    let lines = crate::discovery::attribution::lines(&[]);
    let pins = deferred_arm_attribution(ArmDeferralSite::PinsWait);
    let denied = deferred_arm_attribution(ArmDeferralSite::ApplyDenied);
    for pair in [&pins, &denied] {
        assert!(
            lines.iter().any(|line| line.contains(pair.reason.as_str())
                && line.contains("loader_arm/outcome.rs:")
                && line.contains(" x")),
            "the ledger counts {:?} with its site: {lines:#?}",
            pair.reason
        );
    }
    // A lost generation keeps the deferral failure: the funnel notes
    // before resolving the generation, so deferrals whose view died
    // mid-arm still count. The funnel notes to this test's owned
    // ledger, so no parallel sibling files beside it and exact
    // counts (never deltas) are pinned.
    fn funnel_noted(lines: &[String], pair: &crate::discovery::scan::Skipped) -> u64 {
        lines
            .iter()
            .find(|line| {
                line.contains(pair.reason.as_str()) && line.contains("loader_arm/outcome.rs:")
            })
            .and_then(|line| {
                line.split(", ")
                    .find(|segment| segment.contains("loader_arm/outcome.rs:"))
                    .and_then(|segment| {
                        segment
                            .split(" :: ")
                            .next()?
                            .rsplit(" x")
                            .next()?
                            .parse()
                            .ok()
                    })
            })
            .unwrap_or(0)
    }
    let owned = std::sync::Mutex::new(std::collections::BTreeMap::new());
    for site in [ArmDeferralSite::PinsWait, ArmDeferralSite::ApplyDenied] {
        let outcome = loader_arm_outcome(
            false,
            Err(LoaderArmFailure::Deferred {
                changed: false,
                site,
            }),
            &owned,
        );
        assert!(
            matches!(outcome, LoaderArmOutcome::GenerationLost { .. }),
            "the lost generation keeps its failure: {outcome:?}"
        );
    }
    let owned_lines = crate::discovery::attribution::lines_of(&owned, &[]);
    for pair in [&pins, &denied] {
        assert_eq!(
            funnel_noted(&owned_lines, pair),
            1,
            "the lost-generation note counts {:?} exactly once: {owned_lines:#?}",
            pair.reason
        );
    }
}
