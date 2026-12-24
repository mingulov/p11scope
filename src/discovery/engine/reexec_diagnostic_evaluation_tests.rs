//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::session_fixture::ScriptedSession;
use super::*;
use std::cell::Cell;

#[cfg(feature = "h6-reexec-diagnostic")]
use crate::attach::reexec_diagnostic::{Diagnostic, Outcome};

#[cfg(feature = "h6-reexec-diagnostic")]
fn active_session(diag: &Diagnostic, refused: bool) -> ScriptedSession {
    let mut session = if refused {
        ScriptedSession::refusing_preflight()
    } else {
        ScriptedSession::default()
    };
    session.reexec_diagnostic = Some(diag.clone());
    session
}

#[cfg(feature = "h6-reexec-diagnostic")]
#[test]
fn reexec_diagnostic_first_final_candidate_surround_actual_assembly() {
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for pass in [
        InventoryDiagnosticPass::First,
        InventoryDiagnosticPass::Final,
    ] {
        let diag = Diagnostic::selected(true, true).unwrap();
        diag.matched_exec();
        let session = active_session(&diag, false);
        let calls = Cell::new(0);
        let before_operation = Cell::new(None);
        let removed = BTreeSet::new();
        let mut engine = Engine::empty();
        let candidate = inventory_candidate_observed(
            &session,
            pass,
            || [Some(0); 4],
            || {
                calls.set(calls.get() + 1);
                before_operation.set(diag.last_record());
                engine.inventory_candidate(&removed, &[], &[], vec![], &BTreeSet::new())
            },
        )
        .unwrap();
        let control = Engine::empty()
            .inventory_candidate(&removed, &[], &[], vec![], &BTreeSet::new())
            .unwrap();
        assert_eq!(calls.get(), 1, "the real assembly must execute once");
        assert_eq!(
            (
                candidate.plan.slots.len(),
                candidate.delta.new.len(),
                candidate.delta.replace.len(),
                candidate.delta.retire.len(),
                candidate.views.clone()
            ),
            (
                control.plan.slots.len(),
                control.delta.new.len(),
                control.delta.replace.len(),
                control.delta.retire.len(),
                control.views.clone()
            ),
            "the actual candidate result must remain unchanged"
        );
        observed.push((
            before_operation
                .get()
                .map(|record| (record.phase, record.outcome)),
            diag.last_record()
                .map(|record| (record.phase, record.outcome)),
        ));
        expected.push((
            Some((pass.candidate_phase(), Outcome::Begin)),
            Some((pass.candidate_phase(), Outcome::Ok)),
        ));
    }
    assert_eq!(
        observed, expected,
        "first/final boundaries must surround actual assembly"
    );
}

#[cfg(feature = "h6-reexec-diagnostic")]
#[test]
fn reexec_diagnostic_first_final_candidate_errors_propagate_once() {
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for pass in [
        InventoryDiagnosticPass::First,
        InventoryDiagnosticPass::Final,
    ] {
        let diag = Diagnostic::selected(true, true).unwrap();
        diag.matched_exec();
        let session = active_session(&diag, false);
        let calls = Cell::new(0);
        let before_operation = Cell::new(None);
        let result: Result<()> = inventory_candidate_observed(
            &session,
            pass,
            || [Some(0); 4],
            || {
                calls.set(calls.get() + 1);
                before_operation.set(diag.last_record());
                Err(anyhow!("scripted assembly failure"))
            },
        );
        assert_eq!(calls.get(), 1, "the fallible operation must execute once");
        assert_eq!(result.unwrap_err().to_string(), "scripted assembly failure");
        observed.push((
            before_operation
                .get()
                .map(|record| (record.phase, record.outcome)),
            diag.last_record()
                .map(|record| (record.phase, record.outcome)),
        ));
        expected.push((
            Some((pass.candidate_phase(), Outcome::Begin)),
            Some((pass.candidate_phase(), Outcome::Error)),
        ));
    }
    assert_eq!(
        observed, expected,
        "first/final error results require their own boundaries"
    );
}

#[cfg(feature = "h6-reexec-diagnostic")]
#[test]
fn reexec_diagnostic_first_final_admission_surround_actual_preflight_refusals() {
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for pass in [
        InventoryDiagnosticPass::First,
        InventoryDiagnosticPass::Final,
    ] {
        for (refused, stale) in [(false, false), (true, false), (false, true)] {
            let diag = Diagnostic::selected(true, true).unwrap();
            diag.matched_exec();
            let session = active_session(&diag, refused);
            let control_session = if refused {
                ScriptedSession::refusing_preflight()
            } else {
                ScriptedSession::default()
            };
            let removed = BTreeSet::new();
            let mut engine = Engine::empty();
            let mut candidate = engine
                .inventory_candidate(&removed, &[], &[], vec![], &BTreeSet::new())
                .unwrap();
            if stale {
                candidate.views.insert(ProcessViewId::for_test(77));
            }
            let control = engine.inventory_candidate_admission(
                &control_session,
                &candidate,
                &removed,
                &[],
                &BTreeSet::new(),
            );
            let calls = Cell::new(0);
            let admission = inventory_admission_observed(
                &session,
                pass,
                || [Some(0); 4],
                || {
                    calls.set(calls.get() + 1);
                    engine.inventory_candidate_admission(
                        &session,
                        &candidate,
                        &removed,
                        &[],
                        &BTreeSet::new(),
                    )
                },
            );
            assert_eq!(calls.get(), 1);
            assert_eq!(
                session.preflight_targets.borrow().len(),
                1,
                "the real preflight must execute once"
            );
            assert_eq!(control_session.preflight_targets.borrow().len(), 1);
            assert_eq!(admission.targets_ok, control.targets_ok);
            assert!(admission.stale_views == control.stale_views);
            assert!(admission.missing_contexts == control.missing_contexts);
            assert!(admission.newly_rejected_keys == control.newly_rejected_keys);
            assert_eq!(
                admission.refuses_candidate(),
                refused || stale,
                "the fixture must reach its intended actual admission branch"
            );
            observed.push((
                session
                    .diagnostic_at_preflight
                    .get()
                    .map(|record| (record.phase, record.outcome)),
                diag.last_record()
                    .map(|record| (record.phase, record.outcome)),
            ));
            expected.push((
                Some((pass.admission_phase(), Outcome::Begin)),
                Some((
                    pass.admission_phase(),
                    if refused || stale {
                        Outcome::Refused
                    } else {
                        Outcome::Ok
                    },
                )),
            ));
        }
    }
    assert_eq!(
        observed, expected,
        "first/final actual admission refusals require boundaries"
    );
}

#[cfg(not(feature = "h6-reexec-diagnostic"))]
#[test]
fn reexec_diagnostic_off_candidate_admission_do_work_once_without_metadata() {
    let session = ScriptedSession::default();
    let removed = BTreeSet::new();
    let metadata = Cell::new(0);
    let calls = Cell::new(0);
    let mut engine = Engine::empty();
    let candidate = inventory_candidate_observed(
        &session,
        InventoryDiagnosticPass::First,
        || {
            metadata.set(metadata.get() + 1);
            panic!("disabled candidate metadata evaluated")
        },
        || {
            calls.set(calls.get() + 1);
            engine.inventory_candidate(&removed, &[], &[], vec![], &BTreeSet::new())
        },
    )
    .unwrap();
    let admission = inventory_admission_observed(
        &session,
        InventoryDiagnosticPass::Final,
        || {
            metadata.set(metadata.get() + 1);
            panic!("disabled admission metadata evaluated")
        },
        || {
            calls.set(calls.get() + 1);
            engine.inventory_candidate_admission(
                &session,
                &candidate,
                &removed,
                &[],
                &BTreeSet::new(),
            )
        },
    );
    assert_eq!(calls.get(), 2);
    assert!(admission.targets_ok && !admission.refuses_candidate());
    assert_eq!(session.preflight_targets.borrow().len(), 1);
    assert_eq!(metadata.get(), 0);
}
