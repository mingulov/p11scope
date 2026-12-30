//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

#[test]
pub(super) fn folded_reducer_past_the_run_wide_mechanism_bound_counts_overflow() {
    // Run-wide half of the reducer overflow guard: with the global
    // mechanism count already at its bound, one more mechanism
    // folds into the typed overflow with its calls preserved,
    // never silently dropped. Killing twin for the
    // `mechs_global >= MAX_FOLDED_MECHANISMS_GLOBAL` clause:
    // dropping the clause retains the row and this fails. (The
    // per-module half has its own twin with nonzero errors.)
    fn sign_init() -> SemanticCall {
        SemanticCall {
            function: "C_SignInit".into(),
            rv: 0,
            session: 7,
            mechanism: 0x000d,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns: 100,
            ..SemanticCall::default()
        }
    }
    let mut registry = registry();
    let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.publish();
    registry.observe_semantic(CallerId(0), &key, sign_init());
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    let semantics = registry
        .records
        .edge_mut(CallerId(0), id)
        .expect("edge retained")
        .semantics
        .take()
        .expect("materialized feed");
    assert!(semantics.has_claims());
    let mut departed = DepartedUse::default();
    let mut global = MAX_FOLDED_MECHANISMS_GLOBAL;
    CallerRegistry::fold_reducer(&mut departed, &mut global, semantics);
    assert!(
        departed.mechs.is_empty(),
        "nothing is retained past the run-wide bound"
    );
    assert_eq!(departed.mechs_overflow, 1);
    assert_eq!(departed.mechs_overflow_calls, 1);
    assert_eq!(departed.mechs_overflow_errors, 0);
}

#[test]
pub(super) fn staged_instance_invalidations_counts_one_retire_caller() {
    // Positive control for the void-entry proof twins' zero pin:
    // one staged caller retirement counts exactly one, a staged
    // gap counts nothing, and an empty staging counts zero.
    let mut registry = registry();
    assert_eq!(
        registry.staged_instance_invalidations_for_test(),
        0,
        "premise: empty staging counts zero"
    );
    registry.retire_caller(CallerId(1), "test retirement".to_string(), 0);
    assert_eq!(
        registry.staged_instance_invalidations_for_test(),
        1,
        "one staged caller retirement counts one"
    );
    registry.record_gap(RegistryGap {
        caller: None,
        module: None,
        pid: None,
        subject: "test gap".to_string(),
        reason: "test reason".to_string(),
        budget: None,
        units: None,
    });
    assert_eq!(
        registry.staged_instance_invalidations_for_test(),
        1,
        "a staged gap is not an instance invalidation"
    );
}

#[test]
pub(super) fn facts_stage_behind_publish_and_revision_advances() {
    let mut registry = registry();
    assert_eq!(
        (registry.facts_revision(), registry.published_revision()),
        (1, 1)
    );
    let key = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11),
        Some("sha0011".into()),
    );
    registry.note_mapping(
        CallerId(0),
        50,
        module_info("/lib/a.so", 11, AdmissionState::Admitted),
        100,
    );
    // Staged: invisible until the batch publishes.
    assert!(registry.module_id_for(&key).is_none());
    assert_eq!(registry.publish(), 1);
    let id = registry.module_id_for(&key).unwrap();
    assert_eq!(id, ModuleId(0));
    assert_eq!(
        (registry.facts_revision(), registry.published_revision()),
        (2, 2)
    );
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert_eq!(edge.mapping, MappingState::Mapped);
    assert_eq!(
        (edge.mapping_first_seen_ns, edge.mapping_last_seen_ns),
        (100, 100)
    );
}

#[test]
pub(super) fn entry_counts_saturate_with_an_explicit_flag_and_keep_recency() {
    let mut registry = registry();
    let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.note_counted_use(
        None,
        CallerId(0),
        &key,
        MAX_EDGE_ENTRY_COUNT - 1,
        110,
        110,
        0,
    );
    registry.note_counted_use(None, CallerId(0), &key, MAX_EDGE_ENTRY_COUNT, 120, 120, 0);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert_eq!(edge.entry_count, MAX_EDGE_ENTRY_COUNT);
    assert!(edge.entry_saturated);
    // The count stopped; recency did not.
    assert_eq!(edge.entry_first_seen_ns, Some(110));
    assert_eq!(edge.entry_last_seen_ns, Some(120));
    assert_eq!(registry.entry_observation(edge), EntryObservation::Observed);
    assert!(registry.entry_recent_within(edge, 130, 20));
    assert!(!registry.entry_recent_within(edge, 200, 20));
}

#[test]
pub(super) fn mapping_evidence_never_moves_entry_recency() {
    let mut registry = registry();
    let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info.clone(), 100);
    registry.publish();
    registry.note_mapping(CallerId(0), 50, info, 500);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert_eq!(edge.mapping_last_seen_ns, 500);
    assert_eq!(edge.entry_count, 0);
    assert_eq!(edge.entry_last_seen_ns, None);
    // Mapped but quiet: no feed, no entries — unknown, never active.
    assert_eq!(
        registry.entry_observation(edge),
        EntryObservation::UnknownUnavailable
    );
    assert!(!registry.entry_recent_within(edge, 500, 1_000_000));
}

#[test]
pub(super) fn double_load_notes_latch_fail_closed_gap_once_and_unlatch() {
    // F7b: a double-loaded mapping note latches the edge (later
    // calls void), pushes the named gap exactly once per
    // false→true transition, and a later single-load note
    // unlatches so calls attribute again.
    fn sign_init() -> SemanticCall {
        SemanticCall {
            function: "C_SignInit".into(),
            rv: 0,
            session: 7,
            mechanism: 0x000d,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns: 100,
            ..SemanticCall::default()
        }
    }
    let mut registry = registry();
    let mut info = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
    let key = info.key.clone();
    info.double_loaded = true;
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    assert!(registry.edge(CallerId(0), id).unwrap().double_loaded);
    registry.observe_semantic(CallerId(0), &key, sign_init());
    registry.publish();
    let edge = registry.edge(CallerId(0), id).unwrap();
    let state = edge.semantics.as_ref().expect("materialized feed");
    assert!(!state.has_claims());
    assert_eq!(
        state.label(),
        crate::semantics_edge::SEMANTIC_UNKNOWN_DOUBLE_LOAD
    );
    let gaps = registry.gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].subject, "same-file double-load detected");
    assert_eq!(gaps[0].caller, Some(CallerId(0)));
    assert_eq!(gaps[0].module, Some(id));
    // A steady double-load re-note: still latched, no second gap.
    let mut info = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
    info.double_loaded = true;
    registry.note_mapping(CallerId(0), 50, info, 200);
    registry.publish();
    assert!(registry.edge(CallerId(0), id).unwrap().double_loaded);
    assert_eq!(registry.gaps().len(), 1);
    // A resolved double-load unlatches; later calls attribute.
    let info = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
    registry.note_mapping(CallerId(0), 50, info, 300);
    registry.publish();
    assert!(!registry.edge(CallerId(0), id).unwrap().double_loaded);
    assert_eq!(registry.gaps().len(), 1);
    registry.observe_semantic(CallerId(0), &key, sign_init());
    registry.publish();
    let state = registry
        .edge(CallerId(0), id)
        .unwrap()
        .semantics
        .as_ref()
        .unwrap();
    assert!(state.has_claims());
    assert_eq!(state.started(), 1);
}

#[test]
pub(super) fn refused_modules_report_unknown_not_admitted_with_zero_invented_calls() {
    let mut registry = registry();
    let info = ModuleInfo {
        admission: AdmissionState::Refused,
        admission_class: Some("closure-array".into()),
        admission_endpoints: None,
        admission_reasons: vec!["closure arrays are not attached".into()],
        ..module_info("/lib/nss.so", 12, AdmissionState::Refused)
    };
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert_eq!(edge.entry_count, 0);
    assert_eq!(
        registry.entry_observation(edge),
        EntryObservation::UnknownNotAdmitted
    );
    let module = registry.module(id).unwrap();
    assert_eq!(module.admission, AdmissionState::Refused);
    assert_eq!(module.admission_reasons.len(), 1);
}

#[test]
pub(super) fn retirement_ends_edges_with_their_counts_retained() {
    let mut registry = registry();
    let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.note_counted_use(None, CallerId(0), &key, 7, 110, 110, 0);
    registry.publish();
    registry.retire_caller(
        CallerId(0),
        "process exited (pid names no process)".into(),
        120,
    );
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert_eq!(edge.mapping, MappingState::Ended);
    assert_eq!(edge.entry_count, 7);
    assert_eq!(edge.entry_last_seen_ns, Some(110));
}

#[test]
pub(super) fn counts_without_mappings_are_dropped_with_a_gap() {
    let mut registry = registry();
    let key = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 77),
        Some("sha0077".into()),
    );
    registry.note_counted_use(None, CallerId(0), &key, 3, 100, 100, 0);
    registry.publish();
    assert!(registry.module_id_for(&key).is_none());
    assert_eq!(registry.gaps().len(), 1);
    assert_eq!(
        registry.gaps()[0].subject,
        "usage coverage without mapping evidence"
    );
}

#[test]
pub(super) fn capacity_exhaustion_drops_with_a_gap_never_an_eviction() {
    let mut registry = CallerRegistry::new(RegistryLimits::new(8, 1, 8, 8, 64, 8).unwrap());
    registry.note_mapping(
        CallerId(0),
        50,
        module_info("/lib/a.so", 11, AdmissionState::Admitted),
        100,
    );
    registry.note_mapping(
        CallerId(0),
        50,
        module_info("/lib/b.so", 12, AdmissionState::Admitted),
        100,
    );
    registry.publish();
    assert_eq!(registry.modules().count(), 1);
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "module capacity exhausted")
    );
    // The retained module is untouched: no eviction rewrote history.
    let key = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11),
        Some("sha0011".into()),
    );
    assert!(registry.module_id_for(&key).is_some());
}

/// A program that loads, uses and unloads a library between two looks has no
/// mapping in any look: its counted calls make the row, and the row says so.
#[test]
pub(super) fn a_count_makes_the_row_of_a_library_that_no_look_showed() {
    let mut registry = registry();
    let lib = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let other = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let key = lib.key.clone();
    // Another program holds the library, which is how it got its hooks.
    registry.note_mapping(CallerId(0), 50, lib, 100);
    registry.note_mapping(CallerId(1), 51, other, 100);
    registry.publish();

    registry.note_bound_witness(CallerId(1), vec![key.clone()], 120);
    registry.note_pending_count(
        None,
        7,
        (CallerId(1), Some(51)),
        vec![key.clone()],
        5,
        120,
        130,
        120,
        0,
    );
    registry.publish();

    let id = registry.module_id_for(&key).unwrap();
    let edge = registry
        .edge(CallerId(1), id)
        .expect("the row of its calls");
    assert_eq!(edge.entry_count, 5);
    assert_eq!(edge.mapping, MappingState::Uncertain);
    assert_eq!(edge.mapping_evidence, MappingEvidence::CountedCall);
    assert!(registry.module(id).unwrap().unbound_use.is_none());
    assert!(
        registry.gaps().iter().all(|gap| gap.units.is_none()),
        "no call is told as refused: {:?}",
        registry.gaps()
    );
}

/// A retired caller gets no new row: its calls stay told in a gap.
#[test]
pub(super) fn a_count_makes_no_row_for_a_retired_caller() {
    let mut registry = registry();
    let lib = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = lib.key.clone();
    registry.note_mapping(CallerId(0), 50, lib, 100);
    registry.retire_caller(CallerId(1), "caller retired".into(), 110);
    registry.publish();

    registry.note_pending_count(
        None,
        7,
        (CallerId(1), Some(51)),
        vec![key.clone()],
        5,
        105,
        108,
        105,
        0,
    );
    registry.publish();

    let id = registry.module_id_for(&key).unwrap();
    assert!(registry.edge(CallerId(1), id).is_none());
    assert!(registry.gaps().iter().any(|gap| gap.units == Some(5)));
}
