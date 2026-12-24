//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

/// Each edge keeps its own first call: the earliest one stands, whichever
/// way it became known, and another library's call does not touch it.
#[test]
pub(super) fn the_earliest_first_call_stands_on_its_own_edge() {
    let mut registry = registry();
    let called = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let quiet = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    for info in [&called, &quiet] {
        registry.note_mapping(CallerId(0), 50, info.clone(), 100);
    }
    registry.publish();
    let id = registry.module_id_for(&called.key).unwrap();
    let other = registry.module_id_for(&quiet.key).unwrap();
    let first = |registry: &CallerRegistry, module| {
        registry
            .edge(CallerId(0), module)
            .and_then(EdgeRecord::first_call_ns)
    };
    for (noted, stands) in [(150, 150), (200, 150), (120, 120)] {
        registry.note_first_call(CallerId(0), id, noted);
        assert_eq!(first(&registry, id), Some(stands));
    }
    registry.observe_entries(CallerId(0), &called.key, 1, 110);
    registry.publish();
    assert_eq!(first(&registry, id), Some(110));
    assert_eq!(first(&registry, other), None);
    // Without a mapping there is no edge, and nothing is kept.
    registry.note_first_call(CallerId(1), id, 90);
    assert!(registry.edge(CallerId(1), id).is_none());
}

#[test]
pub(super) fn complete_absence_unloads_and_reload_recovers_with_history() {
    let mut registry = registry();
    let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info.clone(), 100);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    registry.note_module_absent(CallerId(0), id, true, 200);
    registry.publish();
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert_eq!(edge.mapping, MappingState::Ended);
    assert_eq!(edge.mapping_interruptions, 1);
    let module = registry.module(id).unwrap();
    assert_eq!(module.lifecycle, ModuleLifecycle::Unloaded);
    assert!(module.unloaded_observed);
    // Reload: mapped again, with the unload retained.
    registry.note_mapping(CallerId(0), 50, info, 300);
    registry.publish();
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert_eq!(edge.mapping, MappingState::Mapped);
    assert_eq!(edge.mapping_interruptions, 1);
    let module = registry.module(id).unwrap();
    assert_eq!(module.lifecycle, ModuleLifecycle::Mapped);
    assert!(module.unloaded_observed);
}

#[test]
pub(super) fn incomplete_absence_marks_edge_and_module_uncertain_never_ended() {
    let mut registry = registry();
    let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    registry.note_member_unscanned(CallerId(0));
    registry.publish();
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert_eq!(edge.mapping, MappingState::Uncertain);
    assert_eq!(edge.mapping_interruptions, 0);
    // No live mapping evidence remains: the module reads unknown,
    // never a confident mapped on missing evidence.
    assert_eq!(
        registry.module(id).unwrap().lifecycle,
        ModuleLifecycle::Unknown
    );
}

/// An incomplete absence never proves an unload: the uncertain
/// edge blocks the verdict, and a later retire ends the edge
/// without supplying the missing proof — unknown, never unloaded.
#[test]
pub(super) fn incomplete_absence_then_retire_reads_unknown_never_unloaded() {
    let mut registry = registry();
    let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    registry.note_module_absent(CallerId(0), id, false, 200);
    registry.publish();
    assert_eq!(
        registry.edge(CallerId(0), id).unwrap().mapping,
        MappingState::Uncertain
    );
    assert!(
        !registry.module(id).unwrap().unloaded_observed,
        "an uncertain edge blocks the unload verdict"
    );
    registry.retire_caller(CallerId(0), "test exit".into(), 300);
    registry.publish();
    assert_eq!(
        registry.module(id).unwrap().lifecycle,
        ModuleLifecycle::Unknown
    );
}

#[test]
pub(super) fn same_path_distinct_objects_are_distinct_modules() {
    let mut registry = registry();
    let first = module_info("/opt/prov.so", 11, AdmissionState::Admitted);
    let mut second = module_info("/opt/prov.so", 12, AdmissionState::Admitted);
    second.key = ModuleKey::physical(8, 1, 12, Some("sha0012".into()), "/opt/prov.so");
    registry.note_mapping(CallerId(0), 50, first, 100);
    registry.note_mapping(CallerId(1), 51, second, 100);
    registry.publish();
    assert_eq!(registry.modules().count(), 2);
    assert_eq!(registry.edges().count(), 2);
}

#[test]
pub(super) fn in_flight_entries_read_as_active_now() {
    let mut registry = registry();
    let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.set_in_flight(CallerId(0), &key, true);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    let edge = registry.edge(CallerId(0), id).unwrap();
    assert!(edge.entry_in_flight);
    assert!(registry.entry_active_within(edge, 1_000_000, 10));
}

#[test]
pub(super) fn scan_only_edges_read_unknown_scan_only_never_observed() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Refused),
        ],
    );
    let a = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(
        registry.coverage(a),
        UseCoverage::Unknown(UnknownReason::ScanOnly)
    );
    assert_eq!(
        registry.entry_observation(a),
        EntryObservation::UnknownUnavailable
    );
    let b = edge_of(&registry, CallerId(0), &keys[1]);
    assert_eq!(
        registry.coverage(b),
        UseCoverage::Unknown(UnknownReason::NotAdmitted)
    );
    assert!(!registry.usage_feed(), "the summary derives from edges");
}

#[test]
pub(super) fn partial_attach_reads_no_use_since_for_the_attached_module_only() {
    // The preflight's partial-coverage defect: one global flag made
    // every admitted zero read observed. Per edge, only the module
    // whose endpoints are all attached reads "no use since".
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Refused),
            ("/lib/c.so", 13, AdmissionState::Admitted),
        ],
    );
    registry.set_uncovered_reason(UnknownReason::NotAttached);
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 150 },
    );
    // A watch note for a refused module is a producer error: it never
    // makes the refused module's zero a fact.
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Watched { since_ns: 150 },
    );
    registry.publish();
    let a = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(a.entry_count, 0);
    assert_eq!(
        registry.coverage(a),
        UseCoverage::WatchedNoUse {
            since_ns: 150,
            until_ns: None
        }
    );
    assert_eq!(registry.entry_observation(a), EntryObservation::Observed);
    let b = edge_of(&registry, CallerId(0), &keys[1]);
    assert_eq!(b.entry_count, 0);
    assert_eq!(
        registry.coverage(b),
        UseCoverage::Unknown(UnknownReason::NotAdmitted)
    );
    assert_eq!(
        registry.entry_observation(b),
        EntryObservation::UnknownNotAdmitted
    );
    let c = edge_of(&registry, CallerId(0), &keys[2]);
    assert_eq!(
        registry.coverage(c),
        UseCoverage::Unknown(UnknownReason::NotAttached)
    );
    assert_eq!(
        registry.entry_observation(c),
        EntryObservation::UnknownUnavailable
    );
    assert!(registry.usage_feed());
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "coverage for an unadmitted module"),
        "{:?}",
        registry.gaps()
    );
}
