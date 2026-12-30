//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

#[test]
pub(super) fn a_health_regression_demotes_every_watched_interval_and_keeps_positives() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
            ("/lib/c.so", 13, AdmissionState::Admitted),
            ("/lib/d.so", 14, AdmissionState::Admitted),
        ],
    );
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 120 },
    );
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Watched { since_ns: 130 },
    );
    registry.note_bound_witness(CallerId(0), vec![keys[2].clone()], 140);
    registry.note_coverage(
        CallerId(0),
        &keys[3],
        CoverageNote::Counted { since_ns: 110 },
    );
    registry.note_counted_use(None, CallerId(0), &keys[3], 3, 145, 145, 0);
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
        UseCoverage::WatchedNoUse {
            since_ns: 130,
            until_ns: None
        }
    );
    registry.note_health_regression("COOKIE_CTL.create_failures rose from 0 to 2", 200, 200);
    registry.publish();
    for key in &keys[..2] {
        let edge = edge_of(&registry, CallerId(0), key);
        assert_eq!(
            registry.coverage(edge),
            UseCoverage::Unknown(UnknownReason::Loss(
                "COOKIE_CTL.create_failures rose from 0 to 2".into()
            ))
        );
        assert_eq!(
            registry.entry_observation(edge),
            EntryObservation::UnknownUnavailable
        );
    }
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[2])),
        UseCoverage::Witnessed { first_ns: 140 }
    );
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[3])),
        UseCoverage::Counted {
            since_ns: 110,
            lossy: false,
            pid_exit: false
        }
    );
    let regressions = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "usage coverage health regression")
        .count();
    assert_eq!(regressions, 1, "{:?}", registry.gaps());
    // The demoted interval stays demoted; a later watch is a new
    // interval, starting no earlier than the detecting read (200).
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 150 },
    );
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Watched { since_ns: 500 },
    );
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::WatchedNoUse {
            since_ns: 200,
            until_ns: None
        }
    );
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
        UseCoverage::WatchedNoUse {
            since_ns: 500,
            until_ns: None
        }
    );
}

#[test]
pub(super) fn a_witnessed_edge_reads_used_count_unavailable_never_quiet_or_recent() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 100 },
    );
    registry.note_bound_witness(CallerId(0), vec![keys[0].clone()], 140);
    // A later, larger first-seen never moves the first witness.
    registry.note_bound_witness(CallerId(0), vec![keys[0].clone()], 900);
    registry.publish();
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    let coverage = registry.coverage(edge);
    assert_eq!(coverage, UseCoverage::Witnessed { first_ns: 140 });
    assert!(coverage.is_witnessed());
    assert_eq!(edge.entry_count, 0);
    assert_eq!(
        registry.entry_observation(edge),
        EntryObservation::UnknownCountUnavailable
    );
    // Recency comes only from counted entries.
    assert_eq!(edge.entry_last_seen_ns, None);
    assert!(!registry.entry_recent_within(edge, 150, 1_000_000));
}

#[test]
pub(super) fn retirement_loss_and_unload_never_erase_witnessed_use() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
        ],
    );
    registry.note_bound_witness(CallerId(0), vec![keys[0].clone()], 140);
    registry.publish();
    let b = registry.module_id_for(&keys[1]).unwrap();
    registry.note_module_absent(CallerId(0), b, true, 150);
    registry.note_capture_loss("EVENTS ring lost 4 records".into());
    registry.note_health_regression("USAGE_EVIDENCE rose", 158, 158);
    registry.retire_caller(CallerId(0), "process exited".into(), 160);
    // A row read after exit is still use: a late witness for the
    // retired caller lands, and moves first-seen earlier only.
    registry.note_bound_witness(CallerId(0), vec![keys[1].clone()], 155);
    registry.publish();
    let a = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(a.mapping, MappingState::Ended);
    assert_eq!(
        registry.coverage(a),
        UseCoverage::Witnessed { first_ns: 140 }
    );
    let b = edge_of(&registry, CallerId(0), &keys[1]);
    assert_eq!(
        registry.coverage(b),
        UseCoverage::Witnessed { first_ns: 155 }
    );
    // ...while a watch note for the retired caller lands nowhere.
    let keys2 = mapped(
        &mut registry,
        CallerId(1),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.retire_caller(CallerId(1), "process exited".into(), 170);
    registry.note_coverage(
        CallerId(1),
        &keys2[0],
        CoverageNote::Watched { since_ns: 165 },
    );
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(1), &keys2[0])),
        UseCoverage::Unknown(UnknownReason::RetiredBeforeCoverage)
    );
}

#[test]
pub(super) fn a_lossy_counting_feed_never_reads_a_zero_as_observed() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
        ],
    );
    for key in &keys {
        registry.note_coverage(CallerId(0), key, CoverageNote::Counted { since_ns: 110 });
    }
    registry.note_counted_use(None, CallerId(0), &keys[1], 2, 120, 120, 0);
    registry.publish();
    let a = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(registry.entry_observation(a), EntryObservation::Observed);
    registry.note_capture_loss("EVENTS ring lost 1 record".into());
    registry.publish();
    let a = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(
        registry.coverage(a),
        UseCoverage::Counted {
            since_ns: 110,
            lossy: true,
            pid_exit: false
        }
    );
    assert_eq!(
        registry.entry_observation(a),
        EntryObservation::UnknownLossy
    );
    // A positive count still reads observed (a lower bound), flagged.
    let b = edge_of(&registry, CallerId(0), &keys[1]);
    assert_eq!(
        registry.coverage(b),
        UseCoverage::Counted {
            since_ns: 110,
            lossy: true,
            pid_exit: false
        }
    );
    assert_eq!(registry.entry_observation(b), EntryObservation::Observed);
}

/// R-C51-1 after a loss demotion: the loss reason stands, and the
/// flag still keeps a watch from starting again.
#[test]
pub(super) fn use_before_admission_keeps_a_loss_reason_and_blocks_restarts() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 120 },
    );
    registry.note_watch_demotion("lifecycle lost", "ring loss", 150);
    registry.publish();
    registry.note_use_before_admission(CallerId(0), Some(keys[0].clone()));
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 900 },
    );
    registry.publish();
    assert!(matches!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::Unknown(UnknownReason::Loss(_))
    ));
}

/// F2 (use first, then loss): the reason names what first voided the
/// watch. A loss demotion acts on watch intervals reaching into its
/// window; a `use_before_admission` edge holds none, so a later loss
/// neither renames it nor counts it as a demoted watch. Either order
/// reads unknown with no restart (the loss-first order above keeps
/// `loss`).
#[test]
pub(super) fn a_later_loss_keeps_use_before_admission() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 120 },
    );
    registry.publish();
    registry.note_use_before_admission(CallerId(0), Some(keys[0].clone()));
    registry.publish();
    registry.note_watch_demotion("lifecycle lost", "ring loss", 150);
    registry.note_health_regression("counter rose", 150, 160);
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 900 },
    );
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::Unknown(UnknownReason::UseBeforeAdmission)
    );
    let demoted: Vec<&str> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "lifecycle lost")
        .map(|gap| gap.reason.as_str())
        .collect();
    assert!(
        matches!(demoted.as_slice(), [reason] if reason.contains("0 watched no-use edges were demoted")),
        "{demoted:?}"
    );
}

/// R-C51-1: the downgrade replaces an ongoing or frozen watch, blocks
/// every later watch note, and leaves positive history alone; a watch
/// a loss already demoted keeps its loss reason.
#[test]
pub(super) fn use_before_admission_is_a_sticky_downgrade_of_the_watch_only() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
            ("/lib/c.so", 13, AdmissionState::Admitted),
        ],
    );
    for key in &keys {
        registry.note_coverage(CallerId(0), key, CoverageNote::Watched { since_ns: 120 });
    }
    registry.note_bound_witness(CallerId(0), vec![keys[2].clone()], 140);
    registry.publish();
    // a: an ongoing watch is replaced, and no later note restarts one.
    registry.note_use_before_admission(CallerId(0), Some(keys[0].clone()));
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 500 },
    );
    registry.publish();
    // b's watch is a frozen fact; the downgrade still replaces it.
    registry.note_watch_end("stopped", 400);
    registry.publish();
    registry.note_use_before_admission(CallerId(0), Some(keys[1].clone()));
    registry.note_use_before_admission(CallerId(0), Some(keys[2].clone()));
    registry.publish();
    let unknown = UseCoverage::Unknown(UnknownReason::UseBeforeAdmission);
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        unknown
    );
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
        unknown
    );
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[2])),
        UseCoverage::Witnessed { first_ns: 140 }
    );
}

#[test]
pub(super) fn an_explicit_unknown_note_never_overrides_positive_history() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
        ],
    );
    registry.note_bound_witness(CallerId(0), vec![keys[0].clone()], 140);
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Unknown(UnknownReason::AttachFailed),
    );
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Watched { since_ns: 120 },
    );
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Unknown(UnknownReason::CapacityLimited("caller_pairs")),
    );
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::Witnessed { first_ns: 140 }
    );
    let b = registry.coverage(edge_of(&registry, CallerId(0), &keys[1]));
    assert_eq!(
        b,
        UseCoverage::Unknown(UnknownReason::CapacityLimited("caller_pairs"))
    );
    // Re-attached later: watched again from the new instant.
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Watched { since_ns: 300 },
    );
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
        UseCoverage::WatchedNoUse {
            since_ns: 300,
            until_ns: None
        }
    );
}

#[test]
pub(super) fn coverage_notes_never_invent_edges() {
    let mut registry = registry();
    let key = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 77),
        Some("sha0077".into()),
    );
    registry.note_bound_witness(CallerId(0), vec![key.clone()], 100);
    registry.note_coverage(CallerId(0), &key, CoverageNote::Watched { since_ns: 100 });
    registry.publish();
    assert!(registry.module_id_for(&key).is_none());
    assert_eq!(registry.edge_count(), 0);
    assert_eq!(
        registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "usage coverage without mapping evidence")
            .count(),
        1,
        "one gap for the (caller, module) pair, however many notes",
    );
}

#[test]
pub(super) fn a_later_admission_replaces_a_first_pass_refusal_with_history() {
    // I2: the attach set may admit a module a first pass refused. The
    // registry follows its verdict (rising only), keeps the change as
    // history plus a gap, and never shows an instrumented module as
    // refused.
    let mut registry = registry();
    let mut refused = module_info("/lib/nss.so", 12, AdmissionState::Refused);
    refused.admission_endpoints = None;
    refused.admission_reasons = vec!["needs 544 more endpoints".into()];
    let key = refused.key.clone();
    registry.note_mapping(CallerId(0), 50, refused.clone(), 100);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    assert_eq!(registry.endpoints_total(), 0);
    let mut admitted = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
    admitted.admission_endpoints = Some(544);
    registry.note_mapping(CallerId(0), 50, admitted, 200);
    registry.publish();
    let module = registry.module(id).unwrap();
    assert_eq!(module.admission, AdmissionState::Admitted);
    assert_eq!(module.admission_endpoints, Some(544));
    assert!(module.admission_reasons.is_empty());
    assert_eq!(
        module.admission_history,
        vec![AdmissionChange {
            from: AdmissionState::Refused,
            to: AdmissionState::Admitted,
            at_ns: 200,
        }]
    );
    assert_eq!(registry.endpoints_total(), 544);
    let changes: Vec<&RegistryGap> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "module admission changed")
        .collect();
    assert_eq!(changes.len(), 1, "{:?}", registry.gaps());
    assert_eq!(changes[0].module, Some(id));
    assert!(
        changes[0].reason.contains("from refused to admitted"),
        "{}",
        changes[0].reason
    );
    // Never demoted: a later refusal leaves the admitted verdict.
    registry.note_mapping(CallerId(0), 50, refused, 300);
    registry.publish();
    let module = registry.module(id).unwrap();
    assert_eq!(module.admission, AdmissionState::Admitted);
    assert_eq!(module.admission_history.len(), 1);
    assert_eq!(registry.endpoints_total(), 544);
    // Unresolved rises to a verdict too.
    let mut unresolved = module_info("/lib/u.so", 13, AdmissionState::Unresolved);
    unresolved.admission_endpoints = None;
    let ukey = unresolved.key.clone();
    registry.note_mapping(CallerId(0), 50, unresolved, 100);
    registry.publish();
    let mut refused_u = module_info("/lib/u.so", 13, AdmissionState::Refused);
    refused_u.admission_endpoints = None;
    registry.note_mapping(CallerId(0), 50, refused_u, 400);
    registry.publish();
    let module = registry
        .module(registry.module_id_for(&ukey).unwrap())
        .unwrap();
    assert_eq!(module.admission, AdmissionState::Refused);
    assert_eq!(module.admission_history[0].from, AdmissionState::Unresolved);
}

#[test]
pub(super) fn the_semantic_census_counts_a_latched_edge_with_claims_as_unknown() {
    // DR-09: the census and the label share one predicate. An edge
    // that held claims and then latched on a same-file double-load
    // reads `unknown (same-file double-load)`, so it counts as an
    // unknown edge too.
    let mut registry = registry();
    let info = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
    let key = info.key.clone();
    registry.note_mapping(CallerId(0), 50, info, 100);
    registry.observe_semantic(
        CallerId(0),
        &key,
        SemanticCall {
            function: "C_SignInit".into(),
            rv: 0,
            session: 7,
            mechanism: 0x000d,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns: 110,
            ..SemanticCall::default()
        },
    );
    registry.publish();
    assert_eq!(registry.semantic_unknown_edges(), 0);
    let mut latched = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
    latched.double_loaded = true;
    registry.note_mapping(CallerId(0), 50, latched, 200);
    registry.publish();
    let id = registry.module_id_for(&key).unwrap();
    let state = registry
        .edge(CallerId(0), id)
        .unwrap()
        .semantics
        .as_ref()
        .unwrap();
    assert!(state.has_claims(), "retained claims stand as history");
    assert_eq!(
        state.label(),
        crate::semantics_edge::SEMANTIC_UNKNOWN_DOUBLE_LOAD
    );
    assert_eq!(registry.semantic_unknown_edges(), 1);
}

#[test]
pub(super) fn a_watch_never_starts_before_the_last_health_regression() {
    // I2 (review): a regression is timestamped. A watch noted after
    // it — in a later batch or later in the same batch — covers only
    // the clean interval from the regression on; a watch staged
    // before it in the same batch is demoted with the others.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
            ("/lib/c.so", 13, AdmissionState::Admitted),
        ],
    );
    registry.note_health_regression("CALLER_EVIDENCE rose", 200, 200);
    registry.publish();
    // A later batch, a watch whose start predates the regression.
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 150 },
    );
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::WatchedNoUse {
            since_ns: 200,
            until_ns: None
        }
    );
    // One batch: a watch, the regression, then another watch.
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Watched { since_ns: 250 },
    );
    registry.note_health_regression("COOKIE_CTL.unavailable rose", 300, 300);
    registry.note_coverage(
        CallerId(0),
        &keys[2],
        CoverageNote::Watched { since_ns: 260 },
    );
    registry.publish();
    assert!(matches!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
        UseCoverage::Unknown(UnknownReason::Loss(_))
    ));
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[2])),
        UseCoverage::WatchedNoUse {
            since_ns: 300,
            until_ns: None
        }
    );
    // The earlier watch was demoted by the second regression too.
    assert!(matches!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::Unknown(UnknownReason::Loss(_))
    ));
}

#[test]
pub(super) fn an_ignored_lower_verdict_is_disclosed_in_bounded_reasons() {
    let mut registry = registry();
    let key = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    )
    .remove(0);
    let id = registry.module_id_for(&key).unwrap();
    for pass in 0..(MAX_ADMISSION_REASONS + 4) {
        let mut lower = module_info("/lib/a.so", 11, AdmissionState::Refused);
        lower.admission_reasons = vec![format!("refusal {}", pass % (MAX_ADMISSION_REASONS + 2))];
        registry.note_mapping(CallerId(0), 50, lower, 200);
        registry.publish();
    }
    let module = registry.module(id).unwrap();
    assert_eq!(module.admission, AdmissionState::Admitted);
    assert!(module.admission_history.is_empty());
    assert_eq!(module.admission_reasons.len(), MAX_ADMISSION_REASONS);
    assert!(
        module.admission_reasons[0].contains("refused (refusal 0)")
            && module.admission_reasons[0].contains("not applied"),
        "{:?}",
        module.admission_reasons
    );
    let distinct: BTreeSet<&String> = module.admission_reasons.iter().collect();
    assert_eq!(distinct.len(), module.admission_reasons.len(), "no repeats");
}

#[test]
pub(super) fn a_counting_note_for_an_unadmitted_module_is_refused_with_one_gap() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/r.so", 12, AdmissionState::Refused)],
    );
    for _ in 0..3 {
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Counted { since_ns: 110 },
        );
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 110 },
        );
        registry.publish();
    }
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::Unknown(UnknownReason::NotAdmitted)
    );
    let gaps = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "coverage for an unadmitted module")
        .count();
    assert_eq!(gaps, 1, "{:?}", registry.gaps());
    // The module is in the registry: its gap names it by id, and the
    // reason carries no key suffix.
    assert!(
        registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "coverage for an unadmitted module")
            .all(|gap| gap.module.is_some() && !gap.reason.contains("[module key")),
        "{:?}",
        registry.gaps()
    );
}

#[test]
pub(super) fn coverage_gaps_are_remembered_once_per_caller_and_module() {
    let mut registry = registry();
    let ghost = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 77),
        Some("sha0077".into()),
    );
    let other = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 78),
        Some("sha0078".into()),
    );
    for _ in 0..5 {
        registry.note_coverage(CallerId(0), &ghost, CoverageNote::Watched { since_ns: 100 });
        registry.note_coverage(CallerId(1), &ghost, CoverageNote::Watched { since_ns: 100 });
        registry.note_coverage(CallerId(0), &other, CoverageNote::Watched { since_ns: 100 });
        registry.publish();
    }
    let gaps = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "usage coverage without mapping evidence")
        .count();
    assert_eq!(gaps, 3, "one per (caller, module): {:?}", registry.gaps());
    assert_eq!(registry.gap_repeats(), &[1, 1, 1]);
}

#[test]
pub(super) fn a_witness_before_a_complete_absence_unload_survives_it() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_bound_witness(CallerId(0), vec![keys[0].clone()], 140);
    registry.publish();
    let id = registry.module_id_for(&keys[0]).unwrap();
    registry.note_module_absent(CallerId(0), id, true, 150);
    registry.publish();
    assert_eq!(
        registry.module(id).unwrap().lifecycle,
        ModuleLifecycle::Unloaded
    );
    let edge = edge_of(&registry, CallerId(0), &keys[0]);
    assert_eq!(edge.mapping, MappingState::Ended);
    assert_eq!(
        registry.coverage(edge),
        UseCoverage::Witnessed { first_ns: 140 }
    );
}

#[test]
pub(super) fn ending_watches_freezes_intervals_and_starts_no_new_watch() {
    // C3 closure 1: stopping the producer ends every watch at the last
    // proven-clean instant; the interval stays a frozen fact.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[
            ("/lib/a.so", 11, AdmissionState::Admitted),
            ("/lib/b.so", 12, AdmissionState::Admitted),
            ("/lib/c.so", 13, AdmissionState::Admitted),
        ],
    );
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 100 },
    );
    // A watch no clean instant proved after its start.
    registry.note_coverage(
        CallerId(0),
        &keys[1],
        CoverageNote::Watched { since_ns: 400 },
    );
    registry.note_watch_end("stopped before a clean read", 300);
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: Some(300)
        }
    );
    assert_eq!(
        registry.entry_observation(edge_of(&registry, CallerId(0), &keys[0])),
        EntryObservation::Observed
    );
    assert!(matches!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
        UseCoverage::Unknown(UnknownReason::Loss(reason)) if reason.contains("clean read")
    ));
    // Nothing starts or overwrites a frozen interval afterwards.
    for note in [
        CoverageNote::Watched { since_ns: 500 },
        CoverageNote::Unknown(UnknownReason::NotAttached),
    ] {
        registry.note_coverage(CallerId(0), &keys[0], note.clone());
        registry.note_coverage(CallerId(0), &keys[2], note.clone());
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::WatchedNoUse {
                since_ns: 100,
                until_ns: Some(300)
            },
            "{note:?}"
        );
        assert!(
            !matches!(
                registry.coverage(edge_of(&registry, CallerId(0), &keys[2])),
                UseCoverage::WatchedNoUse { .. }
            ),
            "no watch starts after the end: {note:?}"
        );
    }
    // A regression whose window starts after the frozen end leaves it.
    registry.note_health_regression("EVIDENCE rose", 350, 360);
    registry.publish();
    assert_eq!(
        registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
        UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: Some(300)
        }
    );
}

#[test]
pub(super) fn a_regression_demotes_its_interval_and_restarts_only_from_the_detecting_read() {
    // C3 closure 2: the demoted interval stays demoted; a new interval
    // may start only from the detecting read, never inside the window
    // (baseline..detection) where the drop happened.
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    let edge =
        |registry: &CallerRegistry| registry.coverage(edge_of(registry, CallerId(0), &keys[0]));
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 100 },
    );
    registry.note_health_regression("EVIDENCE[3] rose", 125, 160);
    registry.publish();
    assert!(matches!(
        edge(&registry),
        UseCoverage::Unknown(UnknownReason::Loss(_))
    ));
    // An Unknown note does not overwrite the demotion's reason.
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Unknown(UnknownReason::NotAttached),
    );
    registry.publish();
    assert!(matches!(
        edge(&registry),
        UseCoverage::Unknown(UnknownReason::Loss(_))
    ));
    registry.note_coverage(
        CallerId(0),
        &keys[0],
        CoverageNote::Watched { since_ns: 100 },
    );
    registry.publish();
    assert_eq!(
        edge(&registry),
        UseCoverage::WatchedNoUse {
            since_ns: 160,
            until_ns: None
        },
        "a new interval starts at the detecting read, not the baseline"
    );
}

/// A registration landing after its pair's physical use drained
/// re-examines the pair: the insert dirties it, so the earlier
/// physical use is disclosed even though no edge moved.
#[test]
pub(super) fn late_registration_after_drained_physical_use_discloses_the_gap() {
    use crate::discovery::caller_registry::NativeDomainId;
    use crate::discovery::caller_registry::instance_input::{AdmittedInstance, InstanceKey};
    use crate::discovery::instances::InstanceId;

    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_counted_use(None, CallerId(0), &keys[0], 3, 100, 100, 0);
    registry.publish();
    assert!(registry.gaps().is_empty(), "no registration yet, so no gap");
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let key = InstanceKey::scripted(
        domain,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 9,
            exec_id: 1,
        },
        InstanceId::from_raw(9),
        keys[0].clone(),
    );
    registry.note_instance(AdmittedInstance::scripted_at(key, CallerId(0), 500));
    registry.publish();
    assert!(
        registry.gaps().iter().any(|gap| gap.subject
            == "physical provider use preceded first observed semantic registration"),
        "the earlier physical use is disclosed: {:?}",
        registry.gaps()
    );
}

/// The pass clock expires rose marks without a clearing sweep:
/// entries observed in one publication read active, then quiet
/// after an entries-free publication.
#[test]
pub(super) fn entry_rose_marks_expire_at_the_next_publication() {
    let mut registry = registry();
    let keys = mapped(
        &mut registry,
        CallerId(0),
        &[("/lib/a.so", 11, AdmissionState::Admitted)],
    );
    registry.note_counted_use(None, CallerId(0), &keys[0], 3, 145, 145, 0);
    registry.publish();
    assert!(
        registry.entry_rose_this_pass(edge_of(&registry, CallerId(0), &keys[0])),
        "entries observed this publication read active"
    );
    registry.publish();
    assert!(
        !registry.entry_rose_this_pass(edge_of(&registry, CallerId(0), &keys[0])),
        "the mark expires after an entries-free publication"
    );
}
