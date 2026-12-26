//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Loss-render tests: lower bounds, START-only freshness, fault evidence.

use super::*;

#[test]
fn counter_kernel_failure_discloses_the_attempt_on_fresh_and_stale_rows() {
    let (_file, plan, pins) = fixture();
    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let mut capture = CounterCapture::new(CounterMode::Counts, LIMITS, pool.reserver());
    let unknown = KernelEvidence {
        unknown_cells: 0x3fff,
        ..Default::default()
    };
    for (calls, failed, retained, status, failure) in [
        (5, true, 5, "fresh", None),
        (7, false, 7, "fresh", None),
        (9, true, 7, "stale", Some("kernel_evidence")),
        (11, false, 11, "fresh", None),
    ] {
        let kernel = if failed {
            unknown
        } else {
            KernelEvidence {
                nest_suppressed: calls,
                ..Default::default()
            }
        };
        let snapshot = capture.fresh_with(&plan, &pins, |plan, _, _, reserve| {
            let mut read = read_with_health(
                plan,
                CounterMode::Counts,
                1,
                calls,
                CounterHealth::default(),
                kernel,
                reserve,
            );
            read.set_gaps(CounterGaps {
                kernel_failed: failed,
                ..Default::default()
            });
            Ok(read)
        });
        let snapshot = CaptureSnapshot::from_counter(snapshot).unwrap();
        assert_eq!(snapshot.reports()[0].calls, retained);
        assert_eq!(snapshot.kernel_evidence(), kernel);
        assert_eq!(snapshot.has_counter_gap(), failed);
        let record = snapshot.counter_collection().unwrap();
        assert_eq!(record["status"], status);
        assert_eq!(record["failure"], serde_json::json!(failure));
        let gaps = serde_json::json!({
            "failed_slots": 0, "health_failed": false, "kernel_failed": true
        });
        assert_eq!(record.get("bank_gaps"), failed.then_some(&gaps));
        let mut evidence = crate::render::tests::evidence();
        evidence.verdict();
        crate::render::apply_counter_snapshot(&mut evidence, &snapshot);
        assert_eq!(
            evidence.completeness,
            if failed { "PARTIAL" } else { "COMPLETE" }
        );
    }
}

#[test]
fn zero_snapshot_fallbacks_mark_both_nesting_cells_unknown() {
    let mut fixture = ConsumerFixture::new();
    let counter = fixture
        .collection
        .terminal_with(
            &fixture.plan,
            &fixture.pins,
            false,
            Ok(Some(())),
            |(), _, _, _, _| Err(ReadStage::Rvs),
            || unreachable!(),
            std::num::NonZeroU64::new(1).unwrap(),
            || anyhow::bail!("no terminal kernel sample"),
        )
        .unwrap();
    let legacy = CaptureSnapshot::degraded_legacy("legacy_kernel", "no legacy sample".into());
    for snapshot in [&counter, &legacy] {
        assert_eq!(
            snapshot.kernel_evidence(),
            KernelEvidence {
                unknown_cells: 0x3fff,
                ..Default::default()
            }
        );
        assert!(snapshot.reports().is_empty());
        assert!(snapshot.counter_collection().is_none());
    }
    assert_eq!(counter.snapshot_failure(), Some("read_rvs"));
    assert!(counter.legacy_collection().is_none());
    let legacy = legacy.legacy_collection().unwrap();
    let names = legacy["unknown_evidence"].as_array().unwrap();
    assert_eq!(names.len(), 14);
    assert_eq!(names[12], "nest_suppressed");
    assert_eq!(names[13], "nest_untracked");
}

#[test]
fn legacy_projection_preserves_unknown_nesting_in_both_lanes() {
    let (_file, plan, pins) = fixture();
    for (profile, internal_absent) in [(false, false), (true, false), (false, true), (true, true)] {
        let kernel = KernelEvidence {
            unknown_cells: 0x3001,
            ..Default::default()
        };
        let slots = crate::metrics::LegacySlotGaps {
            internal_absent,
            ..Default::default()
        };
        let gaps = super::super::legacy_read::gaps(slots, &kernel, plan.slots.len() as u64);
        assert_eq!(gaps.unknown_evidence, 0x3001);
        assert_eq!(gaps.slots.unread_internal, u64::from(internal_absent));
        let snapshot = CaptureCollection::new(None)
            .terminal_with(
                &plan,
                &pins,
                profile,
                Ok(None::<()>),
                |(), _, _, _, _| unreachable!(),
                || Ok((Vec::new(), kernel, gaps)),
                std::num::NonZeroU64::new(1).unwrap(),
                || unreachable!(),
            )
            .unwrap();
        // Only metrics excludes ring loss. Both lanes retain both nesting bits.
        let mut names = vec!["nest_suppressed", "nest_untracked"];
        if profile {
            names.insert(0, "ring_loss");
        }
        assert_eq!(
            snapshot.kernel_evidence().unknown_cells,
            if profile { 0x3001 } else { 0x3000 }
        );
        assert!(snapshot.has_legacy_gap());
        assert_eq!(
            snapshot.legacy_collection().unwrap(),
            serde_json::json!({
                "unread_stats": 0,
                "rv_failed": false,
                "unread_internal": u64::from(internal_absent),
                "unknown_evidence": names,
            })
        );
        let mut evidence = crate::render::tests::evidence();
        evidence.verdict();
        crate::render::apply_legacy_gaps(&mut evidence, &snapshot);
        assert_eq!(evidence.completeness, "PARTIAL");
        assert_eq!(
            evidence.gap_classes.observation.causes,
            ["legacy_collection"]
        );
    }
}

#[test]
fn counter_rv_lower_bound_renders_in_text_and_json_evidence() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    let fresh = fixture
        .fresh(CounterMode::Counts, 1, 5, None)
        .expect("exact reads stay exact");
    assert!(
        fresh
            .counter_collection()
            .unwrap()
            .get("rv_lower_bound")
            .is_none()
    );
    assert!(
        !fresh
            .counter_summary()
            .expect("an exact read has a summary")
            .contains("lower bound")
    );
    assert!(!fresh.has_counter_gap());
    let exhausted = fixture
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::RvLowerBound))
        .expect("an rv-exhausted read still publishes its rows");
    let collection = exhausted.counter_collection().unwrap();
    assert_eq!(collection["status"], "fresh");
    assert_eq!(collection["rv_lower_bound"], true);
    assert!(
        exhausted
            .counter_summary()
            .expect("an exhausted read has a summary")
            .contains("lower bound"),
        "the text summary must name the lower bound in plain words"
    );
    assert!(exhausted.has_counter_gap());
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &exhausted);
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// A failed acquisition must not relabel the retained rows: the stale
/// snapshot keeps the lower bound of the read that produced its rows,
/// not the failed attempt's. Here the rows came from an exhausted read
/// and the failed attempt never produced a read at all.
#[test]
fn stale_acquire_failure_keeps_the_rows_own_lower_bound() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture
        .fresh(CounterMode::Counts, 1, 5, Some(ConsumerFault::RvLowerBound))
        .expect("an rv-exhausted read still publishes its rows");
    let stale = fixture
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::ReadRvs))
        .expect("a failed acquisition must publish stale, never blank");
    assert_eq!(stale.reports()[0].calls, 5);
    assert!(stale.has_counter_gap());
    assert_eq!(
        stale.counter_collection().unwrap(),
        serde_json::json!({
            "mode": "counts",
            "generation": 1,
            "read_window": {"started_ns": 10, "finished_ns": 20},
            "status": "stale",
            "health": null,
            "discontinuity": false,
            "failure": "read_rvs",
            "rv_lower_bound": true,
        })
    );
    assert!(
        stale
            .counter_summary()
            .expect("a stale snapshot has a summary")
            .contains("lower bound"),
        "the text summary must keep the rows' lower bound in plain words"
    );
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &stale);
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// A START-only loss stays fresh and never reports a routing
/// failure; a genuinely misrouted bank still publishes last-good
/// stale with the named routing failure.
#[test]
fn start_only_loss_stays_fresh_while_misroute_stays_stale() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let fresh = fixture
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::StartLoss))
        .expect("a START-only loss must stay fresh");
    let collection = fresh.counter_collection().unwrap();
    assert_eq!(collection["status"], "fresh");
    assert!(collection["failure"].is_null());
    assert_eq!(fresh.kernel_evidence().start_insert_failures, 3);
    assert_eq!(fresh.kernel_evidence().ring_loss, 0);
    assert_eq!(fresh.reports()[0].calls, 9);
    let mut routed = ConsumerFixture::new();
    routed.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let stale = routed
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::BankRouting))
        .expect("a misrouted bank must publish stale, never blank");
    assert_eq!(stale.counter_collection().unwrap()["status"], "stale");
    assert_eq!(
        stale.counter_collection().unwrap()["failure"],
        "bank_routing"
    );
    assert_eq!(stale.reports()[0].calls, 5);
}

/// A fatal fault plus counted loss publishes last-good stale with
/// the named failure while keeping the evidence: the failed read
/// contributes no rows.
#[test]
fn quarantined_fault_with_loss_publishes_last_good_stale_and_keeps_evidence() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let stale = fixture
        .fresh(
            CounterMode::Counts,
            1,
            9,
            Some(ConsumerFault::BankQuarantinedWithLoss),
        )
        .expect("a quarantined bank must publish stale, never blank");
    assert_eq!(stale.reports()[0].calls, 5);
    // The fixture rows run entered = returned + 1, so last good
    // carries one in-flight call; the failed read adds nothing.
    assert_eq!(stale.reports()[0].in_flight, 1);
    let collection = stale.counter_collection().unwrap();
    assert_eq!(collection["status"], "stale");
    assert_eq!(collection["failure"], "bank_quarantined");
    assert_eq!(collection["mode"], "counts");
    assert_eq!(collection["generation"], 1);
    assert_eq!(stale.kernel_evidence().ring_loss, 7);
    assert_eq!(stale.kernel_evidence().start_insert_failures, 3);
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &stale);
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// Every kind of cause, alone and together, at the three places a report is
/// judged: during the capture, and at its end with and without the drain proof.
#[test]
fn the_verdict_of_every_kind_of_cause_is_fixed() {
    use crate::render::{Evidence, QuiescenceState, StopQuiescence};
    let (_file, plan, pins) = fixture();
    let stale = {
        let mut fixture = crate::metrics::ConsumerFixture::new();
        fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
        let fault = Some(crate::metrics::ConsumerFault::BankGaps);
        fixture.fresh(CounterMode::Counts, 1, 8, fault).unwrap()
    };
    let legacy = CaptureCollection::new(None)
        .fresh_with(
            &plan,
            &pins,
            true,
            Ok(None::<()>),
            |(), _, _, _, _| panic!("ordinary Session must not use counter reader"),
            || {
                let gaps = LegacyReadGaps {
                    slots: crate::metrics::LegacySlotGaps {
                        unread_stats: 2,
                        rv_failed: false,
                        unread_internal: 0,
                        internal_absent: false,
                    },
                    unknown_evidence: 0,
                };
                Ok((Vec::new(), KernelEvidence::default(), gaps))
            },
            std::num::NonZeroU64::new(1).unwrap(),
            || Ok(KernelEvidence::default()),
        )
        .unwrap();
    let unread =
        CaptureSnapshot::degraded_counter("read_rvs", KernelEvidence::default(), "x".into());
    let unread_legacy = CaptureSnapshot::degraded_legacy("legacy_slots", "x".into());

    // The stages: during the capture; sealed with the drain proven; sealed without.
    let judge = |edit: fn(&mut Evidence), snapshots: &[&CaptureSnapshot], stage: Option<bool>| {
        let mut ev = crate::render::tests::evidence();
        edit(&mut ev);
        ev.verdict();
        if let Some(proven) = stage {
            ev.apply_stop_quiescence(StopQuiescence {
                state: if proven {
                    QuiescenceState::Proven
                } else {
                    QuiescenceState::Unproven
                },
                post_q_events: false,
                post_q_discovery: false,
            });
            ev.settle_terminal(true);
        }
        for snapshot in snapshots {
            crate::render::apply_counter_snapshot(&mut ev, snapshot);
            crate::render::apply_legacy_gaps(&mut ev, snapshot);
            crate::render::apply_snapshot_failure(&mut ev, snapshot);
        }
        format!(
            "{} {} {}",
            ev.completeness,
            ev.verdict_detail,
            ev.gap_classes.observation.causes.join(",")
        )
    };
    let none: fn(&mut Evidence) = |_| {};
    let names_only: fn(&mut Evidence) = |ev| ev.discovery.conflicts = 1;
    let lost: fn(&mut Evidence) = |ev| ev.event_loss = 1;
    let cases: [(&str, fn(&mut Evidence), &[&CaptureSnapshot], [&str; 3]); 9] = [
        (
            "clean",
            none,
            &[],
            [
                "COMPLETE clean_but_unproven ",
                "COMPLETE clean_proven ",
                "PARTIAL clean_but_unproven ",
            ],
        ),
        (
            "attribution only",
            names_only,
            &[],
            ["PARTIAL attribution_only "; 3],
        ),
        (
            "concrete gap",
            lost,
            &[],
            ["PARTIAL concrete_gap event_loss"; 3],
        ),
        (
            "stale counters",
            none,
            &[&stale],
            ["PARTIAL concrete_gap counter_collection"; 3],
        ),
        (
            "legacy gap",
            none,
            &[&legacy],
            ["PARTIAL concrete_gap legacy_collection"; 3],
        ),
        (
            "failed read",
            none,
            &[&unread],
            ["PARTIAL concrete_gap snapshot_failure"; 3],
        ),
        (
            "legacy gap and failed read in one snapshot",
            none,
            &[&unread_legacy],
            ["PARTIAL concrete_gap legacy_collection,snapshot_failure"; 3],
        ),
        (
            "stale counters and a legacy gap",
            none,
            &[&stale, &legacy],
            ["PARTIAL concrete_gap counter_collection,legacy_collection"; 3],
        ),
        (
            "names only and a failed read",
            names_only,
            &[&unread],
            ["PARTIAL concrete_gap snapshot_failure"; 3],
        ),
    ];
    for (name, edit, snapshots, expected) in cases {
        let got = [None, Some(true), Some(false)].map(|stage| judge(edit, snapshots, stage));
        assert_eq!(got, expected.map(String::from), "{name}");
    }
}
