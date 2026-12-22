//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine_tests.rs

use super::*;

/// A between-builds newest-count upsert (same enrolled shape, new
/// counts, same row count) must disable reuse: the First candidate
/// was built from the older text, so the Final candidate rebuilds
/// and both twins commit the newest text.
#[test]
fn between_builds_newest_count_upsert_disables_candidate_reuse() {
    use crate::discovery::engine::skip_dedup::DeferralReason;
    let child = spawn_sleep();
    let pid = child.pid();
    let (mut reused, _dir_a) = engine_over_cgroup_naming(&[pid]);
    let (mut full, _dir_b) = engine_over_cgroup_naming(&[pid]);
    reused.set_enable_candidate_reuse_for_test(true);
    full.set_enable_candidate_reuse_for_test(false);
    reused.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    full.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session_a = ScriptedSession::with_records([], 0);
    let mut session_b = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
    apply_ordinary_batch(&mut full, &mut session_b, vec![]).unwrap();
    assert_eq!(reused.view_table.views.len(), 1);
    assert_eq!(full.view_table.views.len(), 1);
    // Control: without a between-builds upsert the stable refresh reuses.
    let reused_calls = reused.apply_knobs.inventory_candidate_calls_for_test;
    assert!(reused.request_refresh(pid, None));
    apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
    assert_eq!(
        reused.apply_knobs.inventory_candidate_calls_for_test - reused_calls,
        1,
        "a stable refresh builds only the First candidate"
    );
    // File the older count on both engines, then stage the newer
    // count of the same shape between the next tick's builds.
    let older = DeferralReason::NewcomerIsolation {
        pending: 3,
        admitted: 2,
        limit: 4,
    };
    let newer = DeferralReason::NewcomerIsolation {
        pending: 5,
        admitted: 4,
        limit: 4,
    };
    reused.mark_deferral("live discovery tick", older);
    full.mark_deferral("live discovery tick", older);
    reused.set_restage_deferral_between_builds_for_test("live discovery tick", newer);
    full.set_restage_deferral_between_builds_for_test("live discovery tick", newer);
    let reused_calls = reused.apply_knobs.inventory_candidate_calls_for_test;
    let full_calls = full.apply_knobs.inventory_candidate_calls_for_test;
    assert!(reused.request_refresh(pid, None));
    assert!(full.request_refresh(pid, None));
    apply_ordinary_batch(&mut reused, &mut session_a, vec![]).unwrap();
    apply_ordinary_batch(&mut full, &mut session_b, vec![]).unwrap();
    assert_eq!(
        reused.apply_knobs.inventory_candidate_calls_for_test - reused_calls,
        2,
        "an in-place newest-count upsert rebuilds First and Final"
    );
    assert_eq!(
        full.apply_knobs.inventory_candidate_calls_for_test - full_calls,
        2,
        "the full twin still builds First and Final"
    );
    let newest = "5 new processes pending; tick admitted 4 for deep scanning (tick limit 4)";
    for (name, engine) in [("reuse", &reused), ("full", &full)] {
        let rows: Vec<&Skipped> = engine
            .publish
            .counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live discovery tick"
                    && skip.reason.contains("new processes pending")
            })
            .collect();
        assert_eq!(rows.len(), 1, "{name}: one newcomer row");
        assert_eq!(
            rows[0].reason, newest,
            "{name}: the Final candidate commits the newest text"
        );
    }
    child.close();
}
