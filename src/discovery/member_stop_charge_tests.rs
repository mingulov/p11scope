//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Member-stop proof charging: each member file's proof meter is
//! charged to the engine budget as its open ends; a refused charge
//! stops the walk, and every mapped file the walk never reaches
//! files the named first-use gap (never a silent drop).
use super::*;

/// Whether the capture carries the learned first-use gap row.
fn first_use_gap_filed(engine: &Engine) -> bool {
    engine
        .counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .any(|skip| {
            skip.name == "learned provider file" && skip.reason == render::LEARNED_FIRST_RUN_REASON
        })
}

/// The stopping file is the provider: a refused charge keeps its
/// answer (held) and stops the walk before its neighbors, which stay
/// uncleared and file the gap; the healthy twin clears them with no
/// gap.
#[test]
fn member_stop_refused_proof_charge_stops_the_file_walk() {
    for drained in [false, true] {
        let (fixture, _view, _module, _pins) = loaded_seed_provider();
        let pid = fixture.child.id();
        let library = fixture._dir.path().join("seed-provider.so");
        stop_member_for_test(pid);
        let key = member_exec_key_for_test(pid, &library);
        let mut io = ScriptedMemberStops::default();
        io.rows.insert(pid, member_stop_row(pid, &library, key));
        let mut engine = member_stop_engine();
        if drained {
            let spent = engine.budget.work_units_count();
            engine.budget.set_work_ceiling_for_test(spent);
        }
        let mut session = ScriptedSession::default();
        engine.service_member_stops(&mut io, &mut session, Some(10));
        let stats = engine.member_stop_stats_for_test();
        assert_eq!(
            (stats.provider_holds, stats.unproven_resumes),
            (1, u64::from(drained)),
            "drained={drained}: the proven provider keeps its answer"
        );
        let neighbors = io.cleared.iter().any(|cleared| *cleared != key);
        assert_eq!(neighbors, !drained, "{drained}: {:?}", io.cleared);
        assert_eq!(first_use_gap_filed(&engine), drained, "{drained}");
    }
}

/// DS F1: the stopping file is a non-provider (the runner) proved
/// before the charge refuses, so the walk never reaches the mapped
/// provider. The member resumes with nothing held, and the skipped
/// provider files the named gap instead of dropping silently; the
/// healthy twin proves and holds the provider.
#[test]
fn member_stop_refusal_after_a_non_provider_files_the_gap() {
    for drained in [false, true] {
        let (fixture, _view, _module, _pins) = loaded_seed_provider();
        let pid = fixture.child.id();
        let runner = fixture._dir.path().join("seed-runner");
        let library = fixture._dir.path().join("seed-provider.so");
        stop_member_for_test(pid);
        let runner_key = member_exec_key_for_test(pid, &runner);
        let provider_key = member_exec_key_for_test(pid, &library);
        let mut io = ScriptedMemberStops::default();
        io.rows
            .insert(pid, member_stop_row(pid, &runner, runner_key));
        let mut engine = member_stop_engine();
        if drained {
            engine.budget.set_work_ceiling_for_test(0);
        }
        let mut session = ScriptedSession::default();
        engine.service_member_stops(&mut io, &mut session, Some(10));
        let stats = engine.member_stop_stats_for_test();
        assert_eq!(
            (stats.provider_holds, stats.unproven_resumes),
            (u64::from(!drained), u64::from(drained)),
            "drained={drained}: {stats:?}"
        );
        assert!(
            io.cleared.contains(&runner_key),
            "{drained}: the runner was proven"
        );
        assert!(
            !io.cleared.contains(&provider_key),
            "{drained}: the provider never clears"
        );
        assert_eq!(first_use_gap_filed(&engine), drained, "{drained}");
        if drained {
            assert!(member_resumed_for_test(pid), "the member runs again");
        }
    }
}
