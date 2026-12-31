//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Member-stop proof charging: each member file's proof meter is
//! charged to the engine budget as its open ends; a refused charge
//! stops the walk, and every mapped file the walk never reaches
//! files the named first-use gap (never a silent drop). A reached file
//! that cannot be opened or proven files the same gap; a test-only seam
//! injects those failures without privileges.
use super::*;
use p11scope_ebpf_common::MemberFileKey;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// A failure injected into one member file's open.
#[derive(Clone, Copy)]
enum Injected {
    /// The open fails (an EACCES-like refusal).
    OpenFails,
    /// The open yields a write-only regular file, so the proof's read
    /// fails (an I/O doubt).
    ProofFails,
}

/// Injected failures by file identity (fixture files are unique).
static INJECTED: Mutex<BTreeMap<(u64, u64), Injected>> = Mutex::new(BTreeMap::new());

/// The seam `open_exec_row` consults first: `None` opens normally.
pub(in crate::discovery::engine) fn injected_open(
    key: MemberFileKey,
) -> Option<Result<(std::fs::File, scopekit_identity::file::reading::FileReading), String>> {
    let injected = *INJECTED.lock().unwrap().get(&(key.dev, key.ino))?;
    Some(match injected {
        Injected::OpenFails => Err("injected member open refusal".to_string()),
        Injected::ProofFails => write_only_file(),
    })
}

/// A write-only regular file: its metadata reads, its bytes never do.
fn write_only_file() -> Result<
    (
        std::fs::File,
        scopekit_identity::file::reading::FileReading,
    ),
    String,
> {
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let path = dir.path().join("write-only");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| error.to_string())?;
    let reading = scopekit_identity::file::reading::read_open_file(&file)
        .map_err(|error| error.to_string())?;
    Ok((file, reading))
}

/// Whether the capture carries the learned first-use gap row.
fn first_use_gap_filed(engine: &Engine) -> bool {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .any(|skip| {
            skip.name == "learned provider file"
                && skip.reason == crate::report_reasons::LEARNED_FIRST_RUN_REASON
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

/// Fix9: a reached neighbor row that cannot be opened (or whose proof
/// fails on I/O) may be a provider, so the member files the named gap
/// and counts an unproven resume; the healthy twin proves and holds the
/// provider with no gap.
#[test]
fn member_stop_unopened_or_unproven_row_files_the_gap() {
    for injected in [None, Some(Injected::OpenFails), Some(Injected::ProofFails)] {
        let (fixture, _view, _module, _pins) = loaded_seed_provider();
        let pid = fixture.child.id();
        let runner = fixture._dir.path().join("seed-runner");
        let library = fixture._dir.path().join("seed-provider.so");
        stop_member_for_test(pid);
        let runner_key = member_exec_key_for_test(pid, &runner);
        let provider_key = member_exec_key_for_test(pid, &library);
        let failing = (provider_key.dev, provider_key.ino);
        if let Some(injected) = injected {
            INJECTED.lock().unwrap().insert(failing, injected);
        }
        let mut io = ScriptedMemberStops::default();
        io.rows
            .insert(pid, member_stop_row(pid, &runner, runner_key));
        let mut engine = member_stop_engine();
        let mut session = ScriptedSession::default();
        engine.service_member_stops(&mut io, &mut session, Some(10));
        INJECTED.lock().unwrap().remove(&failing);
        let failed = injected.is_some();
        let stats = engine.member_stop_stats_for_test();
        assert_eq!(
            (stats.provider_holds, stats.unproven_resumes),
            (u64::from(!failed), u64::from(failed)),
            "failed={failed}: {stats:?}"
        );
        assert!(io.cleared.contains(&runner_key), "{failed}: runner proven");
        assert!(
            !io.cleared.contains(&provider_key),
            "{failed}: the provider never clears"
        );
        assert_eq!(first_use_gap_filed(&engine), failed, "{failed}");
        if failed {
            assert!(member_resumed_for_test(pid), "the member runs again");
        }
    }
}
