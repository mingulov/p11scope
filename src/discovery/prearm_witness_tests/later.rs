//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Further witness cases.

use super::*;

impl Drop for StderrCapture {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: restore stderr from the saved dup; best effort.
        unsafe {
            libc::fflush(std::ptr::null_mut());
            libc::dup2(self.saved.as_raw_fd(), 2);
        }
    }
}

#[test]
fn witness_sentinel_values_reach_no_render_or_stderr() {
    // P2-5 contract: a planted verdict with distinctive values renders a
    // profile, a JSONL and a trace shape, captures stderr, and none of
    // the values appear anywhere. Near-`u64::MAX` stamps cannot collide
    // with real monotonic clocks.
    let fixture = DiscoveryLifecycleFixture::start();
    let provider = fixture.provider_path().to_path_buf();
    let mut engine = discover_prearm_never_mapped(&fixture, &[provider], false);
    let scope_start = engine
        .prearm_watch
        .prearm
        .scope_start_ns()
        .expect("discover stamps the scope start");
    let mut session = ScriptedSession::default();
    stamp_all_slots(&engine, &mut session, 900);
    let object = watched_object(&engine);
    let sentinel = WitnessProof {
        verdict: FileVerdict::Clear,
        active_ns: u64::MAX - 101,
        scope_start_ns: Some(scope_start),
        walk_started_ns: u64::MAX - 202,
        stamp: scopekit_identity::Stamp::joined(
            u64::MAX - 303,
            scopekit_identity::file::change::Pin::from_parts(u64::MAX - 404, 0, (0, 0)),
            None,
        ),
    };
    plant(&mut engine, object, sentinel);
    let dir = tempfile::tempdir().expect("sentinel dir");
    let stderr_path = dir.path().join("stderr.log");
    let (_capture, _file) = StderrCapture::start(&stderr_path);
    finish(&mut engine, &session, false);
    // Profile: the full discovery evidence as JSON.
    let profile = serde_json::to_string_pretty(&engine.publish.discovery).expect("profile JSON");
    // JSONL: one compact record per line.
    let mut jsonl = String::new();
    for record in &engine.publish.discovery.modules {
        jsonl.push_str(&serde_json::to_string(record).expect("record JSON"));
        jsonl.push('\n');
    }
    // Trace shape: the compact discovery evidence plus the record Debug
    // (what trace headers and diagnostic logs can carry).
    let trace = format!(
        "{}\n{:?}",
        serde_json::to_string(&engine.publish.discovery).expect("trace JSON"),
        engine.publish.discovery.modules,
    );
    drop(_capture);
    let stderr = std::fs::read_to_string(&stderr_path).expect("read stderr");
    for value in [
        sentinel.active_ns,
        sentinel.walk_started_ns,
        sentinel.stamp.numbers().bare_numbers().0,
        sentinel.stamp.numbers().bare_numbers().1,
    ] {
        let decimal = value.to_string();
        for (name, text) in [
            ("profile", profile.as_str()),
            ("jsonl", jsonl.as_str()),
            ("trace", trace.as_str()),
            ("stderr", stderr.as_str()),
        ] {
            assert!(
                !text.contains(&decimal),
                "sentinel {decimal} leaks into {name}"
            );
        }
    }
}

#[test]
fn witness_clear_path_emits_no_sentinel_or_reason() {
    // Clear-path twin of the refusal sentinel above: the planted
    // proof passes every ordering condition, so the record publishes
    // the explicitly empty window list, and the distinctive stamps
    // still reach no render or diagnostic. Distinctive but
    // order-valid: active before the scope start, the walk after
    // attach; real monotonic stamps are large, so these decimals
    // cannot collide with scripted small numbers.
    let fixture = DiscoveryLifecycleFixture::start();
    let provider = fixture.provider_path().to_path_buf();
    let mut engine = discover_prearm_never_mapped(&fixture, &[provider], false);
    let scope_start = engine
        .prearm_watch
        .prearm
        .scope_start_ns()
        .expect("discover stamps the scope start");
    let attached_at = scope_start + 1000;
    let mut session = ScriptedSession::default();
    stamp_all_slots(&engine, &mut session, attached_at);
    let object = watched_object(&engine);
    let mut proof = clean_proof(&engine, object, scope_start, attached_at);
    proof.active_ns = scope_start - 101;
    proof.walk_started_ns = attached_at + 202;
    plant(&mut engine, object, proof);
    let dir = tempfile::tempdir().expect("sentinel dir");
    let stderr_path = dir.path().join("stderr.log");
    let (_capture, _file) = StderrCapture::start(&stderr_path);
    finish(&mut engine, &session, false);
    let published = watched_prearm_record(&engine);
    assert_eq!(published.unobserved_windows, Some(Vec::new()));
    // Profile: the full discovery evidence as JSON.
    let profile = serde_json::to_string_pretty(&engine.publish.discovery).expect("profile JSON");
    // JSONL: one compact record per line.
    let mut jsonl = String::new();
    for record in &engine.publish.discovery.modules {
        jsonl.push_str(&serde_json::to_string(record).expect("record JSON"));
        jsonl.push('\n');
    }
    // Trace shape: the compact discovery evidence plus the record Debug
    // (what trace headers and diagnostic logs can carry).
    let trace = format!(
        "{}\n{:?}",
        serde_json::to_string(&engine.publish.discovery).expect("trace JSON"),
        engine.publish.discovery.modules,
    );
    drop(_capture);
    let stderr = std::fs::read_to_string(&stderr_path).expect("read stderr");
    for value in [proof.active_ns, proof.walk_started_ns] {
        let decimal = value.to_string();
        for (name, text) in [
            ("profile", profile.as_str()),
            ("jsonl", jsonl.as_str()),
            ("trace", trace.as_str()),
            ("stderr", stderr.as_str()),
        ] {
            assert!(
                !text.contains(&decimal),
                "sentinel {decimal} leaks into {name}"
            );
        }
    }
    for reason in KeepReason::all() {
        let word = reason.as_str();
        for (name, text) in [
            ("profile", profile.as_str()),
            ("jsonl", jsonl.as_str()),
            ("trace", trace.as_str()),
            ("stderr", stderr.as_str()),
        ] {
            assert!(!text.contains(word), "reason {word} leaks into {name}");
        }
    }
}
/// The module-only unproven-coverage gaps filed on `engine`, exact.
fn module_only_unproven_gaps(engine: &Engine) -> Vec<crate::render::SkippedOut> {
    engine
        .publish
        .discovery
        .modules_skipped
        .iter()
        .filter(|skip| skip.reason == super::super::module_only::MODULE_ONLY_UNPROVEN_REASON)
        .cloned()
        .collect()
}
/// The mapped fixture's plan carries scan corroboration the module-only
/// lane never performs; normalize plan and records to the production
/// module-only shape (`sources == ["prearm"]`, no loader mapping, never
/// corroborated), keeping whatever windows assembly derives.
fn as_pure_prearm(engine: &mut Engine) {
    for module in &mut engine.publish.plan.modules {
        module.source = "prearm";
        module.corroborated = false;
    }
    for record in &mut engine.publish.discovery.modules {
        record.sources = vec!["prearm"];
        record.first_loaded_by = None;
    }
}
/// Plan-only normalization (records keep their scan shape and windows):
/// the unproved-mapped twin exercises the non-empty-window branch.
fn as_pure_prearm_plan(engine: &mut Engine) {
    for module in &mut engine.publish.plan.modules {
        module.source = "prearm";
        module.corroborated = false;
    }
}
/// The rebuild carve leaves the uncorroborated counter at zero before
/// terminal proof filing; simulate that state so the filing's
/// restore-under-no-proof is the only mover.
fn carved_uncorroborated(engine: &mut Engine) {
    engine.publish.counters.uncorroborated = 0;
    engine.publish.discovery.uncorroborated = 0;
}
#[test]
fn module_only_proved_by_ordering_proof_files_no_gap() {
    let (fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.inputs.module_only = vec![fixture.provider_path().to_path_buf()];
    as_pure_prearm(&mut engine);
    carved_uncorroborated(&mut engine);
    let object = watched_object(&engine);
    let proof = clean_proof(&engine, object, 50, 900);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(Vec::new()));
    assert_eq!(module_only_unproven_gaps(&engine), vec![]);
    assert_eq!(
        engine.publish.counters.uncorroborated, 0,
        "proved stays carved"
    );
    assert_eq!(engine.publish.discovery.uncorroborated, 0);
}
#[test]
fn module_only_unproved_mapped_module_files_named_partial_gap() {
    let (fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.inputs.module_only = vec![fixture.provider_path().to_path_buf()];
    as_pure_prearm_plan(&mut engine);
    carved_uncorroborated(&mut engine);
    let path = watched_prearm_record(&engine).path.clone();
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
    assert_eq!(
        module_only_unproven_gaps(&engine),
        vec![crate::render::SkippedOut {
            name: path,
            reason: super::super::module_only::MODULE_ONLY_UNPROVEN_REASON.to_string(),
        }]
    );
    assert_eq!(
        engine.publish.counters.uncorroborated, 1,
        "unproved restores its uncorroborated count"
    );
    assert_eq!(engine.publish.discovery.uncorroborated, 1);
}
/// The production module-only mapped-at-start shape: the listed file was
/// already mapped when the capture began, assembly suppresses the base
/// window (no scan source), no ordering proof exists, and the module was
/// never observed calling. Absence of a window is not a proof: the
/// named gap files and the uncorroborated count is restored.
#[test]
fn module_only_mapped_at_start_silent_files_gap_and_restores_uncorroborated() {
    let (fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.inputs.module_only = vec![fixture.provider_path().to_path_buf()];
    as_pure_prearm(&mut engine);
    carved_uncorroborated(&mut engine);
    let path = watched_prearm_record(&engine).path.clone();
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(
        record.unobserved_windows, None,
        "suppressed window carries no proof"
    );
    assert_eq!(
        module_only_unproven_gaps(&engine),
        vec![crate::render::SkippedOut {
            name: path,
            reason: super::super::module_only::MODULE_ONLY_UNPROVEN_REASON.to_string(),
        }]
    );
    assert_eq!(engine.publish.counters.uncorroborated, 1);
    assert_eq!(engine.publish.discovery.uncorroborated, 1);
}

/// A clean never-mapped watch without an ordering proof is not a proof
/// in module-only mode (no scan ran to establish never-mapped): the
/// named gap files exactly like the mapped shapes.
#[test]
fn module_only_clean_never_mapped_watch_files_named_partial_gap() {
    let fixture = DiscoveryLifecycleFixture::start();
    let provider = fixture.provider_path().to_path_buf();
    let mut engine = discover_prearm_never_mapped(&fixture, std::slice::from_ref(&provider), false);
    engine.inputs.module_only = vec![provider];
    carved_uncorroborated(&mut engine);
    let mut session = ScriptedSession::default();
    stamp_all_slots(&engine, &mut session, 900);
    let path = watched_prearm_record(&engine).path.clone();
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, None);
    assert_eq!(
        module_only_unproven_gaps(&engine),
        vec![crate::render::SkippedOut {
            name: path,
            reason: super::super::module_only::MODULE_ONLY_UNPROVEN_REASON.to_string(),
        }]
    );
    assert_eq!(engine.publish.counters.uncorroborated, 1);
    assert_eq!(engine.publish.discovery.uncorroborated, 1);
}

#[test]
fn module_only_never_mapped_but_used_files_named_partial_gap() {
    let fixture = DiscoveryLifecycleFixture::start();
    let provider = fixture.provider_path().to_path_buf();
    let mut engine = discover_prearm_never_mapped(&fixture, std::slice::from_ref(&provider), false);
    engine.inputs.module_only = vec![provider];
    carved_uncorroborated(&mut engine);
    let mut session = ScriptedSession::default();
    stamp_all_slots(&engine, &mut session, 900);
    let path = watched_prearm_record(&engine).path.clone();
    let used: BTreeSet<crate::plan::ModuleId> =
        [watched_prearm_record(&engine).id].into_iter().collect();
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&used),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    assert_eq!(
        module_only_unproven_gaps(&engine),
        vec![crate::render::SkippedOut {
            name: path,
            reason: super::super::module_only::MODULE_ONLY_UNPROVEN_REASON.to_string(),
        }]
    );
    assert_eq!(engine.publish.discovery.uncorroborated, 1);
}

#[test]
fn non_module_only_unproved_module_files_no_gap() {
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    as_pure_prearm(&mut engine);
    finish(&mut engine, &session, false);
    assert_eq!(module_only_unproven_gaps(&engine), vec![]);
}

/// A program that maps a listed library in a module-only run, where no child
/// is ever stopped: the run counts as held, so the row names no early use,
/// but the word is partial unless a proof covers the pre-attach time.
#[test]
fn a_program_that_maps_a_listed_library_in_a_module_only_run() {
    use crate::render::EarlyUse;

    for proven in [false, true] {
        let (fixture, mut engine, session, _declared) =
            prearm_mapped_engine_with_declared_stamps(900);
        engine.inputs.module_only = vec![fixture.provider_path().to_path_buf()];
        as_pure_prearm(&mut engine);
        carved_uncorroborated(&mut engine);
        if proven {
            // An owned run proves by its pause hold, never by an ordering
            // verdict: the child stood still across the whole window.
            let hold = crate::discovery::pause::PauseGateHold {
                start_ns: Some(50),
                end_ns: Some(900),
                continuous: true,
            };
            engine.finish_prearm_capture(
                &session,
                crate::render::PrearmWatchEnd::ScopeEnd,
                Some(&std::collections::BTreeSet::new()),
                &[],
                Some(5000),
                &crate::metrics::KernelEvidence::default(),
                0,
                Some(hold),
                true,
                Some(1000),
            );
        } else {
            finish(&mut engine, &session, true);
        }
        let record = watched_prearm_record(&engine);
        assert_eq!(
            record.early_use,
            EarlyUse::Nothing,
            "proven {proven}: held, so no early-use sentence"
        );
        let gaps = module_only_unproven_gaps(&engine);
        assert_eq!(gaps.is_empty(), proven, "proven {proven}");
        let mut told = crate::render::tests::evidence();
        told.discovery = engine.publish.discovery.clone();
        told.verdict();
        let word = if proven { "COMPLETE" } else { "PARTIAL" };
        assert_eq!(told.completeness, word, "proven {proven}");
        let line = crate::render::early_calls_line(&told);
        assert!(line.is_none(), "proven {proven}: no early-use sentence");
    }
}
