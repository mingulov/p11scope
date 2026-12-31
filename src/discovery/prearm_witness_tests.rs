//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Pre-arm witness engine twins (WU-13 P-C phase 2, P2-6): the binding §11
//! list through the real `finish_prearm_capture` with `ScriptedSession` and
//! planted verdicts. Every test asserts exact window lists, never `is_some`.

use super::session_fixture::ScriptedSession;
use super::tests::{
    DiscoveryLifecycleFixture, prearm_mapped_engine_with_declared_stamps, watched_prearm_record,
};
use super::{Engine, WitnessProof};
use crate::attach::prearm_witness::{FileVerdict, KeepReason};
use crate::discovery::identity::PinnedObjectId;
use crate::render::{PrearmWatchEnd, UnobservedReason, UnobservedWindow};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Today's exact window for the mapped helper (scope 50, stamps 900).
fn pre_attach_window_50_900() -> Vec<UnobservedWindow> {
    vec![UnobservedWindow {
        start_ns: 50,
        end_ns: 900,
        reason: UnobservedReason::PreAttach,
    }]
}

/// The standard terminal finish.
fn finish(engine: &mut Engine, session: &ScriptedSession, owned_run: bool) {
    engine.finish_prearm_capture(
        session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        owned_run,
        None,
    );
}

/// The stamp of `pin`'s size and change time under other numbers.
fn moved(
    dev: u64,
    ino: u64,
    pin: scopekit_identity::file::change::Pin,
    born: Option<std::time::SystemTime>,
) -> scopekit_identity::Stamp {
    let (_, size, ctime) = pin.parts();
    scopekit_identity::Stamp::joined(
        dev,
        scopekit_identity::file::change::Pin::from_parts(ino, size, ctime),
        born,
    )
}

/// A clean proof input for `object` with the pin's held-fd identity
/// mirrored (the condition-4 join domain), the witness active before the
/// scope start and the walk after attach.
fn clean_proof(
    engine: &Engine,
    object: PinnedObjectId,
    scope_start: u64,
    attached_at: u64,
) -> WitnessProof {
    use std::os::unix::fs::MetadataExt as _;
    let meta = engine
        .publish
        .pinned
        .file_for(object)
        .expect("pin holds an fd")
        .metadata()
        .expect("fstat the held fd");
    WitnessProof {
        verdict: FileVerdict::Clear,
        active_ns: scope_start - 10,
        scope_start_ns: Some(scope_start),
        walk_started_ns: attached_at + 1,
        stamp: scopekit_identity::Stamp::joined(
            meta.dev(),
            engine
                .publish
                .pinned
                .pin_for(object)
                .expect("pin holds a baseline"),
            meta.created().ok(),
        ),
    }
}

fn plant(engine: &mut Engine, object: PinnedObjectId, proof: WitnessProof) {
    engine
        .prearm_watch
        .prearm_witness
        .get_or_insert_with(BTreeMap::new)
        .insert(object, proof);
}

fn watched_object(engine: &Engine) -> PinnedObjectId {
    *engine
        .prearm_watch
        .prearm
        .watches()
        .keys()
        .next()
        .expect("one watch")
}

fn record_for_object(engine: &Engine, object: PinnedObjectId) -> &crate::render::DiscoveredModule {
    let module = engine
        .publish
        .plan
        .modules
        .iter()
        .find(|module| module.object == object)
        .expect("plan module for object");
    engine
        .publish
        .discovery
        .modules
        .iter()
        .find(|record| record.id == module.id)
        .expect("record for module")
}

/// Bare `--prearm-module` discover for `paths` (never mapped: no load),
/// mirroring the lifecycle fixture's pre-load shape under `metrics` policy.
fn discover_prearm_never_mapped(
    fixture: &DiscoveryLifecycleFixture,
    paths: &[PathBuf],
    metrics: bool,
) -> Engine {
    let pid = fixture.pid();
    let args = crate::cli::CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: Vec::new(),
        exclude_modules: Vec::new(),
        manifests: Vec::new(),
        prearm_modules: paths.to_vec(),
        module_only: vec![],
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Pid(pid),
        metrics,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: crate::attach::BackendSelection::default(),
        count_internal_calls: false,
    };
    let view = crate::process::ProcessView::open(crate::process::ProcessViewId::for_test(0), pid)
        .expect("retain the owned generation");
    let engine = Engine::discover(&args, &crate::attach::Scope::Pid(pid), Some(view))
        .expect("pre-arm discovery before load");
    assert!(
        (engine.publish.modules.iter()).all(|module| module.scanned.is_read_from_file()),
        "the child has not mapped the provider"
    );
    engine
}

/// Script every plan slot's stamp (and link): the declared set is fully
/// stamped, so `attached_at` exists.
fn stamp_all_slots(engine: &Engine, session: &mut ScriptedSession, stamp: u64) {
    for slot in engine.publish.plan.slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, stamp);
    }
}

#[test]
fn witness_clean_verdict_on_mapped_module_empties_window() {
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    let proof = clean_proof(&engine, object, 50, 900);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(Vec::new()));
}

#[test]
fn witness_clean_verdict_on_never_mapped_module_is_some_empty() {
    let fixture = DiscoveryLifecycleFixture::start();
    let provider = fixture.provider_path().to_path_buf();
    let mut engine = discover_prearm_never_mapped(&fixture, &[provider], false);
    assert!(engine.has_prearm_watches());
    assert!(
        !engine.publish.plan.slots.is_empty(),
        "bare pre-arm must plan its proved exports"
    );
    let scope_start = engine
        .prearm_watch
        .prearm
        .scope_start_ns()
        .expect("discover stamps the scope start");
    let mut session = ScriptedSession::default();
    stamp_all_slots(&engine, &mut session, 900);
    let object = watched_object(&engine);
    let proof = clean_proof(&engine, object, scope_start, 900);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(Vec::new()));
}

#[test]
fn witness_every_keep_reason_keeps_todays_window_when_mapped() {
    // Each of the 12 §6.1 reasons yields today's exact window.
    for reason in KeepReason::all() {
        let (_fixture, mut engine, session, _declared) =
            prearm_mapped_engine_with_declared_stamps(900);
        let object = watched_object(&engine);
        let mut proof = clean_proof(&engine, object, 50, 900);
        proof.verdict = FileVerdict::Keep(reason);
        plant(&mut engine, object, proof);
        finish(&mut engine, &session, false);
        let record = watched_prearm_record(&engine);
        assert_eq!(
            record.unobserved_windows,
            Some(pre_attach_window_50_900()),
            "{} keeps today's window",
            reason.as_str(),
        );
    }
}

#[test]
fn witness_every_keep_reason_stays_absent_when_never_mapped() {
    for reason in KeepReason::all() {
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
        let mut proof = clean_proof(&engine, object, scope_start, 900);
        proof.verdict = FileVerdict::Keep(reason);
        plant(&mut engine, object, proof);
        finish(&mut engine, &session, false);
        let record = watched_prearm_record(&engine);
        assert_eq!(
            record.unobserved_windows,
            None,
            "{} stays absent when never mapped",
            reason.as_str(),
        );
    }
}

#[test]
fn witness_active_at_scope_start_keeps_window() {
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    let mut proof = clean_proof(&engine, object, 50, 900);
    proof.active_ns = 50;
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
}

#[test]
fn witness_overridden_scope_start_keeps_window() {
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    // The engine's scope start reads 50, but the witness recorded a
    // different stamp (the run override moved it): condition 3 fails.
    let mut proof = clean_proof(&engine, object, 50, 900);
    proof.scope_start_ns = Some(51);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
}

#[test]
fn witness_walk_at_attach_keeps_window() {
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    let mut proof = clean_proof(&engine, object, 50, 900);
    proof.walk_started_ns = 900;
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
}

#[test]
fn witness_partially_stamped_declared_set_keeps_window() {
    let (_fixture, mut engine, mut session, declared) =
        prearm_mapped_engine_with_declared_stamps(900);
    // Unstamp one declared slot (whatever the declared count, the
    // declared-set rule then yields no attached_at).
    session.scripted_stamps.remove(&declared[0]);
    session.scripted_links.remove(&declared[0]);
    let object = watched_object(&engine);
    let proof = clean_proof(&engine, object, 50, 900);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(None));
    assert_eq!(record.unobserved_windows, None);
}

#[test]
fn witness_pin_identity_mismatch_keeps_window() {
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    let mut proof = clean_proof(&engine, object, 50, 900);
    let (dev, ino) = proof.stamp.numbers().bare_numbers();
    let born = engine
        .publish
        .pinned
        .file_for(object)
        .expect("pin holds an fd")
        .metadata()
        .expect("fstat the held fd")
        .created()
        .ok();
    proof.stamp = moved(dev ^ 0x79b9, ino ^ 0x9e37, proof.stamp.pin(), born);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
}

#[test]
fn witness_no_verdict_keeps_window() {
    // No verdict at all: today's exact window (the baseline every Keep
    // case above must equal).
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    assert!(engine.prearm_watch.prearm_witness.is_none());
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
    // A verdict map that names no entry for this object either.
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.prearm_watch.prearm_witness = Some(BTreeMap::new());
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
}

#[test]
fn witness_two_files_found_only_dirties_its_own() {
    let fixture = DiscoveryLifecycleFixture::start();
    // A byte-identical second provider under another name: a distinct
    // object with the same proved exports.
    let second_dir = tempfile::tempdir().expect("second provider dir");
    let second = second_dir.path().join("lifecycle-second.so");
    std::fs::copy(fixture.provider_path(), &second).expect("copy provider");
    let mut engine = discover_prearm_never_mapped(
        &fixture,
        &[fixture.provider_path().to_path_buf(), second],
        false,
    );
    let objects: Vec<PinnedObjectId> = engine
        .prearm_watch
        .prearm
        .watches()
        .keys()
        .copied()
        .collect();
    assert_eq!(objects.len(), 2, "two pre-armed files, two watches");
    assert!(
        !engine.publish.plan.slots.is_empty(),
        "bare pre-arm must plan its proved exports"
    );
    let scope_start = engine
        .prearm_watch
        .prearm
        .scope_start_ns()
        .expect("discover stamps the scope start");
    let mut session = ScriptedSession::default();
    stamp_all_slots(&engine, &mut session, 900);
    let clean = clean_proof(&engine, objects[0], scope_start, 900);
    plant(&mut engine, objects[0], clean);
    let mut found = clean_proof(&engine, objects[1], scope_start, 900);
    found.verdict = FileVerdict::Keep(KeepReason::Found);
    plant(&mut engine, objects[1], found);
    finish(&mut engine, &session, false);
    assert_eq!(
        record_for_object(&engine, objects[0]).unobserved_windows,
        Some(Vec::new()),
        "only the clean file clears"
    );
    assert_eq!(
        record_for_object(&engine, objects[1]).unobserved_windows,
        None,
        "the found file stays absent"
    );
}

#[test]
fn witness_proof_keeps_mapped_unattached_window() {
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    // An attached endpoint outside the declared set: clone a slot onto a
    // fresh index and an undeclared offset.
    let object = watched_object(&engine);
    let declared_offsets: BTreeSet<u64> = engine
        .prearm_watch
        .prearm
        .watches()
        .get(&object)
        .expect("watch")
        .declared()
        .iter()
        .map(|key| key.file_offset)
        .collect();
    let template = engine.publish.plan.slots[0].clone();
    let fresh = engine
        .publish
        .plan
        .slots
        .iter()
        .map(|slot| slot.index)
        .max()
        .expect("slots")
        + 1;
    let mut extra = template;
    extra.index = fresh;
    extra.file_offset = declared_offsets.iter().max().copied().unwrap_or(0) + 0x1000;
    assert!(
        !declared_offsets.contains(&extra.file_offset),
        "the extra slot stays undeclared"
    );
    engine.publish.plan.slots.push(extra);
    let mut session = session;
    session.scripted_links.insert(fresh);
    session.scripted_stamps.insert(fresh, 700);
    let proof = clean_proof(&engine, object, 50, 900);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    // The proof kills the base window; the undeclared endpoint keeps its
    // own window next to it.
    assert_eq!(
        record.unobserved_windows,
        Some(vec![UnobservedWindow {
            start_ns: 50,
            end_ns: 700,
            reason: UnobservedReason::MappedUnattached,
        }])
    );
}

#[test]
fn witness_owned_run_session_gets_no_ordering_proof() {
    // Even with a planted clean verdict, an owned run admits no
    // ordering proof (P-B's pause hold is run's only proof).
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    let proof = clean_proof(&engine, object, 50, 900);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, true);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
}

#[test]
fn witness_metrics_policy_capture_with_stamps_clears() {
    // Ordering proofs need no pause hold: a metrics-policy capture with
    // real declared-set stamps clears.
    let fixture = DiscoveryLifecycleFixture::start();
    let provider = fixture.provider_path().to_path_buf();
    let mut engine = discover_prearm_never_mapped(&fixture, &[provider], true);
    assert!(engine.has_prearm_watches());
    assert!(
        !engine.publish.plan.slots.is_empty(),
        "metrics pre-arm must plan its proved exports"
    );
    let scope_start = engine
        .prearm_watch
        .prearm
        .scope_start_ns()
        .expect("discover stamps the scope start");
    let mut session = ScriptedSession::default();
    stamp_all_slots(&engine, &mut session, 900);
    let object = watched_object(&engine);
    let proof = clean_proof(&engine, object, scope_start, 900);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(Vec::new()));
}

#[test]
fn witness_verdict_slots_key_to_objects_by_pin_identity() {
    use crate::attach::prearm_witness::{WitnessSlot, WitnessVerdict};
    let (_fixture, engine, _session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    use std::os::unix::fs::MetadataExt as _;
    let meta = engine
        .publish
        .pinned
        .file_for(object)
        .expect("pin holds an fd")
        .metadata()
        .expect("fstat the held fd");
    let (dev, ino) = (meta.dev(), meta.ino());
    let baseline = engine
        .publish
        .pinned
        .pin_for(object)
        .expect("pin holds a baseline");
    let verdict = WitnessVerdict {
        active_ns: 40,
        scope_start_ns: Some(50),
        walk_started_ns: 1000,
        slots: vec![
            WitnessSlot {
                verdict: FileVerdict::Clear,
                stamp: moved(dev, ino, baseline, meta.created().ok()),
            },
            // An identity no object pins: dropped, never attributed.
            WitnessSlot {
                verdict: FileVerdict::Clear,
                stamp: moved(dev ^ 0x79b9, ino ^ 0x9e37, baseline, meta.created().ok()),
            },
        ],
    };
    let map = Engine::map_verdict_slots_to_objects(
        engine.prearm_watch.prearm.watches(),
        &engine.publish.pinned,
        &verdict,
    );
    assert_eq!(map.len(), 1);
    let proof = map.get(&object).expect("slot keys to its object");
    assert_eq!(proof.verdict, FileVerdict::Clear);
    assert_eq!(proof.active_ns, 40);
    assert_eq!(proof.scope_start_ns, Some(50));
    assert_eq!(proof.walk_started_ns, 1000);
    assert_eq!(proof.stamp.numbers().bare_numbers(), (dev, ino));
}

#[test]
fn witness_slot_with_stale_open_pin_keys_to_no_object() {
    // A copy-up between the witness start and the pre-arm pin leaves the
    // fd identity matching while the open-time pin is stale: the slot
    // must key to no object, so no proof can be assembled for it.
    use crate::attach::prearm_witness::{WitnessSlot, WitnessVerdict};
    let (_fixture, engine, _session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    use std::os::unix::fs::MetadataExt as _;
    let meta = engine
        .publish
        .pinned
        .file_for(object)
        .expect("pin holds an fd")
        .metadata()
        .expect("fstat the held fd");
    let (dev, ino) = (meta.dev(), meta.ino());
    let stale = stale_open_pin(&engine, object);
    let verdict = WitnessVerdict {
        active_ns: 40,
        scope_start_ns: Some(50),
        walk_started_ns: 1000,
        slots: vec![WitnessSlot {
            verdict: FileVerdict::Clear,
            stamp: moved(dev, ino, stale, meta.created().ok()),
        }],
    };
    let map = Engine::map_verdict_slots_to_objects(
        engine.prearm_watch.prearm.watches(),
        &engine.publish.pinned,
        &verdict,
    );
    assert!(map.is_empty(), "a stale open pin keys nowhere");
}

#[test]
fn witness_stale_open_pin_with_matching_fd_identity_keeps_window() {
    // The proof-level consequence of the race twin: the fd identity
    // matches the pin, but the witness opened before a change the pin
    // already sees, so the pre-attach window must stay.
    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    let mut proof = clean_proof(&engine, object, 50, 900);
    proof.stamp =
        scopekit_identity::Stamp::joined(proof.stamp.dev(), stale_open_pin(&engine, object), None);
    plant(&mut engine, object, proof);
    finish(&mut engine, &session, false);
    let record = watched_prearm_record(&engine);
    assert_eq!(record.unobserved_windows, Some(pre_attach_window_50_900()));
}

/// An open-time pin no pin in this engine holds: another file's pin
/// stands in for the pre-copy-up state the witness recorded.
fn stale_open_pin(engine: &Engine, object: PinnedObjectId) -> scopekit_identity::file::change::Pin {
    let dir = tempfile::tempdir().expect("stale pin dir");
    let other = dir.path().join("other-provider.so");
    std::fs::write(&other, [0x7fu8, b'E', b'L', b'F']).expect("write");
    let file = std::fs::File::open(&other).expect("open");
    let stale = scopekit_identity::file::change::pin_of(&file).expect("pin the other file");
    let baseline = engine
        .publish
        .pinned
        .pin_for(object)
        .expect("pin holds a baseline");
    assert_ne!(
        stale, baseline,
        "the twin needs a pin the engine never held"
    );
    stale
}

/// A stale open-time pin differing by ctime only: the real race shape
/// (same file, copied up between the witness start and the pin).
fn stale_open_pin_ctime_only(
    engine: &Engine,
    object: PinnedObjectId,
) -> scopekit_identity::file::change::Pin {
    let baseline = engine
        .publish
        .pinned
        .pin_for(object)
        .expect("pin holds a baseline");
    let (ino, size, (sec, nsec)) = baseline.parts();
    let stale =
        scopekit_identity::file::change::Pin::from_parts(ino, size, (sec.wrapping_add(1), nsec));
    let (stale_ino, stale_size, stale_ctime) = stale.parts();
    assert_eq!(
        (stale_ino, stale_size),
        (ino, size),
        "the ctime-only variant keeps ino and size"
    );
    assert_ne!(stale_ctime, (sec, nsec), "the ctime must rotate");
    stale
}

#[test]
fn witness_slot_with_ctime_only_stale_open_pin_keys_to_no_object() {
    // The real race shape: the fd identity matches while the open-time
    // pin is stale by ctime only — the slot must still key to no
    // object, so no proof can be assembled for it.
    use crate::attach::prearm_witness::{WitnessSlot, WitnessVerdict};
    let (_fixture, engine, _session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    let object = watched_object(&engine);
    use std::os::unix::fs::MetadataExt as _;
    let meta = engine
        .publish
        .pinned
        .file_for(object)
        .expect("pin holds an fd")
        .metadata()
        .expect("fstat the held fd");
    let (dev, ino) = (meta.dev(), meta.ino());
    let stale = stale_open_pin_ctime_only(&engine, object);
    let verdict = WitnessVerdict {
        active_ns: 40,
        scope_start_ns: Some(50),
        walk_started_ns: 1000,
        slots: vec![WitnessSlot {
            verdict: FileVerdict::Clear,
            stamp: moved(dev, ino, stale, meta.created().ok()),
        }],
    };
    let map = Engine::map_verdict_slots_to_objects(
        engine.prearm_watch.prearm.watches(),
        &engine.publish.pinned,
        &verdict,
    );
    assert!(map.is_empty(), "a ctime-only stale open pin keys nowhere");
}

#[test]
fn witness_discover_plants_no_verdicts() {
    // Discover starts (or skips) the live witness, but verdicts only ever
    // come from `start_session` finalize: discover plants none, whether or
    // not startup succeeded on this host.
    let fixture = DiscoveryLifecycleFixture::start();
    let provider = fixture.provider_path().to_path_buf();
    let engine = discover_prearm_never_mapped(&fixture, &[provider], false);
    assert!(engine.has_prearm_watches());
    assert!(
        engine.prearm_watch.prearm_witness.is_none(),
        "discover never plants verdicts"
    );
}

#[test]
fn witness_finalize_without_live_witness_is_noop() {
    // Without a live witness (startup unavailable or already consumed),
    // finalize changes nothing on either path.
    let (_fixture, mut engine, _session, _declared) =
        prearm_mapped_engine_with_declared_stamps(900);
    // Hermetic on any host: drop whatever discover started (privileged
    // runs may hold a live witness) and prove the empty arm is a no-op.
    engine.prearm_watch.prearm_witness_live = None;
    engine.finalize_prearm_witness(false);
    assert!(engine.prearm_watch.prearm_witness.is_none());
    engine.finalize_prearm_witness(true);
    assert!(engine.prearm_watch.prearm_witness.is_none());
}

/// Redirects process stderr to `path` until dropped (restores even on
/// panic). Other test threads may interleave; the sentinel asserts
/// absence of unique values, so interleaving is harmless.
struct StderrCapture {
    saved: std::os::fd::OwnedFd,
}

impl StderrCapture {
    fn start(path: &std::path::Path) -> (Self, std::fs::File) {
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
        let file = std::fs::File::create(path).expect("stderr capture file");
        // SAFETY: dup of the stderr fd; checked return.
        let saved_raw = unsafe { libc::dup(2) };
        assert!(saved_raw >= 0, "dup stderr");
        // SAFETY: owned dup from the checked call above.
        let saved = unsafe { std::os::fd::OwnedFd::from_raw_fd(saved_raw) };
        // SAFETY: flush C streams before swapping the fd.
        unsafe {
            libc::fflush(std::ptr::null_mut());
        }
        // SAFETY: stderr (fd 2) redirected to the capture file; checked.
        let redirected = unsafe { libc::dup2(file.as_raw_fd(), 2) };
        assert_eq!(redirected, 2, "redirect stderr");
        (Self { saved }, file)
    }
}

#[path = "prearm_witness_tests/later.rs"]
mod later;

/// A pre-armed file that changes before the start leaves the plan, and the
/// others get new numbers. Each watch must go on with its own file: the watch
/// of the changed one names other functions.
#[test]
fn a_changed_prearm_file_does_not_hand_its_watch_to_another_one() {
    use std::io::Write as _;
    const SOURCE: &str = "\
#ifdef PAD
int padding(int value) { return value * 7 + 3; }
#endif
int C_Initialize(void *arguments) { return arguments != 0; }
int C_Finalize(void *reserved) { return reserved != 0; }
";
    let fixture = DiscoveryLifecycleFixture::start();
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("provider.c");
    std::fs::write(&source, SOURCE).unwrap();
    let files = [("changed.so", "-DPAD"), ("kept.so", "-DPLAIN")].map(|(name, define)| {
        let file = directory.path().join(name);
        let built = std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-O0", define, "-o"])
            .args([&file, &source])
            .status()
            .unwrap();
        assert!(built.success());
        file
    });
    let mut engine = discover_prearm_never_mapped(&fixture, &files, false);
    assert_eq!(engine.prearm_watch.prearm.watches().len(), 2);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&files[0])
        .unwrap()
        .write_all(b"changed")
        .unwrap();

    assert!(engine.drop_changed_start_files().unwrap());
    let planned: BTreeSet<_> = engine
        .publish
        .plan
        .slots
        .iter()
        .map(crate::plan::AttachKey::of)
        .collect();
    let watches = engine.prearm_watch.prearm.watches();
    assert_eq!(watches.len(), 1);
    let (object, watch) = watches.iter().next().unwrap();
    let kept = engine.publish.pinned.summary(*object).unwrap();
    assert_eq!(std::path::Path::new(kept.path), files[1]);
    assert_eq!(*watch.declared(), planned);
}
