
/// Packet 6.13 round-4 (re-audit finding 1, distinction): a watch already
/// closed by a mid-capture object change keeps its real numeric end and
/// bracket through an unknown-stop terminal close. Only watches still
/// open at the stop get the unknown boundary.
#[test]
fn prearm_unknown_first_stop_preserves_pre_stop_close() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};
    use std::io::Write as _;

    let fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    assert!(engine.has_prearm_watches());
    let watch_id = engine
        .prearm_watch.prearm
        .watches()
        .keys()
        .next()
        .copied()
        .expect("one pre-arm watch");
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 1000);
    }
    engine.refresh_prearm_liveness(&session, Some(1000));
    assert_eq!(engine.pinned().check_object_unchanged(watch_id), Ok(true));
    std::thread::sleep(std::time::Duration::from_millis(20));
    {
        let provider = fixture.provider_path();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(provider)
            .expect("dirty the pinned provider");
        file.write_all(b"x").expect("extend the pinned provider");
        file.sync_all().expect("persist the change");
    }
    // The mid-capture refresh — before any stop — latches the real end.
    assert_eq!(engine.refresh_prearm_object_changes(), vec![watch_id]);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        None,
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let watch = engine.publish.discovery.modules[0]
        .watch
        .as_ref()
        .expect("finish renders every watch");
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ObjectChanged));
    assert_eq!(watch.since_ns, Some(1000));
    let real = engine
        .pinned()
        .change_bracket(watch_id)
        .expect("detection latched a real held-FD bracket");
    assert_eq!(
        watch.until_ns,
        Some(real.detected_ns),
        "a pre-stop close keeps its real numeric end"
    );
    assert_eq!(
        watch.changed,
        Some(real),
        "published bracket must equal the held-FD evidence"
    );
}

/// Packet 6.13 residual: generic captures assemble their late-discovery
/// window too. Scan-only before any mapping admits nothing; after the real
/// load the terminal merge discloses the nonempty `late_discovery` window.
#[test]
fn generic_terminal_assembly_discloses_late_discovery_window() {
    use crate::render::PrearmWatchEnd;

    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_scan_only_before_load_unstaged();
    // Pin the wall tick quantum: the pins below measure terminal-assembly
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert!(!engine.has_prearm_watches());
    assert!(
        engine.publish.discovery.modules.is_empty(),
        "scan-only pre-load admits nothing"
    );
    fixture.load();
    engine.request_refresh(fixture.pid(), None);
    refresh_inventory_once(&mut engine);
    engine.publish_current_capture_facts().unwrap();
    assert!(
        engine.publish.modules.iter().any(|module| module
            .scanned
            .tables
            .iter()
            .any(|table| { table.entries.len() == 68 })),
        "the mapped provider is really admitted"
    );
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    assert!(!engine.has_prearm_watches());
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_stamps.insert(slot.index, 900);
    }
    engine.set_scope_start_ns(Some(50));
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let record = &engine.publish.discovery.modules[0];
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    let windows = record
        .unobserved_windows
        .as_ref()
        .expect("the late module discloses its window");
    assert!(
        !windows.is_empty()
            && windows
                .iter()
                .any(|window| { window.reason == crate::render::UnobservedReason::LateDiscovery }),
        "a real late module carries a late_discovery window: {windows:?}"
    );
}

/// Late-route: a provider first mapped after discovery starts keeps one
/// active slot set across ticks — no duplicate rows, stays attached while
/// its holder lives. Scan-only (no manifest), like a late `--system`
/// provider first loaded minutes after start.
#[test]
fn a_late_provider_keeps_single_active_slots_across_refreshes() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_scan_only_before_load();
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    fixture.load();
    refresh_until_provider_mapped(&mut engine, fixture.pid());
    engine.publish_current_capture_facts().unwrap();
    let slots_first = engine.plan().slots.len();
    let active_first = engine.plan().active_slot_count();
    assert!(
        slots_first > 0,
        "a late load must plan slots, got {slots_first}"
    );
    assert_eq!(
        active_first, slots_first,
        "late slots start active ({active_first}/{slots_first})"
    );
    for _ in 0..5 {
        engine.request_refresh(fixture.pid(), None);
        refresh_inventory_once(&mut engine);
        engine.publish_current_capture_facts().unwrap();
    }
    assert_eq!(
        engine.plan().slots.len(),
        slots_first,
        "no duplicate slot rows across refreshes"
    );
    assert_eq!(
        engine.plan().active_slot_count(),
        slots_first,
        "the late provider stays active while its holder lives"
    );
}

/// Post-load mapping observation for the lifecycle fixture: the child has
/// already acknowledged its `dlopen`, so every refresh re-observes stable
/// target state — but one tick is not guaranteed to serve the retained
/// refresh request. When the tick's deep-scan quantum expires first (wall
/// time under parallel-suite load), the rescan defers to the next tick
/// with the request retained, by design
/// (`expired_tick_quantum_defers_refreshed_scans_with_requests_retained`).
/// Wait for the real observation — the provider's 68-entry scanned table
/// in `engine.modules` — bounded, and fail naming what was not observed.
fn refresh_until_provider_mapped(engine: &mut Engine, pid: u32) {
    const MAX_REFRESHES: u32 = 10;
    for _ in 1..=MAX_REFRESHES {
        engine.request_refresh(pid, None);
        refresh_inventory_once(engine);
        // Pre-arm already lists the provider with its table read from the
        // file; only a module found in the target's mappings counts here.
        if engine.publish.modules.iter().any(|module| {
            !module.scanned.is_read_from_file()
                && module
                    .scanned
                    .tables
                    .iter()
                    .any(|table| table.entries.len() == 68)
        }) {
            return;
        }
    }
    let tables: Vec<Vec<usize>> = engine
        .publish.modules
        .iter()
        .map(|module| {
            module
                .scanned
                .tables
                .iter()
                .map(|table| table.entries.len())
                .collect()
        })
        .collect();
    let quantum_exhausted = engine
        .publish.counters
        .object_skips
        .iter()
        .any(|skipped| skipped.reason.contains("tick deep-scan quantum exhausted"));
    panic!(
        "post-load refresh never observed the provider mapping for pid {pid}: \
         engine.modules holds no 68-entry scanned table after {MAX_REFRESHES} refreshes \
         (modules={}, tables={tables:?}, refresh_pending={}, quantum_exhausted={quantum_exhausted})",
        engine.publish.modules.len(),
        engine.refresh_queue.contains_key(&pid),
    );
}

/// Mapped pre-arm engine with scripted declared-set stamps: the fixture
/// provider loads for real (sources gain `scan`, so the base window
/// applies), the scope start pins to 50, and every declared slot links and
/// stamps at `stamp`. Keeps the fixture alive for the engine's views. The
/// post-load refresh waits for the mapping observation (see
/// `refresh_until_provider_mapped`): a single tick may defer under load.
pub(crate) fn prearm_mapped_engine_with_declared_stamps(
    stamp: u64,
) -> (DiscoveryLifecycleFixture, Engine, ScriptedSession, Vec<u32>) {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert!(engine.has_prearm_watches());
    fixture.load();
    refresh_until_provider_mapped(&mut engine, fixture.pid());
    engine.publish_current_capture_facts().unwrap();
    engine.set_scope_start_ns(Some(50));
    let keys: Vec<_> = engine
        .prearm_watch.prearm
        .watches()
        .values()
        .flat_map(|watch| watch.declared().iter().copied())
        .collect();
    assert!(
        !keys.is_empty(),
        "bare pre-arm must declare its proved exports"
    );
    let declared: Vec<u32> = keys
        .iter()
        .filter_map(|key| engine.plan().slot_index_for_key(*key))
        .collect();
    assert!(
        !declared.is_empty(),
        "bare pre-arm must plan its proved exports"
    );
    let mut session = ScriptedSession::default();
    for slot in &declared {
        session.scripted_links.insert(*slot);
        session.scripted_stamps.insert(*slot, stamp);
    }
    (fixture, engine, session, declared)
}

/// The mapping wait fails loud and bounded when the observation never
/// arrives: a zero tick quantum defers every rescan deterministically (any
/// clock poll is past a zero deadline, no wall-clock dependence), so the
/// helper must exhaust its bound and name the unobserved provider
/// mapping. The healthy twin is every
/// `prearm_mapped_engine_with_declared_stamps` user, which returns through
/// the same helper without panicking.
#[test]
#[should_panic(expected = "never observed the provider mapping")]
fn refresh_until_provider_mapped_fails_naming_the_unobserved_mapping() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    fixture.load();
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    refresh_until_provider_mapped(&mut engine, fixture.pid());
}

/// The one watched pre-arm record after the terminal finish.
pub(crate) fn watched_prearm_record(engine: &Engine) -> &crate::render::DiscoveredModule {
    let watched: Vec<_> = engine
        .publish.discovery
        .modules
        .iter()
        .filter(|module| module.watch.is_some())
        .collect();
    assert_eq!(
        watched.len(),
        1,
        "one watched pre-arm record: {:?}",
        engine
            .publish.discovery
            .modules
            .iter()
            .map(|module| (&module.sources, module.watch.is_some()))
            .collect::<Vec<_>>()
    );
    watched[0]
}

fn scripted_hold(
    start_ns: Option<u64>,
    end_ns: Option<u64>,
    continuous: bool,
) -> crate::discovery::pause::PauseGateHold {
    crate::discovery::pause::PauseGateHold {
        start_ns,
        end_ns,
        continuous,
    }
}

fn pre_attach_window() -> Vec<crate::render::UnobservedWindow> {
    vec![crate::render::UnobservedWindow {
        start_ns: 50,
        end_ns: 900,
        reason: crate::render::UnobservedReason::PreAttach,
    }]
}

/// A pause hold across the whole `[scope_start, declared-set attach]`
/// window with every member stamped proves exactness: no window.
#[test]
fn prearm_pause_hold_across_window_empties_windows() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(50), Some(900), true)),
        true,
        Some(1000),
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(Vec::new()));
}

/// A gapped hold proves nothing: the window stays, exactly.
#[test]
fn prearm_pause_hold_gap_keeps_window() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(50), Some(900), false)),
        true,
        Some(1000),
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(pre_attach_window()));
}

/// A hold released before the last declared stamp ends early: the window
/// stays, exactly.
#[test]
fn prearm_pause_hold_released_before_last_stamp_keeps_window() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(50), Some(800), true)),
        true,
        Some(1000),
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(pre_attach_window()));
}

/// A hold with a missing clock on either bound is unboundable: the window
/// stays, exactly, on both sides.
#[test]
fn prearm_pause_hold_missing_clock_keeps_window() {
    use crate::render::PrearmWatchEnd;

    for hold in [
        scripted_hold(None, Some(900), true),
        scripted_hold(Some(50), None, true),
    ] {
        let (_fixture, mut engine, session, _declared) =
            prearm_mapped_engine_with_declared_stamps(900);
        engine.finish_prearm_capture(
            &session,
            PrearmWatchEnd::ScopeEnd,
            Some(&BTreeSet::new()),
            &[],
            Some(5000),
            &crate::metrics::KernelEvidence::default(),
            0,
            Some(hold),
            true,
            Some(1000),
        );
        let record = watched_prearm_record(&engine);
        assert_eq!(record.attached_at_ns, Some(Some(900)), "hold {hold:?}");
        assert_eq!(
            record.unobserved_windows,
            Some(pre_attach_window()),
            "hold {hold:?}"
        );
    }
}

/// One declared member without a stamp leaves the attach instant unknown:
/// no proof is emittable and nothing is disclosed.
#[test]
fn prearm_pause_hold_unstamped_member_discloses_nothing() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, mut session, declared) =
        prearm_mapped_engine_with_declared_stamps(900);
    let dropped = declared.last().expect("a declared slot to unstamp");
    session.scripted_links.remove(dropped);
    session.scripted_stamps.remove(dropped);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(50), Some(900), true)),
        true,
        Some(1000),
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(None));
    assert_eq!(record.unobserved_windows, None);
}

/// No hold means no proof on either scope shape: a non-`run` capture and
/// a passive owned run keep the identical window from the same stamps.
#[test]
fn prearm_no_pause_hold_keeps_window() {
    use crate::render::PrearmWatchEnd;

    for owned_run in [false, true] {
        let (_fixture, mut engine, session, _declared) =
            prearm_mapped_engine_with_declared_stamps(900);
        engine.finish_prearm_capture(
            &session,
            PrearmWatchEnd::ScopeEnd,
            Some(&BTreeSet::new()),
            &[],
            Some(5000),
            &crate::metrics::KernelEvidence::default(),
            0,
            None,
            owned_run,
            owned_run.then_some(1000),
        );
        let record = watched_prearm_record(&engine);
        assert_eq!(record.attached_at_ns, Some(Some(900)), "owned {owned_run}");
        assert_eq!(
            record.unobserved_windows,
            Some(pre_attach_window()),
            "owned {owned_run}"
        );
    }
}

/// The proofs builder reads the declared-set maximum over every member
/// (never a subset maximum) and emits one proof per covered object:
/// synthetic two-slot plan, no fixture.
#[test]
fn pause_gate_proofs_need_every_declared_stamp_per_object() {
    use crate::discovery::identity::PinnedObjectId;
    use crate::plan::{AttachKey, AttachPlan, ModuleId, Slot};
    use std::collections::{BTreeMap, BTreeSet};

    fn slot(index: u32, object: u32, file_offset: u64, module: u32) -> Slot {
        Slot {
            index,
            descriptor_index: 1,
            object: PinnedObjectId(object),
            object_path: format!("/proc/self/fd/{object}"),
            file_offset,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: crate::kinds::DESCRIPTORS[1],
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![ModuleId(module)],
        }
    }

    let plan = AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3), slot(1, 7, 0x2000, 3)]);
    let key = |file_offset| AttachKey {
        object: PinnedObjectId(7),
        file_offset,
    };
    let watches = BTreeMap::from([(
        PinnedObjectId(7),
        crate::prearm_module::PrearmWatch::new(BTreeSet::from([key(0x1000), key(0x2000)])),
    )]);
    let hold = Some(scripted_hold(Some(50), Some(1200), true));

    // Both members stamped: one proof at the declared-set maximum.
    let proofs = Engine::pause_gate_exactness_proofs(
        &watches,
        &plan,
        &BTreeMap::from([(0, 900), (1, 1200)]),
        hold,
        true,
        Some(5000),
    );
    assert_eq!(proofs.len(), 1);
    assert_eq!(
        proofs.get(&PinnedObjectId(7)),
        Some(&crate::prearm_module::ExactnessProof {
            interval_start_ns: 50,
            interval_end_ns: 1200,
            kind: crate::prearm_module::ExactnessProofKind::PauseGateHeld,
        })
    );

    // Either member unstamped: no proof for the object.
    for stamps in [BTreeMap::from([(0, 900)]), BTreeMap::from([(1, 1200)])] {
        let proofs =
            Engine::pause_gate_exactness_proofs(&watches, &plan, &stamps, hold, true, Some(5000));
        assert!(proofs.is_empty(), "stamps {stamps:?}");
    }

    // A non-`run` scope emits no proof however complete the hold.
    let proofs = Engine::pause_gate_exactness_proofs(
        &watches,
        &plan,
        &BTreeMap::from([(0, 900), (1, 1200)]),
        hold,
        false,
        None,
    );
    assert!(proofs.is_empty());
}

/// A hold naming a later start than the scope start mismatches the
/// would-be window: the assembly gate fails closed to the window.
#[test]
fn prearm_pause_hold_late_start_keeps_window() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(60), Some(900), true)),
        true,
        Some(1000),
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(pre_attach_window()));
}

/// A non-`run` scope with identical stamps, a complete scripted hold
/// and a known release bound still keeps the window: only the owned
/// child's hold proves exactness, so this test isolates the scope gate.
#[test]
fn prearm_non_run_scope_with_hold_keeps_window() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(50), Some(900), true)),
        false,
        Some(1000),
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(pre_attach_window()));
}

/// A declared first-stamp dated after the barrier release proves nothing:
/// the child may run its command before the first *verified* pause stop,
/// so the window stays even when the frozen hold reaches the stamp.
/// Release at 800 precedes the 900 stamps below.
#[test]
fn prearm_pause_hold_post_release_stamp_keeps_window() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(50), Some(900), true)),
        true,
        Some(800),
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(pre_attach_window()));
}

/// A declared first-stamp exactly at the barrier release still proves:
/// the bound withholds only strictly post-release stamps (`>` at the
/// builder, not `>=`), so the window empties. Release and stamps at 900.
#[test]
fn prearm_release_equal_to_stamp_still_proves() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(50), Some(900), true)),
        true,
        Some(900),
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(Vec::new()));
}

/// Synthetic two-slot plan: one declared stamp after the release
/// withholds the proof for its object. Release at 5s, one member stamped
/// 100ns after, the frozen hold reaching it.
#[test]
fn pause_gate_proofs_post_release_stamp_must_not_prove() {
    use crate::discovery::identity::PinnedObjectId;
    use crate::plan::{AttachKey, AttachPlan, ModuleId, Slot};
    use std::collections::{BTreeMap, BTreeSet};

    fn slot(index: u32, object: u32, file_offset: u64, module: u32) -> Slot {
        Slot {
            index,
            descriptor_index: 1,
            object: PinnedObjectId(object),
            object_path: format!("/proc/self/fd/{object}"),
            file_offset,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: crate::kinds::DESCRIPTORS[1],
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![ModuleId(module)],
        }
    }

    let plan = AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3), slot(1, 7, 0x2000, 3)]);
    let key = |file_offset| AttachKey {
        object: PinnedObjectId(7),
        file_offset,
    };
    let watches = BTreeMap::from([(
        PinnedObjectId(7),
        crate::prearm_module::PrearmWatch::new(BTreeSet::from([key(0x1000), key(0x2000)])),
    )]);
    let hold = Some(scripted_hold(Some(50), Some(5_000_000_100), true));
    let proofs = Engine::pause_gate_exactness_proofs(
        &watches,
        &plan,
        &BTreeMap::from([(0, 5_000_000_000), (1, 5_000_000_100)]),
        hold,
        true,
        Some(5_000_000_000),
    );
    assert!(
        proofs.is_empty(),
        "post-release declared stamp must withhold the proof, got {proofs:?}"
    );
}

/// An unboundable release (clock failure or unreleased child) withholds
/// every proof however complete the hold and stamps.
#[test]
fn prearm_pause_hold_missing_release_keeps_window() {
    use crate::render::PrearmWatchEnd;

    let (_fixture, mut engine, session, _declared) = prearm_mapped_engine_with_declared_stamps(900);
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        Some(scripted_hold(Some(50), Some(900), true)),
        true,
        None,
    );
    let record = watched_prearm_record(&engine);
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(pre_attach_window()));
}

/// Synthetic two-slot plan: a missing release bound withholds the proof
/// for a fully stamped, hold-covered object.
#[test]
fn pause_gate_proofs_missing_release_must_not_prove() {
    use crate::discovery::identity::PinnedObjectId;
    use crate::plan::{AttachKey, AttachPlan, ModuleId, Slot};
    use std::collections::{BTreeMap, BTreeSet};

    fn slot(index: u32, object: u32, file_offset: u64, module: u32) -> Slot {
        Slot {
            index,
            descriptor_index: 1,
            object: PinnedObjectId(object),
            object_path: format!("/proc/self/fd/{object}"),
            file_offset,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: crate::kinds::DESCRIPTORS[1],
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![ModuleId(module)],
        }
    }

    let plan = AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3), slot(1, 7, 0x2000, 3)]);
    let key = |file_offset| AttachKey {
        object: PinnedObjectId(7),
        file_offset,
    };
    let watches = BTreeMap::from([(
        PinnedObjectId(7),
        crate::prearm_module::PrearmWatch::new(BTreeSet::from([key(0x1000), key(0x2000)])),
    )]);
    let proofs = Engine::pause_gate_exactness_proofs(
        &watches,
        &plan,
        &BTreeMap::from([(0, 900), (1, 1200)]),
        Some(scripted_hold(Some(50), Some(1200), true)),
        true,
        None,
    );
    assert!(
        proofs.is_empty(),
        "missing release must withhold, got {proofs:?}"
    );
}

/// U-14: pins "0 after a scan-only `--pid` exit" through the real engine
/// exit path (conservative replay -> `extend_exact_prepared` key
/// retirement, `engine.rs:8695-8712` -> `plan.rs`), not just at plan level
/// like `capture_facts_reports_active_slots_separately_from_churned_allocations`
/// does. No manifest is ever passed and nothing is staged
/// (`DiscoveryLifecycleFixture::discover_scan_only_before_load_unstaged`),
/// so the scanned object is pinned only through the process view that
/// mapped it — unlike
/// `lifecycle_completed_discovery_agreement_survives_real_child_exit`'s
/// manifest-backed fixture, whose `active_slots` stays equal to `slots`
/// after the same kind of exit.
#[test]
fn lifecycle_scan_only_exit_reports_zero_active_slots() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_scan_only_before_load_unstaged();
    // The slot pins below assert in-frame refresh outcomes: hold the tick
    // quantum's wall clock like RefreshFairnessFixture does, so a loaded
    // runner cannot defer the rescan past the 200ms default and leave the
    // table unscanned while the (retained) request waits for the next frame.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    fixture.load();
    engine.request_refresh(fixture.child.pid(), None);
    refresh_inventory_once(&mut engine);
    engine.publish_current_capture_facts().unwrap();

    assert!(
        engine.publish.modules.iter().any(|module| module
            .scanned
            .tables
            .iter()
            .any(|table| table.entries.len() == 68)),
        "a real complete table must have been acquired: {:?}",
        engine.publish.modules
    );
    let before_exit = engine.capture_facts();
    assert!(
        before_exit.slots > 0,
        "the scan-only target's endpoints are planned while it runs"
    );
    assert_eq!(
        before_exit.active_slots, before_exit.slots,
        "everything the scan planned is active while the target is still running"
    );

    fixture.exit_and_reap();
    refresh_inventory_once(&mut engine);
    engine.publish_current_capture_facts().unwrap();

    assert!(engine.expected_target_exit());
    assert!(engine.view_table.views.is_empty());
    assert!(
        engine.publish.modules.is_empty(),
        "the live scan view really retired"
    );

    let facts = engine.capture_facts();
    assert!(facts.slots > 0, "allocated slots survive the exit");
    assert_eq!(
        facts.active_slots, 0,
        "a scan-only target's exit must retire every slot its unpinned object held"
    );
}

#[test]
fn lifecycle_exit_before_discovery_service_stays_explicitly_uncorroborated() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_before_load();
    // Pin the wall tick quantum: the pins below measure exit-accounting
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    fixture.load();
    engine.request_refresh(fixture.child.pid(), None);
    // The workload did load and acquire its provider, but the observer has
    // deliberately not serviced the request when this exact generation exits.
    fixture.exit_and_reap();
    refresh_inventory_once(&mut engine);
    engine.publish_current_capture_facts().unwrap();

    assert!(engine.expected_target_exit());
    assert!(engine.view_table.views.is_empty());
    assert!(
        (engine.publish.modules.iter())
            .all(|module| module.scanned.is_read_from_file()),
        "only the staged file survives the exit"
    );
    assert_eq!(engine.publish.discovery.uncorroborated, 1, "{:?}", engine.publish.discovery);
    assert_eq!(engine.publish.discovery.conflicts, 0);
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    assert!(!engine.publish.discovery.modules[0].corroborated);
    assert_eq!(
        engine.publish.discovery.modules[0].corroboration,
        ["uncorroborated"]
    );
    assert!(
        engine.publish.plan.skipped.is_empty(),
        "a proven owned exit is not discovery loss: {:?}",
        engine.publish.plan.skipped
    );
}
