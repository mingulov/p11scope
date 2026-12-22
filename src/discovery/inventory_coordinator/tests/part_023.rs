
#[test]
fn a_leader_exit_under_a_mismatched_numbering_records_nothing() {
    // The same cross-numbering lookup as the exec hook: the LEADER_EXIT
    // tgid is the kernel's number, looked up as an observer-/proc pid.
    // Under a mismatched numbering the exit must record nothing — no
    // link-loss gap on the unrelated caller whose number coincides, and
    // no tail uncertainty fencing it. (Scripted scenes cannot bind, so
    // the gap is the discriminating half; the tail set is the cheap
    // invariant for the fenced-caller concern.)
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = 1_500;
    record.pid_tgid = (7u64 << 32) | 7u64;
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    let drain = DiscoveryBatch::scripted(native.domain, vec![record], native.stamps.tick());
    let receipt =
        crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::nested(), || {
            assert!(
                !crate::pidns::numbering().agrees(),
                "the scene runs mismatched"
            );
            native.stage(NativeBatch::Lifecycle(drain))
        });
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    assert!(
        !native.scene.coordinator.semantic_tail.tail_uncertain.contains(&caller),
        "no fence on the unrelated caller"
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !native
            .gap_subjects()
            .contains(&"leader task link loss".to_string()),
        "no link-loss gap: {:?}",
        native.gap_subjects()
    );
}

#[test]
fn an_exec_hook_with_a_stale_staging_clock_mints_no_successor() {
    // The successor's binding safety needs the staging clock (its
    // first_seen) to be later than the hook's timestamp: at or before
    // it, the binder would refuse every row the successor ever reads,
    // since a proved exec of its thread group sits at or after its
    // admission. When now_ns <= hook_ts_ns the hook refuses with a gap
    // and the proved old incarnation retires without a successor. Both
    // the boundary (equal) and a strictly stale clock refuse.
    for (hook_ts_ns, now_ns) in [(1_500, 1_500), (1_500, 1_400)] {
        let (mut native, caller) = NativeScene::new();
        native.answer(7, 500, 41);
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        let at = native.stamps.tick();
        let drain = exec_hook_drain(native.domain, at, hook_ts_ns);
        assert!(
            hook_ts_ns >= 50,
            "the hook is ordered against the admission"
        );
        assert!(
            now_ns <= hook_ts_ns,
            "the staging clock is not later than the hook"
        );
        let receipt = native.scene.coordinator.stage_native(
            NativeBatch::Lifecycle(drain),
            &mut native.cookies,
            now_ns,
        );
        let [CallerEvent::Retired { id, .. }] = receipt.events.as_slice() else {
            panic!(
                "the proved end retires without a successor: {:?}",
                receipt.events
            );
        };
        assert_eq!(*id, caller);
        assert_eq!(native.scene.coordinator.adapter.live_id(7), None);
        native.scene.coordinator.commit_batch(false).unwrap();
        assert!(
            native
                .gap_subjects()
                .contains(&"successor admission refused with a stale staging clock".to_string()),
            "the staging-clock refusal is disclosed: {:?}",
            native.gap_subjects()
        );
        assert!(
            !native
                .gap_subjects()
                .contains(&"exec successor minted without a held predecessor".to_string())
        );
    }
}

#[test]
fn a_bound_caller_without_a_mapping_edge_stays_module_level() {
    let (mut native, _) = NativeScene::new();
    native.scene.source.spawn(8, 600);
    native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 70)
        .unwrap();
    native.answer(8, 600, 55);
    let row = native.row(55, 1, 8, 100, 0);
    native.witness(vec![row]);
    let unbound = native.module_unbound().unwrap();
    assert_eq!(unbound.reasons.get("no_mapping_edge"), Some(&1));
    assert!(
        native
            .gap_subjects()
            .contains(&"native witness without mapping evidence".to_string())
    );
    assert_eq!(
        native.scene.coordinator.registry.edge_count(),
        1,
        "a witness never invents a mapping"
    );
}

#[test]
fn counted_use_still_binds_after_capture_coverage_ended() {
    // C7 C4: a count is a positive fact like its witness, so it
    // stages after stop too.
    let (mut native, caller) = NativeScene::new();
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    native.scene.coordinator.end_capture_coverage(90);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        }
    );
}

#[test]
fn a_bound_row_publishes_its_first_sight_count() {
    // C7 C4: bound to an admitted caller incarnation with a count ≥
    // 1, the edge reads `counted` — the count, first record, and
    // pass-resolution recency publish together.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let mut row = native.row(41, 1, 7, 100, 0);
    row.entry_count = 3;
    native.witness(vec![row]);
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        }
    );
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 3);
    assert_eq!(edge.entry_first_seen_ns, Some(100));
    assert_eq!(edge.entry_last_seen_ns, Some(1011));
    assert_eq!(
        registry.entry_observation(edge),
        crate::discovery::caller_registry::EntryObservation::Observed
    );
}

#[test]
fn refresh_counts_advance_the_published_count_at_pass_resolution() {
    // Recency names the read that observed the rise (1011, then
    // 1071) — never the first record, never the commit. The
    // wrong-pass mutation restamps this and fails here.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 10);
    assert_eq!(edge.entry_first_seen_ns, Some(100));
    assert_eq!(edge.entry_last_seen_ns, Some(1071));
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        }
    );
    // A stale refresh (below the staged count) moves nothing.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 10);
    assert_eq!(edge.entry_last_seen_ns, Some(1071));
}

#[test]
fn counts_for_a_pending_row_stage_when_it_binds() {
    // The refresh arrives while the row waits for its horizons: the
    // edge reads pending-unknown with no count, and binds with the
    // maximum of first sight and refresh once the horizons arrive.
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let mut row = native.row(41, 1, 7, 100, 0);
    row.entry_count = 2;
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 5)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 0, "nothing stages while pending");
    assert_eq!(
        native.scene.coordinator.presented_coverage(edge),
        UseCoverage::Unknown(UnknownReason::PendingFirstUse)
    );
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 5);
    assert_eq!(edge.entry_first_seen_ns, Some(100));
    assert_eq!(edge.entry_last_seen_ns, Some(1031));
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        }
    );
}

#[test]
fn counts_for_a_late_bound_row_carry_the_pre_admission_calls() {
    // Late binding: the row was recorded before the admission (t0
    // 40 < 50) with a first-sight count of 2. The late bind proves
    // the same task held the same image from the row to the
    // sighting (live cookie match, clean exec window), so those
    // two calls are this caller's: the edge counts them, and the
    // refresh to 5 reads 5 since t0, never a post-admission 3.
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let mut row = native.row(41, 1, 7, 40, 0);
    row.entry_count = 2;
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 5)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 5);
    assert_eq!(edge.entry_first_seen_ns, Some(40));
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 40,
            lossy: false,
            pid_exit: false
        }
    );
}

#[test]
fn counts_for_a_late_bound_row_with_no_post_admission_growth_stay_counted() {
    // The cgroup fork-child shape (CI run 45046518330): every call
    // happened before the admission, so the refresh equals the
    // first sight. The known count is published on the bound
    // caller's edge; the edge never falls back to a bare witness.
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let mut row = native.row(41, 1, 7, 40, 0);
    row.entry_count = 1507;
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 1507)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 1507, "the known count is never dropped");
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 40,
            lossy: false,
            pid_exit: false
        }
    );
}

/// A system-scope native lane attached at 30 with pid 7 (start 500)
/// alive but not yet admitted: no caller holds its tgid.
fn attached_before_admission() -> NativeScene {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(30, ScopeCustody::System);
    native.scene.coordinator.commit_batch(false).unwrap();
    native
}

/// Admits pid 7 at 50 the way a later scan does, and projects it.
fn admit_late(native: &mut NativeScene) -> CallerId {
    let caller = native
        .scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    caller
}

#[test]
fn counts_for_a_row_read_before_admission_carry_across_the_late_resight() {
    // The cgroup fork-child ordering: the probe is live, the child
    // fires 1507 calls and its row is read while no caller holds
    // the tgid; a later pass admits the same process, and the next
    // witness read re-sights it. The held count stays pending
    // across that interval and lands on the bound caller from t0.
    let mut native = attached_before_admission();
    let mut row = native.row(41, 1, 7, 40, 0);
    row.entry_count = 1507;
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 1507)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    assert_eq!(registry.edges().count(), 0, "nothing is attributed yet");
    assert_eq!(registry.witness_census().pending, 1);
    assert_eq!(native.module_unbound(), None, "the row is still owed");
    let caller = admit_late(&mut native);
    native.answer(7, 500, 41);
    native.read(Vec::new());
    native.drain();
    native.read(Vec::new());
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    assert_eq!(registry.witness_census().pending, 0);
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the late-admitted caller has an edge");
    assert_eq!(edge.entry_count, 1507, "the held count is never dropped");
    assert_eq!(edge.entry_first_seen_ns, Some(40));
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 40,
            lossy: false,
            pid_exit: false
        }
    );
    assert_eq!(native.module_unbound(), None);
}

#[test]
fn counts_for_a_row_read_before_an_unclean_admission_stay_module_level() {
    // Guard twin: an exec between the row and the admission voids
    // the late window. The earlier count never reaches the caller
    // edge; it survives as the module's lower bound instead.
    let mut native = attached_before_admission();
    let mut row = native.row(41, 1, 7, 40, 0);
    row.entry_count = 1507;
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 1507)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let caller = admit_late(&mut native);
    native.answer(7, 500, 41);
    let at = native.stamps.tick();
    native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        native.domain,
        vec![exec_record(41, 7, 45, 8, 99)],
        at,
    )));
    native.read(Vec::new());
    native.drain();
    native.read(Vec::new());
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    assert_eq!(registry.witness_census().pending, 0);
    assert!(
        registry
            .edges()
            .filter(|edge| edge.caller == caller)
            .all(|edge| edge.entry_count == 0),
        "the pre-exec calls are never the caller's"
    );
    let unbound = native.module_unbound().expect("module-level positive");
    assert_eq!(unbound.rows, 1);
    assert_eq!(unbound.entries, 1507, "the known count folds to the module");
}

/// The prepared cgroup commit preserves counts for unnamed slots:
/// one real cgroup pass over the provider fixture absorbs
/// endpoints through the no-read commit, and its plan slots all
/// carry the `unknown` name (no export agreement in this scene),
/// so no setup evidence is recorded. Named-slot setup/ordinary
/// classification through the prepared absorb is pinned by the
/// mechanism twins below.
#[test]
fn cgroup_prepared_absorb_preserves_counts_for_unnamed_slots() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let _completion = coordinator.take_cgroup_completion().unwrap();
    assert!(
        coordinator.attach_set.len() > 0,
        "the cgroup pass absorbed endpoints"
    );
    assert!(
        coordinator.pairs.setup_endpoints.is_empty(),
        "unknown slot names carry no setup evidence"
    );
}

/// Named-slot classification through the prepared absorb: the
/// hooks-only endpoint lands in the setup evidence with no
/// provider read at consumption, while the ordinary endpoint
/// stays out.
#[test]
fn prepared_absorb_classifies_named_setup_endpoints() {
    let (native, _caller, setup, ordinary) = watched_native_with_setup_prepared();
    let setup_id = native.scene.delta.endpoints[setup].id;
    let ordinary_id = native.scene.delta.endpoints[ordinary].id;
    assert!(
        native.scene.coordinator.pairs.setup_endpoints.contains(&setup_id),
        "the prepared commit classifies its setup endpoint"
    );
    assert!(
        !native
            .scene
            .coordinator
            .pairs.setup_endpoints
            .contains(&ordinary_id),
        "the ordinary endpoint carries no setup evidence"
    );
}

/// A reused endpoint that later gains an ordinary alias loses its
/// setup classification: counted entries are preserved over stale
/// setup evidence.
#[test]
fn a_reused_endpoint_loses_setup_when_an_ordinary_alias_arrives() {
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, _caller) = watched_native();
    let (setup, _ordinary) = extend_with_setup(&mut native);
    let endpoint = native.scene.delta.endpoints[setup].id;
    assert!(
        native.scene.coordinator.pairs.setup_endpoints.contains(&endpoint),
        "plan 1 records the hooks-only endpoint as setup"
    );
    // Plan 2 reuses the same endpoint under an ordinary alias: the
    // endpoint is retained (no delta), but its slots no longer
    // prove setup-only use.
    let path = native.scene.path.clone();
    let module = fx::module_with_named_targets(
        &native.scene.pins,
        &path,
        &[
            (&path, 0x2000, "C_GetFunctionList"),
            (&path, 0x2000, "C_Initialize"),
        ],
    );
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let plan = fx::lower_named(std::slice::from_ref(&module), &native.scene.pins, policy);
    let absorbed = native
        .scene
        .coordinator
        .attach_set
        .absorb(&plan, &native.scene.pins);
    native
        .scene
        .coordinator
        .note_setup_endpoints(&plan, &absorbed);
    assert!(
        !native.scene.coordinator.pairs.setup_endpoints.contains(&endpoint),
        "the ordinary alias retires the stale setup evidence"
    );
}

#[test]
fn attach_tick_cutover_stamps_once() {
    // The lane start stamps the cutover; later stamps never move
    // it. Tests leave it unstamped (None) unless they set it.
    let (mut native, _) = watched_native();
    assert_eq!(native.scene.coordinator.pairs.attach_ticks, None);
    native.scene.coordinator.note_attach_ticks();
    native.scene.coordinator.pairs.attach_ticks = Some(123);
    native.scene.coordinator.note_attach_ticks();
    assert_eq!(native.scene.coordinator.pairs.attach_ticks, Some(123));
}

#[test]
fn counts_for_an_unbound_row_never_publish() {
    // R-C51-1 and DR-C51-PREADMIT: the row never binds, so its
    // first-sight count, its refreshes, and any later refresh all
    // drop — the edge keeps `use_before_admission` with a zero no
    // consumer reads as fact.
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 99);
    let mut row = native.row(41, 1, 7, 100, 0);
    row.entry_count = 7;
    native.read(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 9)]);
    native.drain();
    native.read(Vec::new());
    native.scene.coordinator.commit_batch(false).unwrap();
    native.counts_read(Vec::new(), vec![(41, 1, 0, 20)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Unknown(UnknownReason::UseBeforeAdmission)
    );
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 0);
    assert_eq!(edge.entry_first_seen_ns, None);
    assert_eq!(edge.entry_last_seen_ns, None);
    assert_eq!(
        native
            .module_unbound()
            .unwrap()
            .reasons
            .get("cookie_mismatch"),
        Some(&1)
    );
}

#[test]
fn lifecycle_loss_during_churn_never_freezes_a_loss_free_count() {
    // A bound pair keeps refreshing (churn) while the lifecycle
    // ring loses exec/exit records. The edge either tracks the
    // refreshes or reads lossy — never a frozen count under
    // counted/lossy:false with its caller still mapped.
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    let key = PairKey::of(&row);
    native.witness(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 10, "the pre-loss count stages");
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        },
        "pre-loss coverage is an exact count"
    );
    // Churn continues; the same read discloses lost lifecycle
    // records (an exec or exit of a watched caller may be among
    // them), then one more churn read follows.
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: native.scene.delta.endpoints[0].object,
        count: 25,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_anchor_ns = at + 1;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    batch.lifecycle_loss = Some(crate::attach::capture::LifecycleLoss {
        at_ns: at,
        reason: "the lifecycle ring lost records (DISCOVERY ring loss 0 -> 4411): \
                 an exec or exit of a watched caller may be among them"
            .into(),
    });
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.counts_read(Vec::new(), vec![(41, 1, 0, 40)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Non-vacuity: both churn refreshes reached the held pair, the
    // loss is disclosed, and the caller is still mapped and live.
    let held = native
        .scene
        .coordinator
        .pairs.pair_counts
        .get(&key)
        .map(|held| held.count)
        .unwrap_or(0);
    assert_eq!(held, 40, "both churn refreshes reached the held pair");
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "native capture lifecycle evidence lost"),
        "the lifecycle loss is a disclosed gap"
    );
    let record = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .expect("the caller is retained");
    assert!(!record.retired, "the caller is still live");
    let edge = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(
        edge.mapping,
        crate::discovery::caller_registry::MappingState::Mapped,
        "the caller is still mapped"
    );
    assert_eq!(
        edge.mapping_interruptions, 0,
        "no unload/reload interrupts the edge"
    );
    let coverage = native.scene.coverage(caller);
    let tracked = edge.entry_count == 40;
    let honest = matches!(
        coverage,
        UseCoverage::Counted { lossy: true, .. } | UseCoverage::Unknown(_)
    );
    assert!(
        tracked || honest,
        "frozen at {} with {coverage:?}: a stopped counter under disclosed loss \
             must read lossy, never counted/lossy:false",
        edge.entry_count
    );
}

#[test]
fn custody_loss_during_churn_never_freezes_a_loss_free_count() {
    // The PID-custody sibling of the lifecycle twin: custody loss
    // sets the same unproven gate that withholds bound-pair
    // staging, so the same disjunction holds here.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(7, 500));
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::PidHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    let key = PairKey::of(&row);
    native.witness(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 10, "the pre-loss count stages");
    native
        .scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidLost {
            at_ns: 2_000,
            reason: "scripted PID custody loss".into(),
        });
    native.counts_read(Vec::new(), vec![(41, 1, 0, 40)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let held = native
        .scene
        .coordinator
        .pairs.pair_counts
        .get(&key)
        .map(|held| held.count)
        .unwrap_or(0);
    assert_eq!(held, 40, "the churn refresh reached the held pair");
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "native capture scope custody unproven"),
        "the custody loss is a disclosed gap"
    );
    let edge = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(
        edge.mapping,
        crate::discovery::caller_registry::MappingState::Mapped,
        "the caller is still mapped"
    );
    let coverage = native.scene.coverage(caller);
    let tracked = edge.entry_count == 40;
    let honest = matches!(
        coverage,
        UseCoverage::Counted { lossy: true, .. } | UseCoverage::Unknown(_)
    );
    assert!(
        tracked || honest,
        "frozen at {} with {coverage:?}: a stopped counter under disclosed loss \
             must read lossy, never counted/lossy:false",
        edge.entry_count
    );
}

#[test]
fn a_count_placed_after_lifecycle_loss_reads_lossy() {
    // The production shape: the lifecycle ring loses records before
    // the driver is admitted, and the driver's pair places its
    // first count after the loss. The first-sight install lands via
    // pending placement while the later refresh is withheld once
    // bound — either way the edge must read lossy, never
    // counted/lossy:false.
    let mut scene = CaptureScene::new(2);
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    let mut lost = witness_batch();
    lost.health_read_ns = 60;
    lost.lifecycle_loss = Some(crate::attach::capture::LifecycleLoss {
        at_ns: 60,
        reason: "the lifecycle ring lost records (DISCOVERY ring loss 0 -> 4411): \
                 an exec or exit of a watched caller may be among them"
            .into(),
    });
    scene.coordinator.note_witness_batch(&lost);
    scene.coordinator.registry.publish();
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 70)
        .unwrap();
    let mut native = NativeScene::over(scene, 0);
    native.scene.attach_all(100, ScopeCustody::System);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 130, 0);
    let key = PairKey::of(&row);
    native.witness(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let held = native
        .scene
        .coordinator
        .pairs.pair_counts
        .get(&key)
        .map(|held| held.count)
        .unwrap_or(0);
    assert_eq!(held, 10, "the churn refresh reached the held pair");
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "native capture lifecycle evidence lost"),
        "the lifecycle loss is a disclosed gap"
    );
    let edge = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(
        edge.entry_count, 1,
        "the first-sight install lands; the refresh is withheld once bound"
    );
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 130,
            lossy: true,
            pid_exit: false
        },
        "a count placed after lifecycle loss reads lossy"
    );
}
