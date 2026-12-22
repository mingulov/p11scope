/// T8: the restricted rotation never moves the fairness cursor:
/// an ordinary rotation picks identically whether a demand
/// rotation ran before it. Two coordinators over one lane prove
/// it behaviorally (no cursor accessor needed). Mutation: drop
/// the cursor restore and the second ordinary rotation starts
/// past the demand picks.
#[test]
fn demand_t8_restricted_rotation_preserves_cursor() {
    let provider = self_mapped_shared_object();
    let (lane, object) = lane_over_file(&provider, "demand-t8-test");
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a second live pid");
    let other = child.id();
    let mut first = coordinator_for_demand();
    let caller_a =
        preedge_caller_for_demand(&mut first, &lane, std::process::id(), object, now);
    preedge_caller_for_demand(&mut first, &lane, other, object, now);
    let demand_picks = first.demand_refresh_attempts(&lane, &BTreeSet::from([caller_a]));
    assert_eq!(demand_picks.len(), 1);
    assert_eq!(demand_picks[0].caller, caller_a);
    let after_demand = first.semantic_refresh_attempts(&lane, None, |_| true);
    let mut second = coordinator_for_demand();
    preedge_caller_for_demand(&mut second, &lane, std::process::id(), object, now);
    preedge_caller_for_demand(&mut second, &lane, other, object, now);
    let plain = second.semantic_refresh_attempts(&lane, None, |_| true);
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(after_demand.len(), plain.len());
    assert!(
        after_demand
            .iter()
            .zip(plain.iter())
            .all(|(a, b)| a.caller == b.caller && a.slot == b.slot && a.module == b.module),
        "the ordinary rotation is blind to the demand rotation before it"
    );
}

/// A provider file rotated after pinning never confirms here:
/// on identity filesystems the proof trusts the key, so the
/// source falls back (the pass re-pins and retries) with one
/// aggregated note. Mutation: drop the unchanged pre-check and
/// the rotated file reports map loss instead of falling back.
#[test]
fn demand_rotated_provider_falls_back_to_pass() {
    let mut coordinator = coordinator_for_demand();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::copy("/bin/true", &path).unwrap();
    let (lane, _object) = lane_over_file(&path, "demand-rotated-test");
    std::fs::write(&path, "p11scope-fixture:rotated-bytes").unwrap();
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid, 11, 1, SLOT, now,
    )]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &raw,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert!(admission.attempted.is_empty());
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::FallbackToPass {
            pid,
            slot: SLOT,
            calls: 1,
        }]
    );
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].subject, "demand fallback to pass");
    assert_eq!(
        coordinator.registry().gap_classes(),
        &[GapClass::Note(NoteKind::DemandFallback)]
    );
}

/// T4: a live caller whose maps genuinely lack the required
/// object reports the loss vocabulary, with no edge and one
/// gap. The call proves past use; the fresh confirmation proves
/// it unloaded since.
#[test]
fn demand_t4_unmapped_provider_reports_map_loss() {
    let mut coordinator = coordinator_for_demand();
    let (_dir, lane, _object) = lane_over_unmapped_file("provider.so");
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid, 11, 1, SLOT, now,
    )]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &raw,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert!(admission.attempted.is_empty());
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::MapLoss {
            pid,
            slot: SLOT,
            loss: AttributionLoss::MappingChanged,
            calls: 1,
        }]
    );
    let caller = coordinator
        .adapter()
        .live_id(pid)
        .expect("the live caller stays admitted");
    assert_eq!(coordinator.registry().edges_of(caller).count(), 0);
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].subject, "demand maps attribution failed");
}

/// The incarnation rule, both directions: an ancient birth
/// cannot postdate the call; a future birth provably does; a
/// missing birth proves nothing.
#[test]
fn demand_incarnation_rule_directions() {
    assert!(
        !InventoryCoordinator::<OsProcessSource>::incarnation_moved_after_call(None, 1_000,)
    );
    assert!(
        !InventoryCoordinator::<OsProcessSource>::incarnation_moved_after_call(
            Some(1),
            u64::MAX / 2,
        )
    );
    let tick_ns = crate::discovery::pause::clock_tick_ns();
    let mono_now = crate::attach::monotonic_ns().expect("a test clock reads");
    let future_ticks = (mono_now + 3_600_000_000_000).div_ceil(tick_ns) + 1;
    assert!(
        InventoryCoordinator::<OsProcessSource>::incarnation_moved_after_call(
            Some(future_ticks),
            mono_now,
        )
    );
}

/// The exec rule follows hook order on the pid, across the two captures'
/// separate ticket domains: an exec after the call moves the image, one
/// before it and an unknown pid do not.
#[test]
fn demand_exec_rule_follows_hook_order() {
    let mut coordinator = coordinator_for_demand();
    let entry = entry_for(50, 11, 0, 1);
    let domain = NativeDomainId::mint();
    assert!(!coordinator.exec_moved_after_call(&entry));
    for (at, moved) in [(50, false), (150, true)] {
        read_lifecycle(
            &mut coordinator,
            domain,
            vec![lifecycle_record(EXEC, 50, at, (8, 99))],
            200,
        );
        assert_eq!(coordinator.exec_moved_after_call(&entry), moved);
    }
}

/// The demand step's mint instant is the installed scripted
/// clock when present, else the real monotonic clock: scripted
/// scenes mint in their scripted domain, production always at
/// the real clock.
#[test]
fn demand_step_now_prefers_the_installed_test_clock() {
    fn scripted() -> Option<u64> {
        Some(1_005)
    }
    let mut coordinator = coordinator_for_demand();
    let real = coordinator.demand_step_now().expect("the real clock reads");
    assert_ne!(real, 1_005);
    coordinator.set_demand_test_clock(scripted);
    assert_eq!(coordinator.demand_step_now(), Some(1_005));
}

/// A lane whose one provider object carries two call slots, the
/// shape of a real provider (every PKCS#11 function is a slot).
fn lane_two_slots_for_demand() -> AttestedSemanticLane {
    let slot = |index: u32, name: &str| crate::plan::Slot {
        index,
        descriptor_index: 0,
        object: OBJECT,
        object_path: "demand-test".into(),
        file_offset: 0x1000 + u64::from(index) * 0x10,
        names: vec![name.into()],
        aliased: false,
        semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: Vec::new(),
    };
    let plan =
        crate::plan::AttachPlan::from_slots(vec![slot(0, "C_Sign"), slot(1, "C_Verify")]);
    let subset = AttestedSubset::scripted(
        plan,
        crate::discovery::identity::PinnedObjects::empty(),
        BTreeMap::from([(OBJECT, BTreeSet::from([0, 1]))]),
    );
    AttestedSemanticLane::start(subset, &Scope::System, BackendSelection::Auto)
        .expect("a scripted subset forms a shell lane")
}

/// No process has this pid: every attempt on it ends `Exited`.
const DEAD: u32 = u32::MAX - 7;

fn bind_demand_image(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &AttestedSemanticLane,
    caller: u32,
    cookie: u64,
) {
    coordinator
        .semantic_bindings
        .insert_for_test(super::super::semantics::SemanticCallerBinding::scripted(
            CallerId(caller),
            ModuleKey::physical(7, 7, 777, None, "/demand/provider.so"),
            lane.domain(),
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            std::sync::Arc::new(PidPin::test_proc_only(1234)),
        ))
        .expect("a scripted binding inserts");
}

/// Every demand loss row in the published gaps, as (subject, pid,
/// reason): exact typed fields, compared by equality.
fn demand_loss_rows(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
) -> Vec<(String, Option<u32>, String)> {
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject != UNATTRIBUTED_CALLS_SUBJECT
                && LOST_CALL_SUBJECTS.contains(&gap.subject.as_str())
        })
        .map(|gap| (gap.subject.clone(), gap.pid, gap.reason.clone()))
        .collect()
}

/// One caller is one entry: every slot of one provider object
/// folds into the same queued source (first slot reported, calls
/// summed), so a caller costs one attempt and one outcome, never
/// one per PKCS#11 function. Mutation: key the queue by slot and
/// two entries appear.
#[test]
fn demand_intake_one_entry_per_caller_object_across_slots() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_two_slots_for_demand();
    let raw = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(50, 11, 1, 0, 100),
        decoded_record_for_test(50, 11, 1, 1, 110),
        decoded_record_for_test(50, 11, 1, 1, 120),
        decoded_record_for_test(51, 12, 1, 1, 130),
    ]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &raw,
        NOW,
        &mut detected_now(),
        &mut allowance(0),
    );
    assert_eq!(
        admission.outcomes,
        vec![
            DemandOutcome::Deferred {
                pid: 50,
                slot: 0,
                calls: 3,
            },
            DemandOutcome::Deferred {
                pid: 51,
                slot: 1,
                calls: 1,
            },
        ]
    );
    assert_eq!(coordinator.admission.queue.len(), 2);
    // A later quantum's other slot folds into the same entry.
    let later =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(50, 11, 1, 1, 90)]);
    coordinator.admit_demand_sources(
        &lane,
        &later,
        NOW,
        &mut detected_now(),
        &mut allowance(0),
    );
    assert_eq!(coordinator.admission.queue.len(), 2);
    assert_eq!(coordinator.admission.queue[0].calls, 4);
    assert_eq!(coordinator.admission.queue[0].first_call_ns, 90);
}

/// Twin A (exact count, success side): a caller bound in the
/// Binding that queued it leaves the queue at the settle with no
/// loss row, and its later quanta never re-enter (bound images
/// skip intake), even once its pid is gone. Before the settle, a
/// queued entry outlived the bind and was re-attempted after the
/// caller exited, filing "exited before demand admission" rows
/// for calls that had all joined. Mutations: drop the settle's
/// resolution (the entry stays and a later attempt files Exited);
/// drop the bound check at intake (a later quantum re-queues).
#[test]
fn demand_twin_bound_caller_leaves_no_loss_row() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_two_slots_for_demand();
    let q1 = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(DEAD, 11, 1, 0, 100),
        decoded_record_for_test(DEAD, 11, 1, 1, 110),
        decoded_record_for_test(DEAD, 11, 1, 1, 120),
    ]);
    coordinator.admit_demand_sources(&lane, &q1, NOW, &mut detected_now(), &mut allowance(0));
    assert_eq!(coordinator.admission.queue.len(), 1);
    // The same Binding binds the image (the restricted or the
    // ordinary rotation): the settle resolves it.
    bind_demand_image(&mut coordinator, &lane, 40, 11);
    assert_eq!(
        coordinator.settle_demand_after_binding(lane.domain()),
        vec![DemandOutcome::ResolvedBound {
            caller: CallerId(40),
            pid: DEAD,
            slot: 0,
            calls: 3,
            shed: 0,
        }]
    );
    assert!(coordinator.admission.queue.is_empty());
    let q2 = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(DEAD, 11, 1, 0, 200),
        decoded_record_for_test(DEAD, 11, 1, 1, 210),
    ]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &q2,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert!(admission.attempted.is_empty());
    assert!(admission.outcomes.is_empty());
    assert!(coordinator.admission.queue.is_empty());
    assert_eq!(
        coordinator.settle_demand_after_binding(lane.domain()),
        Vec::new()
    );
    assert_eq!(demand_loss_rows(&mut coordinator), Vec::new());
}

/// Twin B (exact count, loss side): a caller that never binds
/// expires every call; across two quanta it files exactly ONE
/// loss row naming all five calls (three expired at the first
/// settle, two staged when the attempt finds it gone). Mutation:
/// key by slot (two rows), or count only the staged part.
#[test]
fn demand_twin_unbound_caller_names_every_expired_call_once() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_two_slots_for_demand();
    let q1 = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(DEAD, 11, 1, 0, 100),
        decoded_record_for_test(DEAD, 11, 1, 1, 110),
        decoded_record_for_test(DEAD, 11, 1, 1, 120),
    ]);
    coordinator.admit_demand_sources(&lane, &q1, NOW, &mut detected_now(), &mut allowance(0));
    assert_eq!(
        coordinator.settle_demand_after_binding(lane.domain()),
        Vec::new()
    );
    assert_eq!(coordinator.admission.queue[0].shed, 3);
    let q2 = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(DEAD, 11, 1, 1, 200),
        decoded_record_for_test(DEAD, 11, 1, 0, 210),
    ]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &q2,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::Exited {
            pid: DEAD,
            image: (11, 1),
            slot: 0,
            calls: 5,
            exe: None,
        }]
    );
    assert_eq!(
        demand_loss_rows(&mut coordinator),
        vec![(
            "caller exited before it could be identified".to_string(),
            Some(DEAD),
            format!("pid {DEAD} exited before demand admission; 5 calls unattributed"),
        )]
    );
}

/// A caller bound by another path after some of its calls expired
/// names exactly those calls once, and nothing for the calls the
/// bind routes. Mutations: drop the settle's expiry count (no
/// row); name `calls` instead of `shed` (wrong count).
#[test]
fn demand_bound_after_expiry_names_the_expired_calls_once() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_two_slots_for_demand();
    let q1 = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(DEAD, 11, 1, 0, 100),
        decoded_record_for_test(DEAD, 11, 1, 1, 110),
    ]);
    coordinator.admit_demand_sources(&lane, &q1, NOW, &mut detected_now(), &mut allowance(0));
    coordinator.settle_demand_after_binding(lane.domain());
    let q2 =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(DEAD, 11, 1, 1, 200)]);
    coordinator.admit_demand_sources(&lane, &q2, NOW, &mut detected_now(), &mut allowance(0));
    // A pass binds it before the next Binding: the resolve sweep
    // at intake drops it without an attempt.
    bind_demand_image(&mut coordinator, &lane, 41, 11);
    let q3 = RawJointQuantum::scripted_for_test(Vec::new());
    let admission = coordinator.admit_demand_sources(
        &lane,
        &q3,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::ResolvedBound {
            caller: CallerId(41),
            pid: DEAD,
            slot: 0,
            calls: 3,
            shed: 2,
        }]
    );
    assert!(coordinator.admission.queue.is_empty());
    assert_eq!(
        demand_loss_rows(&mut coordinator),
        vec![(
            DEMAND_SHED_RESIDUE_SUBJECT.to_string(),
            Some(DEAD),
            format!("pid {DEAD}: 2 calls expired unbound before demand admission; bound later"),
        )]
    );
}

/// A bound caller's leftover never takes the budget from a new
/// caller: with one attempt left, the new caller is attempted
/// (here it is gone too, so it exits with its exact count) and
/// the bound caller files nothing. Before the settle, the bound
/// caller's stale entries sat ahead in first-seen order, took
/// every attempt (each a false Exited), and the new caller waited
/// past its own exit: its whole batch shed. Mutation: drop the
/// resolution (the old entry takes the attempt; the new one
/// defers).
#[test]
fn demand_bound_leftover_never_starves_a_new_caller() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_two_slots_for_demand();
    let q1 = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(DEAD, 11, 1, 0, 100),
        decoded_record_for_test(DEAD, 11, 1, 1, 110),
    ]);
    coordinator.admit_demand_sources(&lane, &q1, NOW, &mut detected_now(), &mut allowance(0));
    bind_demand_image(&mut coordinator, &lane, 42, 11);
    coordinator.settle_demand_after_binding(lane.domain());
    let other = DEAD - 1;
    let q2 = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(other, 12, 1, 1, 300),
        decoded_record_for_test(other, 12, 1, 0, 310),
    ]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &q2,
        NOW,
        &mut detected_now(),
        &mut allowance(1),
    );
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::Exited {
            pid: other,
            image: (12, 1),
            slot: 1,
            calls: 2,
            exe: None,
        }]
    );
    assert_eq!(
        demand_loss_rows(&mut coordinator),
        vec![(
            "caller exited before it could be identified".to_string(),
            Some(other),
            format!("pid {other} exited before demand admission; 2 calls unattributed"),
        )]
    );
}

/// Leaving the queue without a loss outcome names the expired
/// calls once per ending (bound later, custody refused, handed
/// to the pass, retries spent); a requeued retry keeps them and
/// names nothing yet. Mutations: drop the requeue guard (a row
/// per retry); drop the residue (no rows).
#[test]
fn demand_verdict_endings_name_expired_calls_once() {
    let mut coordinator = coordinator_for_demand();
    coordinator.admission.bindings = 5;
    let with_shed = |pid: u32, cookie: u64, attempts: u8, shed: u64| {
        let mut entry = entry_for(pid, cookie, attempts, 3);
        entry.shed = shed;
        entry
    };
    let attempted = vec![
        AttemptedDemand {
            entry: with_shed(60, 21, 0, 1),
            caller: CallerId(10),
        },
        AttemptedDemand {
            entry: with_shed(61, 22, 0, 2),
            caller: CallerId(11),
        },
        AttemptedDemand {
            entry: with_shed(62, 23, 0, 0),
            caller: CallerId(12),
        },
        AttemptedDemand {
            entry: with_shed(63, 24, 0, 2),
            caller: CallerId(13),
        },
        AttemptedDemand {
            entry: with_shed(64, 25, DEMAND_ATTEMPTS_PER_SOURCE - 1, 1),
            caller: CallerId(14),
        },
        AttemptedDemand {
            entry: with_shed(65, 26, 0, 2),
            caller: CallerId(15),
        },
    ];
    let failed = DemandBindVerdict::PrepareFailed { deferral: true };
    let lane = lane_for_demand();
    bind_demand_image(&mut coordinator, &lane, 10, 21);
    bind_demand_image(&mut coordinator, &lane, 12, 23);
    coordinator.note_demand_binder_verdicts(
        lane.domain(),
        attempted,
        &[
            (CallerId(10), DemandBindVerdict::Bound),
            (CallerId(11), DemandBindVerdict::CustodyRefused),
            (CallerId(12), DemandBindVerdict::Bound),
            (CallerId(13), DemandBindVerdict::NoModule),
            (CallerId(14), failed),
            (CallerId(15), failed),
        ],
    );
    assert_eq!(coordinator.admission.queue.len(), 1, "only the retry stays");
    assert_eq!(coordinator.admission.queue[0].shed, 2);
    let rows = demand_loss_rows(&mut coordinator);
    let expect = |pid: u32, shed: u64, ending: &str| {
        (
            DEMAND_SHED_RESIDUE_SUBJECT.to_string(),
            Some(pid),
            format!(
                "pid {pid}: {shed} calls expired unbound before demand admission; {ending}"
            ),
        )
    };
    assert_eq!(
        rows,
        vec![
            expect(60, 1, "bound later"),
            expect(61, 2, "custody refused"),
            expect(63, 2, "handed to the pass path"),
            expect(64, 1, "handed to the pass path"),
        ]
    );
}

/// An attempt that hands a queued caller to the pass names the
/// calls that already expired, once. Mutation: drop the residue
/// at the attempt-loop handoff (no row).
#[test]
fn demand_attempt_fallback_names_expired_calls_once() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let q1 = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(pid, 11, 1, SLOT, now),
        decoded_record_for_test(pid, 11, 1, SLOT, now),
    ]);
    coordinator.admit_demand_sources(&lane, &q1, NOW, &mut detected_now(), &mut allowance(0));
    coordinator.settle_demand_after_binding(lane.domain());
    // The empty scripted pins name no summary for the object, so
    // the edge probe hands the caller to the pass.
    let q2 = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid, 11, 1, SLOT, now,
    )]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &q2,
        NOW,
        &mut detected_now(),
        &mut allowance(1),
    );
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::FallbackToPass {
            pid,
            slot: SLOT,
            calls: 3,
        }]
    );
    assert_eq!(
        demand_loss_rows(&mut coordinator),
        vec![(
            DEMAND_SHED_RESIDUE_SUBJECT.to_string(),
            Some(pid),
            format!(
                "pid {pid}: 2 calls expired unbound before demand admission; handed to the pass path"
            ),
        )]
    );
}

/// A caller gone before admission still names the provider it called: the
/// probe that recorded the calls sits in that provider's file.
#[test]
fn demand_exited_caller_names_the_provider_it_called() {
    const DEAD: u32 = u32::MAX;
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (lane, object) = lane_over_file(&provider, "demand-exited-test");
    let own = std::process::id();
    let live = preedge_caller_for_demand(&mut coordinator, &lane, own, object, NOW);
    let module = coordinator
        .registry()
        .edges_of(live)
        .next()
        .expect("the live caller maps the provider")
        .module;
    let raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(DEAD, 11, 1, SLOT, 100)]);
    coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    coordinator.registry_mut().publish();
    let named: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.pid == Some(DEAD))
        .map(|gap| (gap.module, gap.caller))
        .collect();
    assert_eq!(named, vec![(Some(module), None)]);
}

/// The nested cell judges the same rows: its list and the product's agree.
#[test]
fn demand_loss_rows_and_the_nested_cell_agree() {
    // Runtime read, not `include_str!` (depcheck cannot map manifest-concat
    // include paths).
    let checks = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/ci/nest_verify_keysize_checks.py"
    ))
    .expect("the cell's checks read");
    let list = checks
        .split_once("DEMAND_LOSS_SUBJECTS = frozenset((")
        .and_then(|(_, rest)| rest.split_once("))"))
        .expect("the cell lists its subjects")
        .0;
    let judged: BTreeSet<&str> = list.split('"').skip(1).step_by(2).collect();
    assert_eq!(judged, BTreeSet::from(LOST_CALL_SUBJECTS));
}

/// Calls that expired in the queue keep the provider they were made to.
#[test]
fn demand_expired_calls_keep_their_provider() {
    let mut coordinator = coordinator_for_demand();
    coordinator.note_demand_shed_residue(Some(ModuleId(3)), 50, 2, "bound later");
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].module, Some(ModuleId(3)));
}

/// A process that ran another program between the call and the bind is
/// bound for that other program: the queued calls are named as lost, never
/// taken for bound.
#[test]
fn demand_bound_for_another_program_names_the_calls() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    bind_demand_image(&mut coordinator, &lane, 0, 12);
    let outcomes = coordinator.note_demand_binder_verdicts(
        lane.domain(),
        vec![AttemptedDemand {
            entry: entry_for(50, 11, 0, 1),
            caller: CallerId(0),
        }],
        &[(CallerId(0), DemandBindVerdict::Bound)],
    );
    assert!(matches!(
        outcomes[..],
        [DemandOutcome::ImageMoved { calls: 2, .. }]
    ));
    let rows = demand_loss_rows(&mut coordinator);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "caller image moved before demand admission");
    assert_eq!(rows[0].1, Some(50));
}

/// A process that was bound and ended before the verdict ran no other
/// program. Nothing is claimed about its calls here: the pass settles them,
/// or names them at the end of the Binding.
#[test]
fn demand_bound_and_ended_is_not_another_program() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let outcomes = coordinator.note_demand_binder_verdicts(
        lane.domain(),
        vec![AttemptedDemand {
            entry: entry_for(50, 11, 0, 1),
            caller: CallerId(0),
        }],
        &[(CallerId(0), DemandBindVerdict::Bound)],
    );
    assert!(matches!(
        outcomes[..],
        [DemandOutcome::FallbackToPass { calls: 2, .. }]
    ));
    assert_eq!(coordinator.admission.leaving.len(), 1);
    assert_eq!(demand_loss_rows(&mut coordinator), vec![]);
}

/// Under another `/proc` numbering the kernel's pid names a stranger: the
/// source goes to the pass and no process is admitted.
#[test]
fn demand_admission_needs_the_kernels_numbering() {
    use crate::pidns::test_seam::{nested, with_numbering};
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (lane, _) = lane_over_file(&provider, "demand-numbering-test");
    let pid = std::process::id();
    let first_call = crate::attach::monotonic_ns().expect("a test clock reads");
    let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid, 11, 1, SLOT, first_call,
    )]);
    let admission = with_numbering(nested(), || {
        coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        )
    });
    assert!(admission.attempted.is_empty());
    assert!(matches!(
        admission.outcomes[..],
        [DemandOutcome::FallbackToPass { calls: 1, .. }]
    ));
    assert_eq!(coordinator.adapter().live_id(pid), None);
}

/// How the caller of [`moved_row`] stands to the capture's exec records.
#[derive(Clone, Copy)]
struct MovedCase {
    /// Exec records start here.
    covered_ns: u64,
    /// A later pass, at 1_800, found the caller unchanged.
    rechecked: bool,
    /// The revalidation pass of an older caller ended here.
    revalidated_ns: Option<u64>,
    through_ns: u64,
    first_call_ns: u64,
    lost: bool,
}

const MOVED: MovedCase = MovedCase {
    covered_ns: 500,
    rechecked: true,
    revalidated_ns: None,
    through_ns: 5_000,
    first_call_ns: 2_000,
    lost: false,
};

/// The row of a process that ran exec after its 2 calls. Its caller was
/// scanned from 900 on, admitted at 1_000 and ended by an exec.
fn moved_row(
    records: Vec<p11scope_ebpf_common::DiscoveryRecord>,
    case: MovedCase,
) -> (CallerId, Option<CallerId>, String) {
    let mut coordinator = coordinator_for_demand();
    let pid = std::process::id();
    let events = coordinator.adapter_mut().reconcile_one(
        pid,
        None,
        &mut |_| ImageAuthority::ScanPinned,
        900,
        &mut || Some(1_000),
        SuccessorAdmission::Unrestricted,
    );
    coordinator.apply_reconcile_events(&events, 900);
    let old = coordinator
        .adapter()
        .live_id(pid)
        .expect("the harness pid mints");
    if case.rechecked {
        coordinator.adapter_mut().reconcile_one(
            pid,
            Some(old),
            &mut |_| ImageAuthority::ScanPinned,
            1_800,
            &mut || Some(1_800),
            SuccessorAdmission::Unrestricted,
        );
    }
    let events = coordinator.adapter_mut().exec_transition_scoped(old, 9_000);
    coordinator.apply_reconcile_events(&events, 9_000);
    let domain = NativeDomainId::mint();
    coordinator
        .binder
        .note_exec_coverage(crate::attach::capture::ExecCoverage::scripted(
            domain,
            case.covered_ns,
        ));
    if case.revalidated_ns.is_some() {
        coordinator
            .binder
            .note_revalidation(domain, case.covered_ns, HashSet::from([old]));
        coordinator
            .programs
            .note_revalidated(domain, case.revalidated_ns);
    }
    read_lifecycle(&mut coordinator, domain, records, case.through_ns);
    if case.lost {
        coordinator.exec_stash.exec_loss_domains.insert(domain);
    }
    let entry = DemandEntry {
        first_call_ns: case.first_call_ns,
        ..entry_for(pid, 11, 0, 1)
    };
    coordinator.note_demand_moved(&entry, Instant::now());
    coordinator.registry_mut().publish();
    let rows: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == LOST_CALL_SUBJECTS[1])
        .collect();
    assert_eq!(rows.len(), 1);
    (old, rows[0].caller, rows[0].reason.clone())
}

/// Calls made before an exec belong to the caller that was admitted before
/// them, when the exec records leave no room for another program: records
/// that cover its whole life, or its revalidation after they started.
#[test]
fn demand_calls_before_an_exec_keep_their_caller() {
    let pid = std::process::id();
    let older = MovedCase {
        covered_ns: 1_200,
        rechecked: false,
        revalidated_ns: Some(1_500),
        ..MOVED
    };
    for case in [MOVED, older] {
        let (old, caller, reason) =
            moved_row(vec![lifecycle_record(EXEC, pid, 3_000, (8, 2))], case);
        assert_eq!(caller, Some(old));
        assert_eq!(
            reason,
            format!(
                "pid {pid} now proves another image (staged 11/1); 2 calls made by this caller \
                 before its exec, without details"
            )
        );
    }
}

/// Without that proof the row names no caller, and never the later program.
#[test]
fn demand_calls_before_an_exec_name_no_unproven_caller() {
    let pid = std::process::id();
    let exec = |at, file| lifecycle_record(EXEC, pid, at, file);
    let last = exec(3_000, (8, 2));
    let plain = "2 calls unattributed";
    let first = "2 calls unattributed; exe 8:1";
    let older = MovedCase {
        covered_ns: 1_200,
        rechecked: false,
        ..MOVED
    };
    for (case, records, moved, ending) in [
        (
            "an exec between the admission and the calls",
            vec![exec(1_500, (8, 1)), last],
            MOVED,
            first,
        ),
        (
            "an exec while the caller was scanned",
            vec![exec(950, (8, 1)), last],
            MOVED,
            first,
        ),
        (
            "an exec in between is no longer kept",
            vec![exec(1_500, (8, 1)), last, exec(4_000, (8, 3))],
            MOVED,
            plain,
        ),
        (
            "nothing shows which side of the exec the image was read on",
            vec![last],
            MovedCase {
                rechecked: false,
                ..MOVED
            },
            plain,
        ),
        (
            "the records started later and no pass revalidated the caller",
            vec![last],
            older,
            plain,
        ),
        (
            "the revalidation may have read the later image",
            vec![last],
            MovedCase {
                revalidated_ns: Some(3_100),
                ..older
            },
            plain,
        ),
        (
            "records before the calls are still unread",
            vec![last],
            MovedCase {
                through_ns: 1_900,
                ..MOVED
            },
            plain,
        ),
        (
            "the calls came before the admission",
            vec![last],
            MovedCase {
                first_call_ns: 990,
                ..MOVED
            },
            plain,
        ),
        (
            "a record was lost",
            vec![last],
            MovedCase {
                lost: true,
                ..MOVED
            },
            plain,
        ),
    ] {
        let (_, caller, reason) = moved_row(records, moved);
        assert_eq!(caller, None, "{case}");
        assert!(reason.ends_with(ending), "{case}: {reason}");
    }
}
