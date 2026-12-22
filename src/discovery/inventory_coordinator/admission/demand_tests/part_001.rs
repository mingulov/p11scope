// The plan holds one slot, so the required slot index is 0
// (attach plans demand dense indices).
const SLOT: u32 = 0;
const OBJECT: PinnedObjectId = PinnedObjectId(7);
const NOW: u64 = 1_000_000;

fn coordinator_for_demand() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .expect("a test coordinator builds")
}

fn lane_for_demand() -> AttestedSemanticLane {
    let slot = crate::plan::Slot {
        index: SLOT,
        descriptor_index: 0,
        object: OBJECT,
        object_path: "demand-test".into(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: Vec::new(),
    };
    let plan = crate::plan::AttachPlan::from_slots(vec![slot]);
    let subset = AttestedSubset::scripted(
        plan,
        crate::discovery::identity::PinnedObjects::empty(),
        BTreeMap::from([(OBJECT, BTreeSet::from([SLOT]))]),
    );
    AttestedSemanticLane::start(subset, &Scope::System, BackendSelection::Auto)
        .expect("a scripted subset forms a shell lane")
}

fn allowance(left: u32) -> DemandAllowance {
    DemandAllowance {
        attempts_left: left,
        deadline: Instant::now() + Duration::from_secs(60),
    }
}

fn detected_now() -> impl FnMut() -> Option<u64> {
    || Some(NOW)
}

fn entry_for(pid: u32, cookie: u64, attempts: u8, seen: u64) -> DemandEntry {
    DemandEntry {
        provider: None,
        pid,
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        },
        slot: SLOT,
        first_call_ns: 100,
        calls: 2,
        shed: 0,
        object: OBJECT,
        attempts,
        first_seen_binding: seen,
    }
}

/// An exhausted allowance intakes but attempts nothing: every
/// source defers, the queue holds all of them, no gap, no note.
#[test]
fn demand_exhausted_allowance_defers_everything_untouched() {
    for posed in [
        DemandAllowance {
            attempts_left: 0,
            deadline: Instant::now() + Duration::from_secs(60),
        },
        DemandAllowance {
            attempts_left: 4,
            deadline: Instant::now() - Duration::from_secs(1),
        },
    ] {
        let mut coordinator = coordinator_for_demand();
        let lane = lane_for_demand();
        let raw = RawJointQuantum::scripted_for_test(vec![
            decoded_record_for_test(50, 11, 1, SLOT, 100),
            decoded_record_for_test(51, 12, 1, SLOT, 100),
        ]);
        let mut allowance = posed;
        let admission = coordinator.admit_demand_sources(
            &lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance,
        );
        assert!(admission.attempted.is_empty());
        assert_eq!(
            admission.outcomes,
            vec![
                DemandOutcome::Deferred {
                    pid: 50,
                    slot: SLOT,
                    calls: 1,
                },
                DemandOutcome::Deferred {
                    pid: 51,
                    slot: SLOT,
                    calls: 1,
                },
            ]
        );
        assert_eq!(coordinator.admission.queue.len(), 2);
        assert_eq!(coordinator.admission.bindings, 1);
        coordinator.registry_mut().publish();
        assert!(coordinator.registry().gaps().is_empty());
    }
}

/// Re-seen sources fold into their queued entry: first instant
/// wins, call counts add up, one entry per source.
#[test]
fn demand_intake_dedupes_folds_min_and_sums() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let one = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(50, 11, 1, SLOT, 200),
        decoded_record_for_test(50, 11, 1, SLOT, 100),
    ]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &one,
        NOW,
        &mut detected_now(),
        &mut allowance(0),
    );
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::Deferred {
            pid: 50,
            slot: SLOT,
            calls: 2,
        }]
    );
    let two = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(50, 11, 1, SLOT, 300),
        decoded_record_for_test(50, 11, 1, SLOT, 50),
    ]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &two,
        NOW,
        &mut detected_now(),
        &mut allowance(0),
    );
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::Deferred {
            pid: 50,
            slot: SLOT,
            calls: 4,
        }]
    );
    assert_eq!(coordinator.admission.queue.len(), 1);
    let kept = &coordinator.admission.queue[0];
    assert_eq!(kept.first_call_ns, 50);
    assert_eq!(kept.calls, 4);
    assert_eq!(kept.attempts, 0);
}

/// A call on a slot the lane never binds (count-only records
/// among them) is not a demand source: no entry, no outcome.
#[test]
fn demand_intake_skips_non_required_slot() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(50, 11, 1, 99, 100)]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &raw,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert!(admission.attempted.is_empty());
    assert!(admission.outcomes.is_empty());
    assert!(coordinator.admission.queue.is_empty());
}

/// An already contradiction-refused image never enters the queue.
#[test]
fn demand_intake_skips_refused_image() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    assert!(
        coordinator
            .joint_capture_mut()
            .adapter_mut()
            .refuse_other_caller_image((11, 1))
    );
    let raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(50, 11, 1, SLOT, 100)]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &raw,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert!(admission.attempted.is_empty());
    assert!(admission.outcomes.is_empty());
    assert!(coordinator.admission.queue.is_empty());
}

/// Past the queue bound, intake drops with an exact per-source
/// outcome and files exactly one aggregated note.
#[test]
fn demand_queue_full_counts_and_notes_once() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let records: Vec<_> = (0..MAX_PENDING as u32 + 1)
        .map(|i| decoded_record_for_test(1_000 + i, 100 + i as u64, 1, SLOT, 100))
        .collect();
    let raw = RawJointQuantum::scripted_for_test(records);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &raw,
        NOW,
        &mut detected_now(),
        &mut allowance(0),
    );
    assert_eq!(coordinator.admission.queue.len(), MAX_PENDING);
    let full: Vec<_> = admission
        .outcomes
        .iter()
        .filter(|outcome| matches!(outcome, DemandOutcome::QueueFull { .. }))
        .collect();
    assert_eq!(
        full,
        vec![&DemandOutcome::QueueFull {
            pid: 1_000 + MAX_PENDING as u32,
            slot: SLOT,
            calls: 1,
        }]
    );
    assert_eq!(admission.outcomes.len(), MAX_PENDING + 1);
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].subject, "demand queue overflow");
    assert_eq!(
        coordinator.registry().gap_classes(),
        &[GapClass::Note(NoteKind::DemandFallback)]
    );
}

/// The binder-verdict mapping, every arm: bound reports
/// first/later by the queued wait, custody stands, an unmapped
/// or never-attempted caller falls back with one aggregated note.
#[test]
fn demand_note_binder_verdicts_maps_every_arm() {
    let mut coordinator = coordinator_for_demand();
    coordinator.admission.bindings = 5;
    let attempted = vec![
        AttemptedDemand {
            entry: entry_for(50, 11, 0, 5),
            caller: CallerId(0),
        },
        AttemptedDemand {
            entry: entry_for(51, 12, 0, 3),
            caller: CallerId(1),
        },
        AttemptedDemand {
            entry: entry_for(52, 13, 0, 5),
            caller: CallerId(2),
        },
        AttemptedDemand {
            entry: entry_for(53, 14, 0, 5),
            caller: CallerId(3),
        },
        AttemptedDemand {
            entry: entry_for(54, 15, 0, 5),
            caller: CallerId(4),
        },
    ];
    let outcomes = coordinator.note_demand_binder_verdicts(
        attempted,
        &[
            (CallerId(0), DemandBindVerdict::Bound),
            (CallerId(1), DemandBindVerdict::Bound),
            (CallerId(2), DemandBindVerdict::CustodyRefused),
            (CallerId(3), DemandBindVerdict::NoModule),
        ],
    );
    assert_eq!(
        outcomes,
        vec![
            DemandOutcome::BoundFirstQuantum {
                caller: CallerId(0),
                pid: 50,
                slot: SLOT,
                calls: 2,
            },
            DemandOutcome::BoundLater {
                caller: CallerId(1),
                pid: 51,
                slot: SLOT,
                calls: 2,
                quanta_waited: 2,
            },
            DemandOutcome::CustodyRefused {
                caller: CallerId(2),
                pid: 52,
                slot: SLOT,
                calls: 2,
            },
            DemandOutcome::FallbackToPass {
                pid: 53,
                slot: SLOT,
                calls: 2,
            },
            DemandOutcome::FallbackToPass {
                pid: 54,
                slot: SLOT,
                calls: 2,
            },
        ]
    );
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].subject, "demand fallback to pass");
    assert!(gaps[0].reason.contains('2'));
}

/// A prepare failure retries transiently at the back, then falls
/// back once the per-source attempts run out: two retries, third
/// strike hands over.
#[test]
fn demand_note_prepare_transient_retries_then_falls_back() {
    let mut coordinator = coordinator_for_demand();
    coordinator.admission.bindings = 1;
    let verdict = [(
        CallerId(0),
        DemandBindVerdict::PrepareFailed { deferral: true },
    )];
    let mut attempted = AttemptedDemand {
        entry: entry_for(50, 11, 0, 1),
        caller: CallerId(0),
    };
    for attempts in [1u8, 2] {
        let outcomes = coordinator.note_demand_binder_verdicts(vec![attempted], &verdict);
        assert_eq!(
            outcomes,
            vec![DemandOutcome::Deferred {
                pid: 50,
                slot: SLOT,
                calls: 2,
            }]
        );
        assert_eq!(coordinator.admission.queue.len(), 1);
        let back = coordinator.admission.queue.pop_front().unwrap();
        assert_eq!(back.attempts, attempts);
        attempted = AttemptedDemand {
            entry: back,
            caller: CallerId(0),
        };
    }
    let outcomes = coordinator.note_demand_binder_verdicts(vec![attempted], &verdict);
    assert_eq!(
        outcomes,
        vec![DemandOutcome::FallbackToPass {
            pid: 50,
            slot: SLOT,
            calls: 2,
        }]
    );
    assert!(coordinator.admission.queue.is_empty());
    coordinator.registry_mut().publish();
    assert_eq!(coordinator.registry().gaps().len(), 1);
}

/// T3: a pid with no live process to pin exits demand with the
/// exact call count and one named gap; nothing is attempted.
#[test]
fn demand_t3_exited_before_admission() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let dead = u32::MAX;
    let raw = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(dead, 11, 1, SLOT, 100),
        decoded_record_for_test(dead, 11, 1, SLOT, 150),
        decoded_record_for_test(dead, 11, 1, SLOT, 200),
    ]);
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
        vec![DemandOutcome::Exited {
            pid: dead,
            image: (11, 1),
            slot: SLOT,
            calls: 3,
            exe: None,
        }]
    );
    assert!(coordinator.admission.queue.is_empty());
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps[0].subject,
        "caller exited before it could be identified"
    );
    assert!(gaps[0].reason.contains(&dead.to_string()));
    assert!(gaps[0].reason.contains('3'));
}

/// Track the harness pid so the adapter proves the test
/// binary's exe path (the learned-path teacher for S3a/S3b).
fn track_self_for_departed_exe(coordinator: &mut InventoryCoordinator<OsProcessSource>) {
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let live = coordinator.adapter().live_id(pid);
    let events = coordinator.adapter_mut().reconcile_one(
        pid,
        live,
        &mut |_| ImageAuthority::ScanPinned,
        now,
        &mut || Some(now),
        SuccessorAdmission::Unrestricted,
    );
    coordinator.apply_reconcile_events(&events, now);
}

/// S3a: a departed caller whose stashed EXEC pair still maps in
/// a tracked caller is named by dev:ino plus the learned path,
/// and the path re-probes to the stashed pair.
#[test]
fn demand_s3a_departed_exe_named() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    track_self_for_departed_exe(&mut coordinator);
    let exe_path = std::env::current_exe().expect("a test binary path");
    let path = exe_path.to_str().expect("a utf-8 test path");
    let (dev, ino) = real_maps_identity(path).expect("the test binary probes");
    let cookie = 11u64;
    let dead = u32::MAX;
    coordinator.exec_stash.exec_exe.insert(
        DomainCookie::new(lane.domain(), cookie),
        StashedExec {
            dev,
            ino,
            hook_ts_ns: 50,
            pid_host: dead,
            gone_since: None,
        },
    );
    let entry = entry_for(dead, cookie, 1, NOW);
    let exe = coordinator.note_demand_exited(lane.domain(), &entry);
    let named = exe.expect("the stashed pair still maps in a tracked caller");
    assert_eq!((named.dev, named.ino), (dev, ino));
    let shown = named.path.expect("the learned path names the file");
    assert_eq!(real_maps_identity(&shown), Some((dev, ino)));
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps[0].reason,
        format!(
            "pid {dead} exited before demand admission; 2 calls unattributed; exe {dev}:{ino} ({shown})"
        )
    );
}

/// S3b: a stashed pair no tracked caller maps still names the
/// file by dev:ino, with no path suffix. The pair comes from a
/// plain file, which no exe path ever probes to.
#[test]
fn demand_s3b_departed_exe_devino_only() {
    use std::os::unix::fs::MetadataExt as _;
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    track_self_for_departed_exe(&mut coordinator);
    let tmp = std::env::temp_dir().join(format!("p11-s3b-{}", std::process::id()));
    std::fs::write(&tmp, b"stage 3 devino-only").expect("a temp file writes");
    let meta = std::fs::metadata(&tmp).expect("a temp file stats");
    let (dev, ino) = (meta.dev(), meta.ino());
    let cookie = 13u64;
    let dead = u32::MAX - 1;
    coordinator.exec_stash.exec_exe.insert(
        DomainCookie::new(lane.domain(), cookie),
        StashedExec {
            dev,
            ino,
            hook_ts_ns: 50,
            pid_host: dead,
            gone_since: None,
        },
    );
    let entry = entry_for(dead, cookie, 1, NOW);
    let exe = coordinator.note_demand_exited(lane.domain(), &entry);
    assert_eq!(
        exe,
        Some(DepartedExe {
            dev,
            ino,
            path: None
        })
    );
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps[0].reason,
        format!(
            "pid {dead} exited before demand admission; 2 calls unattributed; exe {dev}:{ino}"
        )
    );
    std::fs::remove_file(&tmp).expect("the temp file removes");
}

/// S3c: no stash key leaves the name unknown and the reason
/// byte-identical to the pre-stage-3 text.
#[test]
fn demand_s3c_departed_exe_unknown_stays_bare() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let dead = u32::MAX - 2;
    let entry = entry_for(dead, 17, 1, NOW);
    let exe = coordinator.note_demand_exited(lane.domain(), &entry);
    assert_eq!(exe, None);
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps[0].reason,
        format!("pid {dead} exited before demand admission; 2 calls unattributed")
    );
}

/// T11: Finish never intakes. Whatever is still queued is
/// counted skipped in one loss gap, per source, in order.
#[test]
fn demand_t11_finish_skips_queued() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let raw = RawJointQuantum::scripted_for_test(vec![
        decoded_record_for_test(50, 11, 1, SLOT, 100),
        decoded_record_for_test(51, 12, 1, SLOT, 100),
    ]);
    let admission = coordinator.admit_demand_sources(
        &lane,
        &raw,
        NOW,
        &mut detected_now(),
        &mut allowance(0),
    );
    assert_eq!(admission.outcomes.len(), 2);
    let outcomes = coordinator.skip_demand_at_finish();
    assert_eq!(
        outcomes,
        vec![
            DemandOutcome::SkippedAtFinish {
                pid: 50,
                slot: SLOT,
                calls: 1,
            },
            DemandOutcome::SkippedAtFinish {
                pid: 51,
                slot: SLOT,
                calls: 1,
            },
        ]
    );
    assert!(coordinator.admission.queue.is_empty());
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].subject, UNATTRIBUTED_CALLS_SUBJECT);
    assert_eq!(
        gaps[0].reason,
        "2 calls: 2 from programs not identified before the capture ended"
    );
    // An empty queue finishes silently: no outcomes, no gap.
    let outcomes = coordinator.skip_demand_at_finish();
    assert!(outcomes.is_empty());
    coordinator.registry_mut().publish();
    assert_eq!(coordinator.registry().gaps().len(), 1);
}

/// T2: a staged call that provably predates the pinned
/// incarnation (pid reuse shape) is never routed to it: the
/// record stays (a true observation of the current process) but
/// no edge is made and the calls report moved with one gap.
#[test]
fn demand_t2_reused_pid_reports_image_moved() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    let pid = std::process::id();
    let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid, 11, 1, SLOT, 1_000,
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
        vec![DemandOutcome::ImageMoved {
            pid,
            image: (11, 1),
            slot: SLOT,
            calls: 1,
        }]
    );
    let caller = coordinator
        .adapter()
        .live_id(pid)
        .expect("the current process stays admitted");
    assert_eq!(coordinator.registry().edges_of(caller).count(), 0);
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps[0].subject,
        "caller image moved before demand admission"
    );
}
