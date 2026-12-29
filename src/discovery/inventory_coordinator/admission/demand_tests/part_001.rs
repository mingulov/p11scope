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
        refused_binding: 0,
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
    coordinator.settle_demand_after_binding(lane.domain());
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

/// A refused image waits its turn like any other: with a cgroup its own call
/// is the only proof that binds it, and the refusal is about its key history.
#[test]
fn demand_intake_queues_a_refused_image() {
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
        &mut allowance(0),
    );
    assert_eq!(
        admission.outcomes,
        vec![DemandOutcome::Deferred {
            pid: 50,
            slot: SLOT,
            calls: 1,
        }]
    );
    assert_eq!(coordinator.admission.queue.len(), 1);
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
    let lane = lane_for_demand();
    bind_demand_image(&mut coordinator, &lane, 0, 11);
    bind_demand_image(&mut coordinator, &lane, 1, 12);
    let outcomes = coordinator.note_demand_binder_verdicts(
        lane.domain(),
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
        let outcomes = coordinator.note_demand_binder_verdicts(NativeDomainId::mint(), vec![attempted], &verdict);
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
    let outcomes = coordinator.note_demand_binder_verdicts(NativeDomainId::mint(), vec![attempted], &verdict);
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
    assert_eq!((gaps[0].pid, gaps[0].units), (Some(dead), Some(3)));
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

/// One record of the capture's exec and exit stream.
fn lifecycle_record(
    kind: u8,
    pid: u32,
    at_ns: u64,
    file: (u64, u64),
) -> p11scope_ebpf_common::DiscoveryRecord {
    // SAFETY: a plain integer record; all zeros is a valid value.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = kind;
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = at_ns;
    record.pointers[0] = file.0;
    record.pointers[1] = file.1;
    record
}

/// Read `records` in one complete drain that started at `through_ns`. The
/// domain is the capture's own, never the calling session's.
fn read_lifecycle(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    domain: NativeDomainId,
    records: Vec<p11scope_ebpf_common::DiscoveryRecord>,
    through_ns: u64,
) {
    let batch = crate::attach::capture::DiscoveryBatch::scripted(domain, records, through_ns);
    coordinator.programs.note_batch(&batch);
}

fn far_deadline() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn exited_row(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    entry: &DemandEntry,
) -> (Option<DepartedExe>, String) {
    let exe = coordinator.note_demand_exited(entry, far_deadline());
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].units, Some(entry.calls), "the row has its number");
    (exe, named_program(&gaps[0].reason))
}

/// The program that a row for lost calls names, or nothing.
fn named_program(reason: &str) -> String {
    let (_, program) = reason.split_once("; exe ").unwrap_or_default();
    program.to_string()
}

const EXEC: u8 = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
const LEADER_EXIT: u8 = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;

/// An ended caller is named by the file its exec record names, and by the
/// path when a tracked caller proves one for that file.
#[test]
fn demand_exited_caller_is_named_by_its_program() {
    let mut coordinator = coordinator_for_demand();
    track_self_for_departed_exe(&mut coordinator);
    let exe_path = std::env::current_exe().expect("a test binary path");
    let path = exe_path.to_str().expect("a utf-8 test path");
    let (dev, ino) = real_maps_identity(path)
        .expect("the test binary probes")
        .words();
    let dead = u32::MAX;
    read_lifecycle(
        &mut coordinator,
        NativeDomainId::mint(),
        vec![
            lifecycle_record(EXEC, dead, 50, (dev, ino)),
            lifecycle_record(LEADER_EXIT, dead, 150, (0, 0)),
        ],
        200,
    );
    let (exe, program) = exited_row(&mut coordinator, &entry_for(dead, 11, 1, NOW));
    let named = exe.expect("the program is proven");
    assert_eq!(named.id.words(), (dev, ino));
    let shown = named.path.expect("the path names the file");
    assert_eq!(real_maps_identity(&shown), Some(named.id));
    assert_eq!(program, format!("{dev}:{ino} ({shown})"));
}

/// A file no path is proven for keeps its identity, with no path.
#[test]
fn demand_exited_caller_without_a_path_keeps_the_file() {
    let mut coordinator = coordinator_for_demand();
    coordinator.set_exe_index_dirs(Vec::new());
    track_self_for_departed_exe(&mut coordinator);
    let dead = u32::MAX - 1;
    read_lifecycle(
        &mut coordinator,
        NativeDomainId::mint(),
        vec![lifecycle_record(EXEC, dead, 50, (8, 99))],
        200,
    );
    let (exe, program) = exited_row(&mut coordinator, &entry_for(dead, 13, 1, NOW));
    assert_eq!(
        exe,
        Some(DepartedExe {
            id: scopekit_identity::KernelExeId::from_record(8, 99),
            path: None
        })
    );
    assert_eq!(program, "8:99");
}

/// Program A calls, runs B by exec, and B ends: the calls are A's.
#[test]
fn demand_exited_caller_keeps_the_program_before_its_exec() {
    let dead = u32::MAX - 4;
    let exec = |at, file| lifecycle_record(EXEC, dead, at, file);
    let mut coordinator = coordinator_for_demand();
    read_lifecycle(
        &mut coordinator,
        NativeDomainId::mint(),
        vec![
            exec(50, (8, 1)),
            exec(120, (8, 2)),
            lifecycle_record(LEADER_EXIT, dead, 150, (0, 0)),
        ],
        200,
    );
    let (exe, _) = exited_row(&mut coordinator, &entry_for(dead, 17, 1, NOW));
    assert_eq!(exe.map(|exe| exe.id.words()), Some((8, 1)));
}

/// Whatever leaves the calling program unproven leaves it unnamed.
#[test]
fn demand_exited_caller_never_gets_another_programs_name() {
    let dead = u32::MAX - 2;
    let exec = |at, file| lifecycle_record(EXEC, dead, at, file);
    let exit = |at| lifecycle_record(LEADER_EXIT, dead, at, (0, 0));
    // The calls started at 100.
    for (case, records, through_ns) in [
        (
            "the calling program's record is no longer kept",
            vec![
                exec(50, (8, 1)),
                exec(120, (8, 2)),
                exec(130, (8, 3)),
                exit(150),
            ],
            200,
        ),
        ("only the later program is known", vec![exec(120, (8, 2))], 200),
        (
            "the pid's earlier process ended first",
            vec![exec(50, (8, 1)), exit(80)],
            200,
        ),
        (
            "records before the call are still unread",
            vec![exec(50, (8, 1))],
            90,
        ),
        ("the kernel could not read the file", vec![exec(50, (0, 0))], 200),
        ("no exec was seen", vec![], 200),
    ] {
        let mut coordinator = coordinator_for_demand();
        read_lifecycle(
            &mut coordinator,
            NativeDomainId::mint(),
            records,
            through_ns,
        );
        let (exe, program) = exited_row(&mut coordinator, &entry_for(dead, 17, 1, NOW));
        assert_eq!(exe, None, "{case}");
        assert_eq!(program, "", "{case}");
    }
    // A lost record may have been the exec in between.
    let mut coordinator = coordinator_for_demand();
    let domain = NativeDomainId::mint();
    read_lifecycle(&mut coordinator, domain, vec![exec(50, (8, 1))], 200);
    coordinator.exec_stash.exec_loss_domains.insert(domain);
    let (exe, _) = exited_row(&mut coordinator, &entry_for(dead, 17, 1, NOW));
    assert_eq!(exe, None, "a record was lost");
}

/// Past the deadline the file is still named, and nothing is probed.
#[test]
fn demand_exited_caller_past_the_deadline_is_not_probed() {
    let mut coordinator = coordinator_for_demand();
    let dead = u32::MAX - 3;
    read_lifecycle(
        &mut coordinator,
        NativeDomainId::mint(),
        vec![lifecycle_record(EXEC, dead, 50, (8, 99))],
        200,
    );
    let exe = coordinator.note_demand_exited(&entry_for(dead, 19, 1, NOW), Instant::now());
    assert_eq!(exe.map(|exe| (exe.id.ino(), exe.path)), Some((99, None)));
    assert_eq!(coordinator.exe_index_builds(), 0);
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
    assert_eq!(gaps[0].units, Some(2));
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

/// A row about the calls of a process that is gone names it: it is not counted
/// as a program that nobody read as well. What it started after those calls is.
#[test]
fn a_program_with_a_row_about_its_calls_is_not_counted_again() {
    let gone = 4_100_000_000;
    for (moved, later) in [(false, false), (true, false), (true, true)] {
        let mut coordinator = coordinator_for_demand();
        coordinator.leader_exit.exit_clocks_comparable = true;
        let live = std::collections::BTreeSet::new();
        (coordinator.engine.unseen).listed(
            &live,
            Some(10),
            Some(20),
            true,
            |_| None,
            std::collections::BTreeSet::new,
        );
        coordinator.note_unread_start(gone, 50);
        if later {
            coordinator.note_unread_start(gone, 150);
        }
        coordinator.note_program_end(gone, 200);
        // Its calls were made at 100.
        let entry = entry_for(gone, 19, 1, NOW);
        if moved {
            coordinator.note_demand_moved(&entry, far_deadline());
        } else {
            coordinator.note_demand_exited(&entry, far_deadline());
        }
        coordinator.note_unseen_at_stop(&[], 0);
        let total = coordinator.engine.unseen.report().total();
        assert_eq!(total, u64::from(later), "moved {moved}, later {later}");
    }
}
