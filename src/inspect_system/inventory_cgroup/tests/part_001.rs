
#[test]
fn cgroup_stop_acceptance_stage_child() {
    let Ok(stage) = std::env::var("P11SCOPE_CGROUP_STAGE_TEST") else {
        return;
    };
    let pid = std::env::var("P11SCOPE_CGROUP_MEMBER_TEST")
        .unwrap()
        .parse()
        .unwrap();
    let healthy = std::env::var_os("P11SCOPE_CGROUP_RELEASE_TEST").is_some();
    let (_fixture, root) = fixture(pid);
    let stop = crate::run::install_stop_flag_for(&crate::run::STOP_SIGNALS).unwrap();
    let mut request = request(root);
    request.control =
        CollectionControl::new(None).with_operator_stop_source(stop.stop_token().into_inner());
    if std::env::var_os("P11SCOPE_CGROUP_PRE_CANCEL_TEST").is_some() {
        request.control.cancel();
    }
    request.observer = crate::cgroup_stop_acceptance::Observer::from_environment().unwrap();
    let control = request.control.clone();
    // The accepted inherited descriptor must not escape a subsequent exec.
    let fd = std::env::var("P11SCOPE_CGROUP_STOP_FD").unwrap();
    assert!(
        std::process::Command::new("/bin/sh")
            .args(["-c", &format!("test ! -e /proc/self/fd/{fd}")])
            .status()
            .unwrap()
            .success()
    );
    let mut collection = match crate::inventory_capture::collect_cgroup_off_thread(
        Box::new(move || collect(request, &[], &HookRegistry::default(), policy())),
        std::time::Duration::from_millis(2),
        &mut || {},
        None,
        &|| false,
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(1),
        &scopekit_cgroup::walk::CollectionProgress::new(),
    ) {
        crate::inventory_capture::CollectionOutcome::Completed(result) => result.unwrap(),
        crate::inventory_capture::CollectionOutcome::Abandoned(_) => {
            panic!("a healthy collection completes without a stop or deadline")
        }
        crate::inventory_capture::CollectionOutcome::SpawnFailed => {
            panic!("the cgroup wait never refuses a spawn: it reports Spawn")
        }
    };
    if stage == "final_pre_read" {
        let before = collection.work.budget.lock().unwrap().used.membership_bytes;
        collection.sample_end(&BTreeSet::from([pid]));
        let end = collection
            .end
            .as_ref()
            .expect("actual final membership sample ran");
        if healthy {
            assert!(
                end.work.membership_bytes > before,
                "healthy twin actually read membership"
            );
            assert!(collection.permit(pid).is_some());
        } else {
            assert_eq!(
                end.work.membership_bytes, before,
                "cancelled sampler performed no membership read"
            );
            assert!(collection.permit(pid).is_none());
        }
    } else if !healthy {
        assert_eq!(
            collection
                .collection
                .as_ref()
                .unwrap()
                .budget
                .attempted_io_bytes(),
            0
        );
        assert!(collection.member_pids().next().is_none());
    }
    if healthy {
        assert!(matches!(
            collection.outcome(),
            ScopedCollectionOutcome::Complete
                | ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
        ));
    } else {
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Cancelled(CollectionStop::OperatorStop)
        );
    }
    assert_eq!(control.check().is_ok(), healthy);
}

fn installed_stage_host_control(
    stage: &str,
    healthy: bool,
    pre_cancel: bool,
    invalid_release: bool,
) {
    stage_host_transport(
        stage,
        healthy,
        pre_cancel,
        invalid_release,
        TestFrame::Whole,
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TestFrame {
    Whole,
    Fragmented,
    PartialEof,
    PartialDeadline,
}

fn stage_host_transport(
    stage: &str,
    healthy: bool,
    pre_cancel: bool,
    invalid_release: bool,
    transport: TestFrame,
) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    let member =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let birth = ProcessView::open(ProcessViewId::for_test(0), member.id())
        .unwrap()
        .start_time()
        .unwrap();
    let (mut controller, inherited) = UnixStream::pair().unwrap();
    controller
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let fd = inherited.as_raw_fd();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "inspect_system::inventory_cgroup::tests::cgroup_stop_acceptance_stage_child",
        ])
        .env("P11SCOPE_CGROUP_STOP_FD", fd.to_string())
        .env("P11SCOPE_CGROUP_STAGE_TEST", stage)
        .env("P11SCOPE_CGROUP_MEMBER_TEST", member.id().to_string());
    if healthy {
        command.env("P11SCOPE_CGROUP_RELEASE_TEST", "1");
    }
    if pre_cancel {
        command.env("P11SCOPE_CGROUP_PRE_CANCEL_TEST", "1");
    }
    // The parent-death guard is inlined: a second pre_exec hook would
    // replace this fd-passing hook (same body as
    // `crate::fixture_guard::DieWithParent`).
    let owner = std::process::id();
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != owner as libc::pid_t {
                libc::_exit(127);
            }
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop(inherited);
    let (pid, start_time) = if stage == "traversed" {
        (0, 0)
    } else {
        (member.id(), birth)
    };
    let timeout_ms = if transport == TestFrame::Whole {
        4000
    } else {
        1500
    };
    writeln!(
        controller,
        "{}",
        serde_json::json!({"version": 1, "stage": stage,
        "timeout_ms": timeout_ms, "pid": pid, "start_time": start_time})
    )
    .unwrap();
    let mut input = BufReader::new(controller.try_clone().unwrap());
    let mut events = Vec::new();
    let mut interrupted = None;
    loop {
        let mut line = String::new();
        let read = input.read_line(&mut line);
        if !matches!(read, Ok(count) if count > 0) {
            break;
        }
        let frame: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(frame["sequence"], events.len());
        if frame["event"] == stage {
            if transport != TestFrame::Whole {
                controller.write_all(b"{").unwrap();
                // Observe actual peer consumption before SIGINT or the
                // rest of a valid frame; a timer alone would miss the bug.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
                loop {
                    let mut queued = 0_i32;
                    assert_eq!(
                        unsafe {
                            libc::ioctl(controller.as_raw_fd(), libc::TIOCOUTQ, &mut queued)
                        },
                        0
                    );
                    if queued == 0 {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "observer did not consume partial frame"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            if transport == TestFrame::PartialEof {
                controller.shutdown(std::net::Shutdown::Write).unwrap();
            } else if transport == TestFrame::PartialDeadline {
                // Leave the partial frame open: the original deadline
                // must expire without a cancellation or a renewed wait.
            } else if healthy {
                let release = if invalid_release {
                    serde_json::json!({"version": 1, "cancel": frame["transaction"]})
                } else {
                    serde_json::json!({"version": 1, "release": frame["transaction"]})
                };
                let release = release.to_string();
                if transport == TestFrame::Fragmented {
                    controller.write_all(&release.as_bytes()[1..]).unwrap();
                    controller.write_all(b"\n").unwrap();
                } else {
                    writeln!(controller, "{release}").unwrap();
                }
            } else if !pre_cancel {
                interrupted = Some(std::time::Instant::now());
                assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
            }
        }
        events.push(frame);
    }
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "actual scoped stage child failed: {status}"
    );
    if transport == TestFrame::Fragmented && !healthy {
        assert!(
            interrupted.unwrap().elapsed() < std::time::Duration::from_millis(500),
            "partial adapter frame deferred real SIGINT until its deadline"
        );
    }
    let names = events
        .iter()
        .map(|event| event["event"].as_str().unwrap())
        .collect::<Vec<_>>();
    if invalid_release {
        assert_eq!(names, vec!["armed", "launch", "traversed"]);
        return;
    }
    if matches!(
        transport,
        TestFrame::PartialEof | TestFrame::PartialDeadline
    ) || (transport == TestFrame::Fragmented && !healthy)
    {
        let prefix = if stage == "traversed" { 3 } else { 5 };
        assert_eq!(
            names.len(),
            prefix,
            "failed partial exchange fabricated a completion"
        );
        assert_eq!(names.last().copied(), Some(stage));
        return;
    }
    if pre_cancel {
        assert_eq!(
            names,
            vec!["armed", "launch", "worker_returned", "worker_joined"]
        );
        return;
    }
    let want = if stage == "traversed" {
        vec![
            "armed",
            "launch",
            "traversed",
            "worker_returned",
            "worker_joined",
        ]
    } else {
        vec![
            "armed",
            "launch",
            "worker_returned",
            "worker_joined",
            "final_pre_read",
            "end_sampled",
        ]
    };
    assert_eq!(names, want);
    if stage == "final_pre_read" {
        let gate = &events[4];
        assert_eq!(gate["requested"], true);
        assert_eq!(gate["pid"], member.id());
        assert_eq!(gate["start_time"], birth);
        assert_eq!(
            events[5]["outcome"],
            if healthy { "complete" } else { "operator_stop" }
        );
        assert_eq!(events[5]["present"], healthy);
    } else {
        if healthy {
            assert!(matches!(
                events[3]["outcome"].as_str(),
                Some("complete" | "incomplete")
            ));
        } else {
            assert_eq!(events[3]["outcome"], "operator_stop");
        }
    }
}

#[test]
fn cgroup_stop_acceptance_real_sigint_at_traversed_returns_then_joins() {
    installed_stage_host_control("traversed", false, false, false);
}
#[test]
fn cgroup_stop_acceptance_healthy_traversed_release() {
    installed_stage_host_control("traversed", true, false, false);
}
#[test]
fn cgroup_stop_acceptance_real_sigint_at_final_pre_read_performs_no_membership_read() {
    installed_stage_host_control("final_pre_read", false, false, false);
}
#[test]
fn cgroup_stop_acceptance_healthy_final_release_reads_and_authorizes_same_member() {
    installed_stage_host_control("final_pre_read", true, false, false);
}
#[test]
fn cgroup_stop_acceptance_before_walk_does_not_claim_traversal() {
    installed_stage_host_control("traversed", false, true, false);
}
#[test]
fn cgroup_stop_acceptance_cancel_command_never_cancels_collection_control() {
    installed_stage_host_control("traversed", true, false, true);
}

#[test]
fn cgroup_stop_acceptance_partial_release_real_sigint_checks_between_polls() {
    for stage in ["traversed", "final_pre_read"] {
        stage_host_transport(stage, false, false, false, TestFrame::Fragmented);
    }
}
#[test]
fn cgroup_stop_acceptance_fragmented_healthy_release_preserves_frame() {
    for stage in ["traversed", "final_pre_read"] {
        stage_host_transport(stage, true, false, false, TestFrame::Fragmented);
    }
}
#[test]
fn cgroup_stop_acceptance_partial_eof_and_deadline_cannot_complete_exchange() {
    for stage in ["traversed", "final_pre_read"] {
        for frame in [TestFrame::PartialEof, TestFrame::PartialDeadline] {
            stage_host_transport(stage, true, false, false, frame);
        }
    }
}

fn request(root: Arc<File>) -> CgroupCollectRequest {
    CgroupCollectRequest {
        root,
        fence: CgroupFence::default().issue(),
        state: CgroupWalkState::default(),
        round: Default::default(),
        limits: CgroupWalkLimits::default(),
        control: CollectionControl::new(None),
        max_scan_pids: None,
        scan_budget: CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 8 << 20,
            total_bytes: 16 << 20,
        }),
        observer: None,
        count_manifests: Vec::new(),
        prearm_prior: (0, 0),
        progress: scopekit_cgroup::walk::CollectionProgress::new(),
        scripted_member_gaps: Vec::new(),
        scripted_member_gaps_only: None,
    }
}
fn fixture(pid: u32) -> (tempfile::TempDir, Arc<File>) {
    let fixture = tempfile::tempdir().unwrap();
    std::fs::write(fixture.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let Scope::Cgroup { dir, .. } = crate::scope::cgroup(fixture.path()).unwrap() else {
        unreachable!()
    };
    (fixture, dir)
}
fn policy() -> AdmissionPolicy {
    AdmissionPolicy::Inventory(crate::capacity::inventory_endpoint_budget(None).unwrap())
}
fn sampled(collection: &mut CgroupCollection, pid: u32) {
    collection.sample_end(&BTreeSet::from([pid]));
}

#[test]
fn cgroup_collect_publishes_charged_work() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let progress = scopekit_cgroup::walk::CollectionProgress::new();
    let mut req = request(root);
    req.progress = progress.clone();
    let collection = collect(req, &[], &HookRegistry::default(), policy());
    assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
    assert!(
        progress.get() > 0,
        "a real cgroup collect must publish progress"
    );
}

#[test]
fn cgroup_live_member_is_retained_for_commit() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
    let original = collection.original_weak(pid).unwrap();
    assert!(
        collection.permit(pid).is_none(),
        "begin sample alone never authorizes admission"
    );
    sampled(&mut collection, pid);
    assert!(
        collection.permit(pid).is_some(),
        "stable held member needs fresh begin and final end"
    );
    assert!(original.upgrade().is_some());
    drop(collection.finish());
    assert!(
        original.upgrade().is_none(),
        "transaction completion releases original custody"
    );
}

#[test]
fn empty_cgroup_is_empty_without_a_system_fallback() {
    let (fixture, root) = fixture(1);
    std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    assert_eq!(collection.member_pids().count(), 0);
    collection.sample_end(&BTreeSet::new());
    let catalog = collection.catalog(&BTreeSet::new());
    assert_eq!(catalog.enumerated, 0);
    assert!(catalog.objects.is_empty());
    assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
}

#[test]
fn root_rename_and_operator_path_replacement_cannot_retarget_samples() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let outer = tempfile::tempdir().unwrap();
    let path = outer.path().join("group");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let Scope::Cgroup { dir, .. } = crate::scope::cgroup(&path).unwrap() else {
        unreachable!()
    };
    std::fs::rename(&path, outer.path().join("retained")).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("cgroup.procs"), b"").unwrap();
    let mut collection = collect(request(dir), &[], &HookRegistry::default(), policy());
    assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
    sampled(&mut collection, pid);
    assert!(collection.permit(pid).is_some());
}

#[test]
fn buffered_candidate_is_not_fresh_begin_authority() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (fixture, root) = fixture(pid);
    let collection = collect_with(
        request(root),
        &[],
        &HookRegistry::default(),
        policy(),
        &mut |stage| {
            if stage == CollectionStage::Traversed {
                std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
            }
        },
    );
    assert_eq!(collection.member_pids().count(), 0);
    assert_ne!(collection.outcome(), ScopedCollectionOutcome::Complete);
}

#[test]
fn movement_before_commit_is_not_scope_absence_or_admission() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (fixture, root) = fixture(pid);
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    assert_eq!(collection.member_pids().count(), 1);
    std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
    sampled(&mut collection, pid);
    assert!(collection.permit(pid).is_none());
    assert_ne!(collection.outcome(), ScopedCollectionOutcome::Complete);
    assert!(
        collection.originals[&pid].original.still_the_same(),
        "leaf absence does not prove exit"
    );
}

#[test]
fn replaced_leaf_cannot_reauthorize_the_retained_generation() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (fixture, root) = fixture(1);
    std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
    let leaf = fixture.path().join("leaf");
    std::fs::create_dir(&leaf).unwrap();
    std::fs::write(leaf.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    assert_eq!(collection.member_pids().count(), 1);
    std::fs::rename(&leaf, fixture.path().join("old")).unwrap();
    std::fs::create_dir(&leaf).unwrap();
    std::fs::write(leaf.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    sampled(&mut collection, pid);
    assert!(collection.permit(pid).is_none());
    assert_ne!(collection.outcome(), ScopedCollectionOutcome::Complete);
}

#[test]
fn an_exec_changes_image_under_the_same_original_process_pin() {
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::with_command(
        "kill -STOP $$; exec /bin/sleep 30",
    );
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    let before = collection.originals[&pid].generation.clone();
    // SAFETY: this signal addresses only the retained owned child; Drop kills/reaps it.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) }, 0);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while read_exe_identity(pid) == before.exe {
        assert!(
            std::time::Instant::now() < deadline,
            "owned child did not exec"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(
        collection.originals[&pid].original.still_the_same(),
        "exec preserves the process generation pin"
    );
    sampled(&mut collection, pid);
    assert!(collection.permit(pid).is_none());
    assert_eq!(collection.left().replaced, 1);
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::MembersLeft)
    );
}

#[test]
fn shared_work_is_not_reset_for_final_membership_and_commit() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let limits = CgroupWalkLimits::default();
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    let used = collection.work.budget.lock().unwrap().used.units;
    assert!(used > 0);
    assert!(collection.work.charge(limits.work_units - used));
    sampled(&mut collection, pid);
    assert!(collection.permit(pid).is_none());
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
            CgroupIncomplete::WorkLimit
        ))
    );
}

#[test]
fn catalog_final_charge_exhaustion_keeps_collected_members() {
    // The final work charge accounts the lowering; when the shared
    // allowance is exhausted the catalog keeps the collected
    // members and the latched work-limit stop still incompletes
    // the transaction (the exhaustion gap stages beside partial
    // members, never an emptied catalog).
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    sampled(&mut collection, pid);
    assert!(collection.permit(pid).is_some());
    let remaining = collection.work.remaining_work_for_test();
    assert!(remaining > 0);
    assert!(collection.work.charge(remaining));
    let catalog = collection.catalog(&BTreeSet::from([pid]));
    assert_eq!(
        catalog
            .processes
            .iter()
            .map(|process| (process.pid, process.status.clone()))
            .collect::<Vec<_>>(),
        vec![(pid, MemberStatus::Scanned)],
        "exhaustion keeps the collected members"
    );
    assert_eq!(catalog.enumerated, 1, "exhaustion keeps the roll");
    assert_eq!(catalog.selected, 1, "exhaustion keeps the selection");
    assert_eq!(catalog.scanned, 1, "exhaustion keeps the scan count");
    assert!(
        catalog.objects.is_empty(),
        "a plain child binds no provider objects"
    );
    assert!(catalog.skipped.is_empty(), "no member loss is staged");
    assert!(catalog.notes.is_empty(), "no absence note is staged");
    assert_eq!(catalog.maps_matched, 0, "nothing maps-matches past the cap");
    assert_eq!(catalog.unexamined, 0, "nothing is left unexamined");
    assert_eq!(
        catalog.unexamined_objects, 0,
        "no shared object is left unexamined"
    );
    assert_eq!(
        catalog.snapshots_unavailable, 0,
        "no snapshot is unavailable"
    );
    assert!(
        catalog.attribution_losses.is_empty(),
        "no attribution loss is recorded"
    );
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
            CgroupIncomplete::WorkLimit
        )),
        "the exhaustion gap still stages"
    );
}

#[test]
fn catalog_healthy_final_charge_keeps_collected_members() {
    // Healthy twin: with work left the same catalog keeps the
    // same member and the transaction completes.
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let (_fixture, root) = fixture(pid);
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    sampled(&mut collection, pid);
    assert!(collection.permit(pid).is_some());
    let catalog = collection.catalog(&BTreeSet::from([pid]));
    assert_eq!(
        catalog
            .processes
            .iter()
            .map(|process| (process.pid, process.status.clone()))
            .collect::<Vec<_>>(),
        vec![(pid, MemberStatus::Scanned)],
        "a healthy catalog keeps the collected member"
    );
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Complete,
        "a healthy transaction completes"
    );
    assert_eq!(catalog.enumerated, 1, "a healthy catalog keeps the roll");
    assert_eq!(catalog.selected, 1, "a healthy catalog keeps the selection");
    assert_eq!(catalog.scanned, 1, "a healthy catalog keeps the scan count");
    assert!(
        catalog.objects.is_empty(),
        "a plain child binds no provider objects"
    );
    assert_eq!(catalog.maps_matched, 0, "nothing maps-matches past the cap");
    assert_eq!(catalog.unexamined, 0, "nothing is left unexamined");
    assert_eq!(
        catalog.unexamined_objects, 0,
        "no shared object is left unexamined"
    );
    assert_eq!(
        catalog.snapshots_unavailable, 0,
        "no snapshot is unavailable"
    );
    assert!(
        catalog.attribution_losses.is_empty(),
        "no attribution loss is recorded"
    );
    assert!(catalog.skipped.is_empty(), "no member loss is staged");
    assert!(catalog.notes.is_empty(), "no absence note is staged");
}

/// The scripted twin's member pid. Nothing reads `/proc`: the twin
/// asserts on this value, never on a live process.
const SCRIPTED_PID: u32 = 424242;

/// Scripted post-collection state: one scanned member plus one
/// provider-bearing reconciled module and one swept attribution, so
/// exhaustion twins can prove bound and attributed facts survive.
/// Pure: nothing reads `/proc`. `work_units` selects the shared
/// allowance (0 exhausts the final charge deterministically). The
/// walk roll stays empty by construction (no walk ran), so a
/// healthy-budget twin still notes `ScanIncomplete`.
fn scripted_collection(work_units: usize) -> CgroupCollection {
    let (_fixture, root) = fixture(1);
    let member = MemberResult {
        pid: SCRIPTED_PID,
        view: crate::process::ProcessViewId::for_test(0),
        status: MemberStatus::Scanned,
        work_disposition: MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        generation: None,
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        mapping_scan_completed: false,
        hints_examined: false,
        modules: Vec::new(),
        examined: Vec::new(),
        pins: crate::discovery::identity::PinnedObjects::empty(),
        gaps: Vec::new(),
        scan_ms: 0,
    };
    let collection = Collection {
        enumerated: vec![SCRIPTED_PID],
        selected: vec![SCRIPTED_PID],
        cap: 32,
        cap_hit: false,
        members: vec![member],
        scope_gaps: Vec::new(),
        proc_list_failed: false,
        sweep: Vec::new(),
        sweep_unavailable: BTreeSet::new(),
        budget: crate::discovery::scan::CaptureWorkBudget::default(),
        digests: BTreeMap::new(),
        generations: BTreeMap::new(),
        unchanged: Default::default(),
        stopped: false,
    };
    let scanned = crate::discovery::scan::ScannedModule {
        mapped_identity: None,
        key_is_identity: false,
        view: crate::process::ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 0,
            inode: 0,
        },
        key: scopekit_procfs::maps::ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 4242,
        },
        double_loaded: false,
        module_hint: None,
        same_file_loads: 1,
        pre_copy_up: None,
        path: "/usr/lib/test-provider.so".to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        table_decode_attempted: false,
        decoder_abi: None,
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
    };
    let module = crate::discovery::identity::ReconciledModule {
        scanned,
        object: crate::discovery::identity::PinnedObjectId(7),
        entry_objects: Vec::new(),
        forward_verified: Vec::new(),
        exports: std::sync::Arc::from([]),
        getter_present: false,
        witness_fault: false,
    };
    let bound = Bound {
        aggregate: crate::discovery::identity::PinnedObjects::empty(),
        reconciled: vec![(SCRIPTED_PID, crate::process::ProcessViewId::for_test(0), module)],
        unresolved: Vec::new(),
        bind_gaps: Vec::new(),
        count_manifests: Vec::new(),
    };
    let swept = crate::discovery::sweep_attribution::SweptMember {
        pid: SCRIPTED_PID,
        start_time: 12345,
        exe: crate::discovery::caller_registry::ExeIdentity {
            dev: 1,
            ino: 2,
            mtime_secs: 0,
            mtime_nanos: 0,
            path: Some("/bin/sleep".to_string()),
        },
        objects: Vec::new(),
        unexamined: 0,
    };
    let attributed = Attributed {
        attribution: crate::discovery::sweep_attribution::SweepAttribution {
            members: vec![swept],
            ..Default::default()
        },
        refused: Vec::new(),
        changed: Vec::new(),
    };
    let limits = CgroupWalkLimits {
        work_units,
        ..Default::default()
    };
    let work = SharedCollectionWork::new(
        limits,
        CollectionControl::new(None),
        CgroupFence::default().issue(),
    );
    CgroupCollection {
        turn: Default::default(),
        root,
        state: CgroupWalkState::default(),
        originals: BTreeMap::new(),
        locators: BTreeMap::new(),
        collection: Some(collection),
        bound: Some(bound),
        attributed: Some(attributed),
        policy: policy(),
        admission_scope: crate::plan::AdmissionScope::Shared,
        work,
        outcome: ScopedCollectionOutcome::Complete,
        end: None,
        ready: BTreeSet::new(),
        invalidated: BTreeSet::new(),
        left: Default::default(),
        eligible: BTreeSet::new(),
        looked_earlier: Default::default(),
        unread: Default::default(),
        whole_scope: true,
        timings: Default::default(),
        observer: None,
    }
}

/// B1/B121 cgroup twin: a pipe-blocked scoped job past an operator stop
/// abandons (detached, never joined) instead of hanging the wait. After
/// the release the worker exits on a scripted collection, so no thread
/// leaks; the abandonment itself carries no collection. The timeout
/// thread fails a regression to an unbounded wait instead of hanging
/// the suite.
#[test]
fn cgroup_wedged_worker_abandons_after_an_operator_stop() {
    use std::os::fd::FromRawFd as _;
    let fds = crate::test_support::cloexec_pipe();
    let read_fd = fds[0];
    // SAFETY: `pipe` returned two owned FDs; the write end moves into the File.
    let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = crate::inventory_capture::collect_cgroup_off_thread(
            Box::new(move || {
                let mut byte = [0u8; 1];
                let _ =
                    unsafe { libc::read(read_fd, byte.as_mut_ptr() as *mut libc::c_void, 1) };
                scripted_collection(CgroupWalkLimits::default().work_units)
            }),
            std::time::Duration::from_millis(1),
            &mut || {},
            None,
            &|| true,
            std::time::Duration::from_millis(50),
            std::time::Duration::from_millis(50),
            &scopekit_cgroup::walk::CollectionProgress::new(),
        );
        let _ = done_tx.send(outcome);
    });
    let outcome = done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the wait stays bounded");
    drop(write);
    assert!(
        matches!(
            outcome,
            crate::inventory_capture::CollectionOutcome::Abandoned(
                crate::inventory_capture::CollectionAbandonCause::OperatorStop
            )
        ),
        "a wedged scoped worker abandons after a stop"
    );
}
