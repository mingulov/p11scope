
// --- spans 385-476: classic-loop drive ---
/// Drives the production classic loop (`ClassicDriver` + `run_classic`) over
/// `lane`: `on_pass(pass)` runs after every committed pass and says whether
/// to stop.
fn drive<L: CaptureLane<PidPin>>(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: InspectScope,
    lane: NativeLane<L>,
    on_pass: &mut dyn FnMut(u64) -> Result<bool>,
) -> Result<Stopped<L>> {
    let inventory_scope = match scope {
        InspectScope::Pid(pid) => InventoryScope::Pid(pid),
        InspectScope::System => InventoryScope::System,
    };
    let deadline = Some(Instant::now() + Duration::from_secs(120));
    let mut driver = ClassicDriver {
        coordinator,
        inventory_scope: Some(inventory_scope),
        scope: scope.into(),
        seal_scope: Scope::from(scope),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: None,
        scan_seal_pending: false,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: None,
        prearm_probe_stop: None,
        joint_first_error: None,
        suspended: false,
        joint_commit_pending: false,
        joint_tick_refusal: None,
        joint_commit_retries: 0,
        #[cfg(test)]
        terminal_seq_calls: 0,
        #[cfg(test)]
        reclaim_calls: Vec::new(),
        #[cfg(test)]
        joint_begin_calls: 0,
        #[cfg(test)]
        joint_step_calls: 0,
        #[cfg(test)]
        joint_commit_polls: 0,
        #[cfg(test)]
        take_promotion_work_calls: 0,
        #[cfg(test)]
        drive_pending_install_calls: 0,
        #[cfg(test)]
        service_caller_metadata_calls: 0,
        #[cfg(test)]
        commit_calls: 0,
    };
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = LoopClock {
        deadline,
        stop: &stop_now,
        now: &Instant::now,
        interval: Duration::from_millis(300),
        tick: SERVICE_TICK,
        collection_tick: SERVICE_TICK,
    };
    let stopped = run_classic(
        &mut driver,
        Some(lane),
        &clock,
        &mut |driver: &mut ClassicDriver<'_>, point| {
            if let Publish::Pass { .. } = point {
                stop.set(on_pass(driver.coordinator.passes())?);
            }
            Ok(())
        },
    )
    .map_err(|outcome| {
        assert!(
            outcome.retained.is_none(),
            "this semantic:None test driver is synchronous: {outcome:?}"
        );
        outcome
            .error
            .expect("a synchronous loop failure has its error")
    })?;
    stopped.context("a native run stops its lane")
}

// WP-7 linked-stop cell (a live last waiter before stop is unreachable;
// the matrix stands as linked stop coverage, see the cell doc).
// ---------------------------------------------------------------------------

/// Collected terminal state of one stop-offset sub-case. Every finish loop
/// is bounded and every outcome is collected, never ensured mid-drive, so
/// a wedged finish reports its full state instead of hanging the cell.
/// It serializes field for field into the cell's verdict record.
#[derive(serde::Serialize)]
struct StopOutcome {
    offset_ms: u64,
    begin: String,
    finish_polls: u64,
    finish: String,
    first_error: Option<String>,
    latched: bool,
    latch_code: Option<String>,
    h0_stop: String,
    wound: String,
    wound_polls: u64,
    taken: bool,
    minted: bool,
    stash_floor: Option<u64>,
    stop_counts: (u64, u64, u64, u64),
    api_a: u64,
    a_semantic: u64,
    lane_shed: u64,
    reconciled: bool,
    reconcile_detail: String,
    abandon_gap: Option<String>,
    branch: String,
}

impl std::fmt::Display for StopOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "offset={} begin={} finish={} ({} polls) first_error={:?} latched={} latch={:?} \
             h0={} wound={} ({} polls) taken={} minted={} stash={:?} \
             stop_counts={:?} api_a={} a_sem={} shed={} reconciled={} abandon_gap={:?} branch={}",
            self.offset_ms,
            self.begin,
            self.finish,
            self.finish_polls,
            self.first_error,
            self.latched,
            self.latch_code,
            self.h0_stop,
            self.wound,
            self.wound_polls,
            self.taken,
            self.minted,
            self.stash_floor,
            self.stop_counts,
            self.api_a,
            self.a_semantic,
            self.lane_shed,
            self.reconciled,
            self.abandon_gap,
            self.branch,
        )
    }
}

/// How much of the post-release q2 flow runs before the stop: raw
/// service slices, interleaved service+poll slices, or the full q2.
#[derive(Debug, Clone, Copy)]
enum Prep {
    Services(u32),
    ServicesPolls(u32, u32),
    FullQ2,
}

/// One stop offset: held-call setup, q1 with A retained, release, then the
/// prep flow; sleep the offset; drive the production finish to terminal.
fn run_stop_offset(
    workload: &JointWorkload,
    soft_manifest: &Path,
    held_manifest: &Path,
    prep: Prep,
    offset_ms: u64,
    index: usize,
    case: &mut StopCaseRecord,
) -> Result<StopOutcome> {
    use crate::inventory_promotion::lifecycle::NativeCompletionSource as _;
    let tag = format!("wp7-stop{index}");
    let release = workload.path(&format!("release{index}"));
    let go = workload.path(&format!("go{index}"));
    let _ = std::fs::remove_file(&release);
    let release_c = std::ffi::CString::new(release.to_str().context("release path")?)
        .context("release path holds NUL")?;
    let mkfifo_rc = unsafe { libc::mkfifo(release_c.as_ptr(), 0o600) };
    ensure!(
        mkfifo_rc == 0,
        "mkfifo {}: {}",
        release.display(),
        std::io::Error::last_os_error()
    );
    let go_arg = go.to_str().context("go path")?.to_string();
    let release_arg = release.to_str().context("release path")?.to_string();
    let held_path = workload.held.to_str().context("held path")?.to_string();
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let mut lane = start_joint_lane(
        &mut coordinator,
        vec![soft_manifest.to_path_buf(), held_manifest.to_path_buf()],
    )?;
    let process_a = workload.spawn(
        &format!("A{index}"),
        &[
            "a",
            "--cell",
            "A",
            "--module",
            &held_path,
            "--go",
            &go_arg,
            "--release",
            &release_arg,
            "--hold",
        ],
        &[],
    )?;
    let soft_path = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    let process_b = workload.spawn(
        &format!("B{index}"),
        &[
            "b", "--cell", "B", "--module", &soft_path, "--go", &go_arg, "--iters", "2", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process_a.pid(), process_b.pid()])?;
    std::fs::write(&go, "go\n").context("releasing the live-joint gate")?;
    process_a.wait_for("HELD ", Duration::from_secs(60))?;
    process_b.wait_for("DONE ", Duration::from_secs(120))?;
    let q1_polls = service_to_published(&mut lane, &mut coordinator, true, &format!("{tag}-q1"))?;
    let q1_end_ns = monotonic_ns();
    let t_enter = ledger_stamp(&process_a.out, "HELD ")?;
    ensure!(
        t_enter < q1_end_ns,
        "{tag}: the held call entered before q1 ended: {t_enter} < {q1_end_ns}"
    );
    // A linked session whose first quantum filled before the held
    // caller's birth bound gets its feeds on a following quantum, and a
    // deferred or refused birth receipt is retried on the next
    // discovery pass: service a bounded number more quanta with
    // scheduled passes, still holding the call.
    let mut join = StopJoin::default();
    loop {
        let step = stop_join_step(
            coordinator.registry().joint_feeds(),
            coordinator.registry().journal_linked(),
            join.quanta,
        );
        if step == JoinStep::Stop {
            break;
        }
        if step == JoinStep::PassThenQuantum {
            drive_native_passes_until(&mut coordinator, &mut |passes| Ok(passes >= 1))?;
            join.passes += 1;
        }
        join.quanta += 1;
        service_to_published(
            &mut lane,
            &mut coordinator,
            false,
            &format!("{tag}-join{}", join.quanta),
        )?;
    }
    join.feeds = coordinator.registry().joint_feeds() as u64;
    eprintln!(
        "JOINT_STOP {tag}: q1 published in {q1_polls} polls, joined after {} more quanta and \
         {} passes with {} feeds; releasing the held call",
        join.quanta, join.passes, join.feeds
    );
    {
        let _release = std::fs::File::create(&release)?;
    }
    process_a.wait_for("RETURNED ", Duration::from_secs(60))?;
    // Prep flow with full state prints: drive state, stuck audit, stash.
    eprintln!(
        "JOINT_STOP {tag}: post-release baseline: drive={:?} stash={:?} stuck={:?}",
        lane.joint_drive_state_for_test(),
        lane.stash_pending_floor(),
        lane.joint_stuck_diagnostic_for_test(),
    );
    {
        use crate::inventory_semantics::{JointServiceMode, JointWorkBudget};
        match prep {
            Prep::Services(n) => {
                lane.begin_joint_commit(false)
                    .map_err(|refusal| anyhow::anyhow!("{tag}: begin refused: {refusal:?}"))?;
                for slice in 0..n {
                    let mut budget = JointWorkBudget {
                        remaining_actions: 1024,
                        deadline: Instant::now() + Duration::from_millis(10),
                    };
                    lane.service_joint(&mut coordinator, JointServiceMode::Running, &mut budget)
                        .map_err(|reason| anyhow::anyhow!("{tag}: service refused: {reason}"))?;
                    eprintln!(
                        "JOINT_STOP {tag}: service{slice}: drive={:?} stash={:?} stuck={:?}",
                        lane.joint_drive_state_for_test(),
                        lane.stash_pending_floor(),
                        lane.joint_stuck_diagnostic_for_test(),
                    );
                }
            }
            Prep::ServicesPolls(services, polls) => {
                lane.begin_joint_commit(false)
                    .map_err(|refusal| anyhow::anyhow!("{tag}: begin refused: {refusal:?}"))?;
                for slice in 0..services.max(polls) {
                    if slice < services {
                        let mut budget = JointWorkBudget {
                            remaining_actions: 1024,
                            deadline: Instant::now() + Duration::from_millis(10),
                        };
                        lane.service_joint(
                            &mut coordinator,
                            JointServiceMode::Running,
                            &mut budget,
                        )
                        .map_err(|reason| anyhow::anyhow!("{tag}: service refused: {reason}"))?;
                    }
                    if slice < polls {
                        let mut budget = JointWorkBudget {
                            remaining_actions: 1024,
                            deadline: Instant::now() + Duration::from_millis(10),
                        };
                        let progress = lane
                            .poll_joint_commit(&mut coordinator, &mut budget)
                            .map_err(|reason| anyhow::anyhow!("{tag}: poll refused: {reason}"))?;
                        eprintln!("JOINT_STOP {tag}: poll{slice}: progress={progress:?}");
                    }
                    eprintln!(
                        "JOINT_STOP {tag}: slice{slice}: drive={:?} stash={:?} stuck={:?}",
                        lane.joint_drive_state_for_test(),
                        lane.stash_pending_floor(),
                        lane.joint_stuck_diagnostic_for_test(),
                    );
                }
            }
            Prep::FullQ2 => {
                let q2_polls =
                    service_to_published(&mut lane, &mut coordinator, false, &format!("{tag}-q2"))?;
                eprintln!(
                    "JOINT_STOP {tag}: q2 published in {q2_polls} polls: drive={:?} stash={:?} \
                     stuck={:?}",
                    lane.joint_drive_state_for_test(),
                    lane.stash_pending_floor(),
                    lane.joint_stuck_diagnostic_for_test(),
                );
            }
        }
    }
    eprintln!("JOINT_STOP {tag}: prep={prep:?} done; stopping in {offset_ms} ms");
    // The wedge needs Joint births, which need the linked journal
    // session: only a session whose loaded object carries both journal
    // roots seals linked. An S1 seal can never wedge (the full matrix
    // passes pre-fix on S1), so running on would be a dry pass. Fail
    // loudly with the branch tag instead: S1 keeps its proven
    // environmental tag, while the unattributed default (zero feeds,
    // no latched seal) gets its own tag and cause.
    let held = caller_of(&coordinator, process_a.pid())?;
    let branch = joint_branch(&coordinator, lane.shed_calls_disclosed(), held, &join);
    case.link(&branch, join);
    if no_feed_reason(&branch).is_some() {
        case.note_no_feed(no_feed_probe(&lane, &coordinator, held));
    }
    if let Some(reason) = no_feed_reason(&branch) {
        let feed_tag = no_feed_branch_tag(&branch).expect("a reason implies a tag");
        eprintln!("P11SCOPE_CELL_BRANCH={tag}:{feed_tag}");
        anyhow::bail!("{tag}: {reason}; not attempted");
    }
    eprintln!("P11SCOPE_CELL_BRANCH={tag}:linked");
    std::thread::sleep(Duration::from_millis(offset_ms));
    // Stop through the production finish driver; every loop is bounded.
    let mut driver = joint_finish_driver(&mut coordinator, lane);
    driver.begin_final_joint_finish();
    let begin = match &driver.joint_finish {
        JointFinishDriver::Polling => "polling",
        JointFinishDriver::Published => "published-at-begin",
        JointFinishDriver::Abandoned => "abandoned-at-begin",
        JointFinishDriver::NotBegun => "not-begun",
    }
    .to_string();
    let mut finish_polls = 0u64;
    let finish = if !matches!(driver.joint_finish, JointFinishDriver::Polling) {
        match &driver.joint_finish {
            JointFinishDriver::Published => "published".to_string(),
            JointFinishDriver::Abandoned => "abandoned".to_string(),
            JointFinishDriver::NotBegun => "not-begun".to_string(),
            JointFinishDriver::Polling => unreachable!(),
        }
    } else {
        let started = Instant::now();
        loop {
            if finish_polls >= 1000 || started.elapsed() > Duration::from_secs(120) {
                break "unpublished".to_string();
            }
            {
                let (coordinator, semantic, joint_finish, first_error) = (
                    &mut *driver.coordinator,
                    &mut driver.semantic,
                    &mut driver.joint_finish,
                    &mut driver.joint_first_error,
                );
                let _step = ClassicDriver::step_begun_joint_finish(
                    semantic,
                    joint_finish,
                    coordinator,
                    first_error,
                );
            }
            finish_polls += 1;
            match &driver.joint_finish {
                JointFinishDriver::Published => break "published".to_string(),
                JointFinishDriver::Abandoned => break "abandoned".to_string(),
                JointFinishDriver::Polling | JointFinishDriver::NotBegun => {}
            }
        }
    };
    let first_error = driver.joint_first_error.clone();
    let lane_ref = driver.semantic.as_ref().expect("lane");
    let latched = lane_ref.joint_finish_disposition_required();
    let latch_code = lane_ref
        .joint_disposition_reason()
        .map(|reason| reason.code().to_string());
    eprintln!(
        "JOINT_STOP {tag}: finish={finish} after {finish_polls} polls; \
         first_error={first_error:?} latched={latched} latch={latch_code:?}"
    );
    let h0_stop = {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        match lane.finish_semantic_stop() {
            Some(batch) => {
                coordinator.stage_semantic_batch(batch);
                lane.note_semantic_staged();
                match commit_semantic_finish(coordinator, lane) {
                    Ok(()) => {
                        lane.note_semantic_published();
                        if lane.is_finished() {
                            "committed".to_string()
                        } else {
                            "committed-unfinished".to_string()
                        }
                    }
                    Err(error) => format!("commit-refused:{error}"),
                }
            }
            None => {
                if lane.is_finished() {
                    "no-batch-finished".to_string()
                } else {
                    "no-batch-unfinished".to_string()
                }
            }
        }
    };
    let mut wound_polls = 0u64;
    let wound = loop {
        if wound_polls >= 600 {
            break "unwound".to_string();
        }
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        match lane.poll_wound_down(coordinator, &mut std::io::sink()) {
            Ok(true) => break "joined".to_string(),
            Ok(false) => {}
            Err(refusal) => break format!("wound-refused:{refusal}"),
        }
        wound_polls += 1;
        std::thread::sleep(Duration::from_millis(10));
    };
    let domain = driver.semantic.as_ref().expect("lane").domain();
    let take = driver
        .semantic
        .as_mut()
        .expect("lane")
        .take_joined_session();
    let taken = matches!(&take, Ok(Some(_)));
    let mut minted = false;
    if let Ok(Some(session)) = take {
        let mut minter = crate::attach::NativeCompletionMinter::new();
        minter.note_wound_down(domain, session);
        let started = Instant::now();
        loop {
            if let Some(completion) = minter.poll_completion(domain) {
                if completion.domain() == domain && minter.take_first_failure().is_none() {
                    minted = true;
                }
                break;
            }
            if started.elapsed() >= Duration::from_secs(30) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let lane_ref = driver.semantic.as_ref().expect("lane");
    let stash_floor = lane_ref.stash_pending_floor();
    let counts = lane_ref.semantic_stop_call_counts();
    let lane_shed = lane_ref.shed_calls_disclosed();
    let edge_a = joint_edge_snapshot(driver.coordinator, process_a.pid(), "live-joint-held.so")?;
    let edge_b = joint_edge_snapshot(driver.coordinator, process_b.pid(), "soft-copy.so")?;
    for (name, edge) in [("a", &edge_a), ("b", &edge_b)] {
        eprintln!(
            "JOINT_STOP {tag}: edge_{name} joint={} reduced={} started={:?} completed={:?} \
             mechanisms={}",
            edge.joint,
            edge.reduced,
            edge.started,
            edge.completed,
            edge.mechanisms.len(),
        );
    }
    let (per_function_a, _, _) = ledger_calls(&process_a.out)?;
    let (a_semantic, a_count_only) = ledger_semantic_split(&per_function_a);
    let (per_function_b, _, _) = ledger_calls(&process_b.out)?;
    let (b_semantic, b_count_only) = ledger_semantic_split(&per_function_b);
    let caller_a = caller_of(driver.coordinator, process_a.pid())?;
    let caller_b = caller_of(driver.coordinator, process_b.pid())?;
    let module_a = module_of(driver.coordinator, "live-joint-held.so")?;
    let module_b = module_of(driver.coordinator, "soft-copy.so")?;
    let api_b = edge_b.api_returns.unwrap_or(0);
    let slot_a = count_disclosed_gaps(
        driver.coordinator,
        "semantic input refused",
        "slot",
        Some(caller_a),
    );
    let slot_b = count_disclosed_gaps(
        driver.coordinator,
        "semantic input refused",
        "slot",
        Some(caller_b),
    );
    let inst_a = driver
        .coordinator
        .registry()
        .instance_calls_refused(caller_a);
    let inst_b = driver
        .coordinator
        .registry()
        .instance_calls_refused(caller_b);
    let reconcile = assert_semantic_reconciled(
        &mut *driver.coordinator,
        lane_shed,
        &format!("{tag}-stop"),
        &[
            StopOwnerLedger {
                name: "a",
                caller: caller_a,
                module: module_a,
                sem: a_semantic,
                count_only: a_count_only,
                entered: a_semantic + a_count_only,
                api: edge_a.api_returns.unwrap_or(0),
                slot: slot_a,
                inst: inst_a,
            },
            StopOwnerLedger {
                name: "b",
                caller: caller_b,
                module: module_b,
                sem: b_semantic,
                count_only: b_count_only,
                entered: b_semantic + b_count_only,
                api: api_b,
                slot: slot_b,
                inst: inst_b,
            },
        ],
    );
    let (reconciled, reconcile_detail) = match reconcile {
        Ok(()) => (true, "reconciled".to_string()),
        Err(error) => (false, format!("{error:?}")),
    };
    let abandon_gap = driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .find(|gap| {
            gap.subject == "unfinished joint publication abandoned"
                || gap.subject == "for exit"
                || gap.subject == "for lane stop"
        })
        .map(|gap| format!("{}: {}", gap.subject, gap.reason));
    let branch = match joint_branch(driver.coordinator, lane_shed, caller_a, &join) {
        JointBranch::Linked => "linked",
        JointBranch::S1 => "s1",
        JointBranch::FellBack => "fell-back",
        JointBranch::ReceiptStarved => "receipt-starved",
        JointBranch::CallsShed => "calls-shed",
        JointBranch::Unattributed => "unattributed",
    }
    .to_string();
    for gap in driver.coordinator.registry().gaps().iter() {
        eprintln!(
            "JOINT_STOP {tag}: gap {:?} {:?} caller={:?}",
            gap.subject, gap.reason, gap.caller
        );
    }
    Ok(StopOutcome {
        offset_ms,
        begin,
        finish_polls,
        finish,
        first_error,
        latched,
        latch_code,
        h0_stop,
        wound,
        wound_polls,
        taken,
        minted,
        stash_floor,
        stop_counts: counts,
        api_a: edge_a.api_returns.unwrap_or(0),
        a_semantic,
        lane_shed,
        reconciled,
        reconcile_detail,
        abandon_gap,
        branch,
    })
}

/// WP-7 S3, curated as linked Joint stop coverage: stop the Joint finish
/// 0, 1, 5 and 20 ms after the post-release prep flow, across three prep
/// shapes (one service slice, one service+poll slice, the full q2). Every
/// combination must reach Published, then WoundDown; the at-Q tick
/// publishes the stashed calls; a latched machine names its code in both
/// the abandon gap and the run error; and a finish that abandons with
/// resolved calls still in the lane stash counts them or gaps them, never
/// silently. The lane requests the production journal session (builds that
/// omit the journal object refuse at lane start); an S1 seal fails loudly
/// with the s1-precluded branch tag instead of passing dry, while a
/// feed-less run with no latched seal fails with its typed cause's tag
/// (no-feeds-fell-back, no-feeds-receipt-starved, no-feeds-calls-shed)
/// or, with none, the distinct no-feeds-unattributed tag.
/// Last-waiter disposition: a live last waiter before stop is unreachable
/// (collected ticks resolve waiters same tick; 1,390 slice samples,
/// 0 waiters: 352 linked plus 1,038 micro-slice no-feed probe with
/// unresolved seal, whose historical tag covered S1 and unattributed
/// alike), so this matrix never stages the twins' refresh-to-stash
/// handoff. The
/// invariant is carried by the machine twins
/// `joint_machine_finish_after_pass_refresh_resolution_publishes_linked`,
/// `joint_machine_finish_after_pass_refresh_resolution_publishes_unlinked`
/// and `joint_machine_finish_at_q_expiry_storage_refusal_still_latches`.
/// `WP7_STOP_PREPS` / `WP7_STOP_OFFSETS` (comma-separated indices,
/// default all) narrow the matrix for exploration; a narrowed run is
/// never qualified.
///
/// The test owns its verdict: whatever happens (pass, preclusion, wedge
/// or any other failure), it ends by printing exactly one
/// `P11SCOPE_STOP_VERDICT=<json>` line built from its own case ledger
/// (see `StopVerdictRecord`), and the qualifying entries (the long
/// campaign runner and the S3 suite, through
/// scripts/ci/joint_stop_verdict.py) judge only that record, the exit
/// status and the libtest summary. A panic prints no record and
/// therefore never qualifies.
#[test]
#[ignore = "privileged: linked Joint stop coverage (12-case matrix)"]
fn privileged_joint_stop_after_last_waiter_resolves_publishes_final_lp64() -> Result<()> {
    let mut ledger = StopLedger::default();
    let result = run_stop_matrix(&mut ledger);
    let record = ledger.finish(&result);
    // The leading newline keeps the record on its own line even when
    // single-threaded libtest left `test NAME ... ` unterminated.
    eprintln!("\n{}", stop_verdict_line(&record));
    result
}

/// Full matrix: three prep shapes times four stop offsets, with the full
/// assert set on every combination; the first failure ends the cell.
const STOP_PREPS: [Prep; 3] = [Prep::Services(1), Prep::ServicesPolls(1, 1), Prep::FullQ2];
const STOP_OFFSETS_MS: [u64; 4] = [0, 1, 5, 20];
const STOP_CASES: usize = STOP_PREPS.len() * STOP_OFFSETS_MS.len();
/// Line marker of the cell's single verdict record.
const STOP_VERDICT_MARKER: &str = "P11SCOPE_STOP_VERDICT=";
/// Schema identifier of the record; scripts/ci/joint_stop_verdict.py
/// accepts exactly this version.
const STOP_VERDICT_SCHEMA: &str = "p11scope.joint-stop-verdict/1";
/// The record names its cell, so a record from another cell (or a
/// renamed one) never qualifies this one.
const STOP_CELL: &str = "inventory::joint_stop_races_privileged_tests::\
     privileged_joint_stop_after_last_waiter_resolves_publishes_final_lp64";

fn run_stop_matrix(ledger: &mut StopLedger) -> Result<()> {
    let want_preps = stop_matrix_selector("WP7_STOP_PREPS", STOP_PREPS.len())?;
    let want_offsets = stop_matrix_selector("WP7_STOP_OFFSETS", STOP_OFFSETS_MS.len())?;
    ledger.select(want_preps.clone(), want_offsets.clone());
    let workload = JointWorkload::build()?;
    let soft_manifest = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "wp7-soft.dr37.json",
    )?;
    let held_manifest = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "wp7-held.dr37.json",
    )?;
    for (prep_index, prep) in STOP_PREPS.iter().enumerate() {
        if !want_preps.contains(&prep_index) {
            continue;
        }
        for (offset_index, offset) in STOP_OFFSETS_MS.iter().enumerate() {
            if !want_offsets.contains(&offset_index) {
                continue;
            }
            let index = prep_index * STOP_OFFSETS_MS.len() + offset_index;
            let case = ledger.open(index);
            run_stop_case(
                &workload,
                &soft_manifest,
                &held_manifest,
                *prep,
                *offset,
                index,
                case,
            )?;
        }
    }
    Ok(())
}

/// Comma-separated index selector for the stop matrix; unset or empty
/// means every index. A bad value fails the cell, never narrows it.
fn stop_matrix_selector(name: &str, len: usize) -> Result<Vec<usize>> {
    let raw = std::env::var(name).unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok((0..len).collect());
    }
    raw.split(',')
        .map(|part| {
            let index: usize = part
                .trim()
                .parse()
                .with_context(|| format!("bad {name}: {raw:?}"))?;
            ensure!(
                index < len,
                "bad {name}: {raw:?} (want an index below {len})"
            );
            Ok(index)
        })
        .collect()
}

/// One prep times one offset: run the stop, collect its outcome into the
/// case record and judge it there. The case is completed only by
/// `StopCaseRecord::judge` after the full assert set passed.
fn run_stop_case(
    workload: &JointWorkload,
    soft_manifest: &Path,
    held_manifest: &Path,
    prep: Prep,
    offset_ms: u64,
    index: usize,
    case: &mut StopCaseRecord,
) -> Result<()> {
    let outcome = run_stop_offset(
        workload,
        soft_manifest,
        held_manifest,
        prep,
        offset_ms,
        index,
        case,
    )?;
    eprintln!("JOINT_STOP outcome: {outcome}");
    eprintln!(
        "P11SCOPE_CELL_BRANCH=offset{offset_ms}:{}:{}",
        if outcome.latched {
            "latched"
        } else {
            "no-latch"
        },
        outcome.finish,
    );
    case.collect(outcome);
    case.judge()
}

/// The stop checks in their order. A wedge is a case whose first
/// failing check is `Terminal` (the finish did not reach Published,
/// then WoundDown, while the earlier checks held).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
enum StopCheck {
    AtQ,
    Latch,
    Abandon,
    Terminal,
    Reconcile,
}

/// Full assert set for one stop case, over its collected outcome: the
/// at-Q publication (or disclosed shed), the latch double-naming, the
/// abandon accounting and the Published-then-WoundDown terminal. The
/// two-owner reconciliation must hold on every passing case: A-side
/// publication alone cannot excuse a B-side silent loss.
fn check_stop_outcome(outcome: &StopOutcome, offset_ms: u64) -> Result<()> {
    match stop_check_failure(outcome, offset_ms) {
        None => Ok(()),
        Some((_, error)) => Err(error),
    }
}

/// The first failing stop check and its error, or `None` when the case
/// passes every check.
fn stop_check_failure(outcome: &StopOutcome, offset_ms: u64) -> Option<(StopCheck, anyhow::Error)> {
    type Check = fn(&StopOutcome, u64) -> Result<()>;
    const CHECKS: [(StopCheck, Check); 5] = [
        (StopCheck::AtQ, check_stop_at_q),
        (StopCheck::Latch, check_stop_latch),
        (StopCheck::Abandon, check_stop_abandon),
        (StopCheck::Terminal, check_stop_terminal),
        (StopCheck::Reconcile, check_stop_reconcile),
    ];
    CHECKS
        .into_iter()
        .find_map(|(check, run)| run(outcome, offset_ms).err().map(|error| (check, error)))
}

/// (b) The at-Q tick publishes the stashed calls: A's resolved calls
/// reach its edge, or the equation discloses shed loudly.
fn check_stop_at_q(outcome: &StopOutcome, offset_ms: u64) -> Result<()> {
    if outcome.api_a == outcome.a_semantic {
        eprintln!("JOINT_STOP offset={offset_ms}: at-Q published (api_a == a_semantic)");
    } else if outcome.reconciled && outcome.lane_shed > 0 {
        eprintln!(
            "JOINT_STOP offset={offset_ms}: SHED-SKIPPED (equation holds, shed {}): {}",
            outcome.lane_shed, outcome.reconcile_detail,
        );
    } else {
        anyhow::bail!(
            "offset {offset_ms}: the at-Q tick did not publish the stashed calls: {outcome}"
        );
    }
    Ok(())
}

/// (a) A latched machine names its code twice: abandon gap and run
/// error. A clean finish holds no first error at all.
fn check_stop_latch(outcome: &StopOutcome, offset_ms: u64) -> Result<()> {
    if outcome.latched {
        let code = outcome
            .latch_code
            .clone()
            .with_context(|| format!("offset {offset_ms}: latched without a code: {outcome}"))?;
        let gap = outcome.abandon_gap.clone().with_context(|| {
            format!("offset {offset_ms}: latched without an abandon gap: {outcome}")
        })?;
        ensure!(
            gap.contains(&code),
            "offset {offset_ms}: the abandon gap names the latch code {code}: {outcome}"
        );
        let error = outcome.first_error.clone().with_context(|| {
            format!("offset {offset_ms}: latched without a run error: {outcome}")
        })?;
        ensure!(
            error.contains(&code),
            "offset {offset_ms}: the run error names the latch code {code}: {outcome}"
        );
    } else {
        ensure!(
            outcome.first_error.is_none(),
            "offset {offset_ms}: no latch yet a run error: {outcome}"
        );
        eprintln!("JOINT_STOP offset={offset_ms}: no latch (clean finish path)");
    }
    Ok(())
}
