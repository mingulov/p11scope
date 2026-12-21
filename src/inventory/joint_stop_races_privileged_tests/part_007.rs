
fn seal_cell_across_stop(force_shed: bool) -> Result<()> {
    use crate::inventory_promotion::lifecycle::NativeCompletionSource as _;
    use crate::semantics_objects::journal::SealBootstrapCounts;
    use crate::semantics_objects::journal::joint_audit::{
        CAPTURE_ENDED_SUBJECT, capture_ended_reason,
    };

    let index = if force_shed { 101 } else { 100 };
    let tag = format!("wp7-seal-stop{index}");
    let workload = JointWorkload::build()?;
    let soft_manifest = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "wp7-seal-soft.dr37.json",
    )?;
    let held_manifest = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "wp7-seal-held.dr37.json",
    )?;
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
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        eprintln!("P11SCOPE_CELL_BRANCH={tag}:s1-precluded");
        anyhow::bail!("{tag}: no journal build: the seal needs P11SCOPE_JOURNAL=1; not attempted");
    }
    let mut lane = start_joint_lane_with_journal(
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
    // Forced shed (shed cell only): every q1 tick sheds with the real
    // CoverageFault label and counting, so all four attempts install
    // nothing deterministically.
    if force_shed {
        lane.live_capture_mut()
            .expect("live capture")
            .pose_fail_batches_for_test(true);
    }
    // q1 installs both Joint feeds (A held, B done). On a loaded host a
    // first quantum can shed and publish with 0 feeds; retry boundedly
    // until both install, so the seal below has staged history to fall
    // back. Each retry is another Running transaction, still before any
    // release, so the held entry stays in flight.
    let mut q1_polls = 0u64;
    let mut q1_feeds = 0;
    for attempt in 0..4 {
        q1_polls += service_to_published(
            &mut lane,
            &mut coordinator,
            attempt == 0,
            &format!("{tag}-q1a{attempt}"),
        )?;
        let feeds = coordinator.registry().joint_feeds();
        let seal = coordinator.joint_seal_bootstrap_diagnosis();
        eprintln!(
            "JOINT_STOP {tag}: q1 attempt {attempt} feeds={feeds} takes={:?} gaps={} shed={} \
             reverify={:?} covers={} pin={} other={}",
            seal.take_failed,
            coordinator.registry().gaps().len(),
            lane.shed_calls_disclosed(),
            seal.reverify_failed,
            seal.covers_failed,
            seal.pin_failed,
            seal.other_failed,
        );
        q1_feeds = feeds;
        if feeds == 2 {
            break;
        }
    }
    if force_shed {
        lane.live_capture_mut()
            .expect("live capture")
            .pose_fail_batches_for_test(false);
        ensure!(
            q1_feeds == 0,
            "{tag}: the forced shed installs nothing (got {q1_feeds} feeds)"
        );
    }
    let q1_end_ns = monotonic_ns();
    let t_enter = ledger_stamp(&process_a.out, "HELD ")?;
    ensure!(
        t_enter < q1_end_ns,
        "{tag}: the held call entered before q1 ended: {t_enter} < {q1_end_ns}"
    );
    // Shed branch (busy host, or the forced shed cell): q1 never
    // installed both feeds. The shed
    // is acceptable only as a counted, named gap (partial, never
    // stop): the held call stays in flight across the production
    // Finish (same skeleton as the full branch, minus the hold: with
    // no feeds there is no seal to hold), the Finish publishes, and
    // the verdict pins the exact shed records plus the end-state
    // equation. Silent shedding, or a Finish that abandons, is red.
    if q1_feeds != 2 {
        let seal = coordinator.joint_seal_bootstrap_diagnosis();
        eprintln!(
            "JOINT_STOP {tag}: SHED feeds={q1_feeds} linked={} takes={:?} reverify={:?} \
             covers={} pin={} other={} shed={} merge_refused={}",
            coordinator.registry().journal_linked(),
            seal.take_failed,
            seal.reverify_failed,
            seal.covers_failed,
            seal.pin_failed,
            seal.other_failed,
            lane.shed_calls_disclosed(),
            lane.merge_refused_births(),
        );
        for gap in coordinator.registry().gaps().iter() {
            eprintln!(
                "JOINT_STOP {tag}: SHED gap {:?} {:?} caller={:?} module={:?} pid={:?} \
                 budget={:?}",
                gap.subject, gap.reason, gap.caller, gap.module, gap.pid, gap.budget,
            );
        }
        for gap in coordinator.registry().staged_gaps_for_test() {
            eprintln!(
                "JOINT_STOP {tag}: SHED staged {:?} {:?} caller={:?}",
                gap.subject, gap.reason, gap.caller,
            );
        }
        for (name, pid, module) in [
            ("a", process_a.pid(), "live-joint-held.so"),
            ("b", process_b.pid(), "soft-copy.so"),
        ] {
            match joint_edge_snapshot(&coordinator, pid, module) {
                Ok(edge) => eprintln!(
                    "JOINT_STOP {tag}: SHED edge_{name} joint={} reduced={} api={:?} \
                     started={:?} completed={:?} mechanisms={:?}",
                    edge.joint,
                    edge.reduced,
                    edge.api_returns,
                    edge.started,
                    edge.completed,
                    edge.mechanisms,
                ),
                Err(error) => eprintln!("JOINT_STOP {tag}: SHED edge_{name} missing: {error:#}"),
            }
            let out = if name == "a" {
                &process_a.out
            } else {
                &process_b.out
            };
            match ledger_calls(out) {
                Ok((per_function, total, bad)) => eprintln!(
                    "JOINT_STOP {tag}: SHED ledger_{name} total={total} bad={bad} \
                     per_function={per_function:?}",
                ),
                Err(error) => {
                    eprintln!("JOINT_STOP {tag}: SHED ledger_{name} unreadable: {error:#}")
                }
            }
        }
        // The S1 decision needs only installs and linkage: the typed
        // arms never report S1, so the gate leaves them unattributed
        // without consulting receipts, shed or any join.
        if matches!(
            joint_branch_from(
                coordinator.registry().joint_feeds(),
                coordinator.registry().journal_linked(),
                false,
                false,
                false
            ),
            JointBranch::S1
        ) {
            eprintln!("P11SCOPE_CELL_BRANCH={tag}:s1-precluded");
            anyhow::bail!(
                "{tag}: SHED: no journal feed: the cell needs a journal-build libtest \
                 (P11SCOPE_JOURNAL=1 P11SCOPE_BIRTH_MARKER=1); not attempted"
            );
        }
        ensure!(
            q1_feeds == 0,
            "{tag}: SHED: a partial install (1 feed) needs its own verdict, \
             not the 0-feed shed verdict (got {q1_feeds} feeds)"
        );
        {
            use crate::semantics_objects::journal::SealBootstrapCounts as Counts;
            let seal = coordinator.joint_seal_bootstrap_diagnosis();
            ensure!(
                seal.take_failed_total() == 0
                    && seal.reverify_failed.iter().all(|count| *count == 0)
                    && seal.covers_failed == 0
                    && seal.pin_failed == 0
                    && seal.other_failed == 0,
                "{tag}: SHED: control: the shed runs no seal (got takes={:?} \
                 reverify={:?} covers={} pin={} other={})",
                seal.take_failed,
                seal.reverify_failed,
                seal.covers_failed,
                seal.pin_failed,
                seal.other_failed,
            );
            let _ = Counts::take_index(crate::attach::BirthObservationRefusal::Stopped);
        }
        eprintln!(
            "JOINT_STOP {tag}: SHED: q1 shed in {q1_polls} polls; \
             the held call stays in flight across the stop"
        );
        // The production stop (no hold: no feeds, no seal to hold).
        // Every loop below is bounded.
        let mut driver = joint_finish_driver(&mut coordinator, lane);
        driver.begin_final_joint_finish();
        let begin = match &driver.joint_finish {
            JointFinishDriver::Polling => "polling",
            JointFinishDriver::Published => "published-at-begin",
            JointFinishDriver::Abandoned => "abandoned-at-begin",
            JointFinishDriver::NotBegun => "not-begun",
        }
        .to_string();
        ensure!(
            begin == "polling",
            "{tag}: SHED: the shed finish begins polling (got {begin}; \
             first_error={:?})",
            driver.joint_first_error,
        );
        let mut finish_polls = 0u64;
        let finish = {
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
                {
                    let seal = driver.coordinator.joint_seal_bootstrap_diagnosis();
                    let drive = driver
                        .semantic
                        .as_ref()
                        .map(|lane| format!("{:?}", lane.joint_drive_state_for_test()));
                    eprintln!(
                        "JOINT_STOP {tag}: SHED finish poll {finish_polls}: state={:?} \
                         drive={:?} takes_total={} shed={}",
                        driver.joint_finish,
                        drive,
                        seal.take_failed_total(),
                        driver
                            .semantic
                            .as_ref()
                            .map_or(u64::MAX, |lane| lane.shed_calls_disclosed()),
                    );
                }
                match &driver.joint_finish {
                    JointFinishDriver::Published => break "published".to_string(),
                    JointFinishDriver::Abandoned => break "abandoned".to_string(),
                    JointFinishDriver::Polling | JointFinishDriver::NotBegun => {}
                }
            }
        };
        let first_error = driver.joint_first_error.clone();
        ensure!(
            finish == "published",
            "{tag}: SHED: partial, never stop: the shed finish publishes \
             (got {finish} after {finish_polls} polls; first_error={first_error:?})"
        );
        let lane_ref = driver.semantic.as_ref().expect("lane");
        let latched = lane_ref.joint_finish_disposition_required();
        let latch_code = lane_ref
            .joint_disposition_reason()
            .map(|reason| reason.code().to_string());
        let finish_trip = lane_ref
            .joint_finish_no_progress_trip()
            .map(|trip| (trip.polls, trip.stalled.as_secs()));
        let audit_trip = lane_ref
            .joint_audit_no_progress_trip()
            .map(|trip| (trip.polls, trip.stalled.as_secs()));
        eprintln!(
            "JOINT_STOP {tag}: SHED finish={finish} after {finish_polls} polls; \
             first_error={first_error:?} latched={latched} latch={latch_code:?} \
             finish_trip={finish_trip:?} audit_trip={audit_trip:?}"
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
        // The held call stayed in flight across the stop; release it now
        // so it exits cleanly and flushes its ledger (its post-stop
        // return is never collected: the call itself was already counted
        // at entry).
        {
            let _release = std::fs::File::create(&release)?;
        }
        process_a.wait_for("DONE ", Duration::from_secs(60))?;
        // Shed verdict: the exact shed records plus the end-state
        // equation. Every entered call is attributed, slot-refused,
        // instance-refused, disclosed-shed, or pregrant-history-lost;
        // a silent drop breaks the equation.
        let seal = driver.coordinator.joint_seal_bootstrap_diagnosis();
        let lane_shed = driver
            .semantic
            .as_ref()
            .expect("lane")
            .shed_calls_disclosed();
        eprintln!(
            "JOINT_STOP {tag}: SHED end: takes={:?} reverify={:?} covers={} pin={} other={} \
             shed={lane_shed}",
            seal.take_failed,
            seal.reverify_failed,
            seal.covers_failed,
            seal.pin_failed,
            seal.other_failed,
        );
        let caller_a = caller_of(driver.coordinator, process_a.pid())?;
        let caller_b = caller_of(driver.coordinator, process_b.pid())?;
        let edge_a =
            joint_edge_snapshot(driver.coordinator, process_a.pid(), "live-joint-held.so")?;
        let edge_b = joint_edge_snapshot(driver.coordinator, process_b.pid(), "soft-copy.so")?;
        let (per_function_a, total_a, bad_a) = ledger_calls(&process_a.out)?;
        let (per_function_b, total_b, bad_b) = ledger_calls(&process_b.out)?;
        let (a_semantic, a_count_only) = ledger_semantic_split(&per_function_a);
        let (b_semantic, b_count_only) = ledger_semantic_split(&per_function_b);
        eprintln!(
            "JOINT_STOP {tag}: SHED end: ledger_a total={total_a} bad={bad_a} sem={a_semantic} \
             co={a_count_only} api={:?} | ledger_b total={total_b} bad={bad_b} sem={b_semantic} \
             co={b_count_only} api={:?}",
            edge_a.api_returns, edge_b.api_returns,
        );
        // Settle: accumulated sheds disclose before the row assertions
        // below. The lane finish + wound-down above publish the joint
        // commit but never reach the driver's terminal settle emitter,
        // so without this the unrouted accumulator stays silent here.
        driver.coordinator.registry_mut().stage_settled_aggregates();
        driver.coordinator.registry_mut().publish();
        for gap in driver.coordinator.registry().gaps().iter() {
            eprintln!(
                "JOINT_STOP {tag}: SHED end gap {:?} {:?} caller={:?}",
                gap.subject, gap.reason, gap.caller
            );
        }
        let unrouted = driver
            .coordinator
            .registry()
            .settled_gaps_for_test()
            .iter()
            .cloned()
            .chain(driver.coordinator.registry().staged_gaps_for_test())
            .filter(|gap| gap.subject == "semantic calls unrouted")
            .collect::<Vec<_>>();
        let history_subject = crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string();
        let history = driver
            .coordinator
            .registry()
            .gaps()
            .iter()
            .cloned()
            .chain(driver.coordinator.registry().staged_gaps_for_test())
            .filter(|gap| gap.subject == history_subject)
            .collect::<Vec<_>>();
        // This cell runs no stop-join loop, so there is no join-end
        // feed count to consult: join_fed is false by construction and
        // the branch decides from installs, linkage, starvation and
        // shed alone.
        let starved = receipt_starvation(driver.coordinator, caller_a);
        let shed = lane_shed_split(driver.coordinator, lane_shed);
        let branch = joint_branch_from(
            driver.coordinator.registry().joint_feeds(),
            driver.coordinator.registry().journal_linked(),
            false,
            starved.no_receipt + starved.partition > 0,
            shed.unproven > 0,
        );
        eprintln!(
            "JOINT_STOP {tag}: SHED branch={branch:?} feeds={} linked={} no_receipt={} \
             partition={} unproven_shed={} foreign_shed={}",
            driver.coordinator.registry().joint_feeds(),
            driver.coordinator.registry().journal_linked(),
            starved.no_receipt,
            starved.partition,
            shed.unproven,
            shed.foreign,
        );
        ensure!(
            matches!(branch, JointBranch::CallsShed),
            "{tag}: SHED: zero installs with the default link latch, no \
             starved receipt and unproven shed take the shed branch \
             (got {branch:?})",
        );
        ensure!(
            finish == "published",
            "{tag}: SHED: the shed finish publishes (got {finish} after {finish_polls} polls)"
        );
        ensure!(
            wound == "joined",
            "{tag}: SHED: the published lane winds down (got {wound} after {wound_polls} polls)"
        );
        ensure!(
            taken,
            "{tag}: SHED: the wound-down lane hands off its session"
        );
        ensure!(
            first_error.is_none(),
            "{tag}: SHED: no first error (got {first_error:?})"
        );
        ensure!(
            !latched,
            "{tag}: SHED: no latched disposition (got {latch_code:?})"
        );
        ensure!(
            finish_trip.is_none(),
            "{tag}: SHED: no finish no-progress trip (got {finish_trip:?})"
        );
        ensure!(
            audit_trip.is_none(),
            "{tag}: SHED: no audit no-progress trip (got {audit_trip:?})"
        );
        ensure!(
            begin == "polling",
            "{tag}: SHED: the finish begins polling (got {begin})"
        );
        ensure!(
            seal.take_failed_total() == 0
                && seal.reverify_failed.iter().all(|count| *count == 0)
                && seal.covers_failed == 0
                && seal.pin_failed == 0
                && seal.other_failed == 0,
            "{tag}: SHED: the shed still runs no seal (got takes={:?} reverify={:?} \
             covers={} pin={} other={})",
            seal.take_failed,
            seal.reverify_failed,
            seal.covers_failed,
            seal.pin_failed,
            seal.other_failed,
        );
        ensure!(
            unrouted.len() == 1,
            "{tag}: SHED: exactly one unrouted-shed gap (got {unrouted:?})"
        );
        let gap = &unrouted[0];
        ensure!(
            gap.caller.is_none()
                && gap.module.is_none()
                && gap.pid.is_none()
                && gap.budget.is_none(),
            "{tag}: SHED: the unrouted gap is caller-less (got {gap:?})"
        );
        let (total, labels, bindings) = parse_unrouted_reason(&gap.reason)?;
        ensure!(
            total == lane_shed,
            "{tag}: SHED: the gap counts the lane shed exactly \
             (gap {total} vs lane {lane_shed})"
        );
        ensure!(
            bindings == 2,
            "{tag}: SHED: the shed binds exactly the two fixture callers (got {bindings})"
        );
        let labelled: u64 = labels.iter().map(|(_, count)| count).sum();
        ensure!(
            labelled == total,
            "{tag}: SHED: every shed call names its cause exactly once \
             (labels {labels:?} sum {labelled} vs total {total})"
        );
        ensure!(
            history.len() == 1,
            "{tag}: SHED: exactly one pregrant history-loss gap (got {history:?})"
        );
        let expected_history = crate::discovery::caller_registry::RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: history_subject,
            reason: "joint_pregrant_nonadmission_history_loss calls=1".to_string(),
            budget: None,
            units: None,
        };
        ensure!(
            history[0] == expected_history,
            "{tag}: SHED: the history-loss gap is exact (got {:?})",
            history[0],
        );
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
        let api_a = edge_a.api_returns.unwrap_or(0);
        let api_b = edge_b.api_returns.unwrap_or(0);
        ensure!(
            api_a <= a_semantic,
            "{tag}: SHED: a never over-attributes: api {api_a} <= sem {a_semantic}"
        );
        ensure!(
            api_b <= b_semantic,
            "{tag}: SHED: b never over-attributes: api {api_b} <= sem {b_semantic}"
        );
        ensure!(
            slot_a <= a_count_only,
            "{tag}: SHED: a never over-refuses: slot {slot_a} <= count-only {a_count_only}"
        );
        ensure!(
            slot_b <= b_count_only,
            "{tag}: SHED: b never over-refuses: slot {slot_b} <= count-only {b_count_only}"
        );
        let unrouted_entries =
            count_callerless_gap_entries(driver.coordinator, "semantic calls unrouted");
        let capacity_entries =
            count_callerless_gap_entries(driver.coordinator, "semantic call outcome capacity");
        let suppressed = driver.coordinator.registry().gaps_suppressed();
        ensure!(
            capacity_entries == 0,
            "{tag}: SHED: no capacity shed without a counter: {capacity_entries} entries"
        );
        ensure!(
            lane_shed == 0 || (unrouted_entries > 0 && suppressed == 0),
            "{tag}: SHED: shed calls are disclosed in a printed named gap: shed {lane_shed}, \
             entries {unrouted_entries}, suppressed {suppressed}"
        );
        let entered = total_a + total_b;
        ensure!(
            entered == api_a + api_b + lane_shed + slot_a + slot_b + inst_a + inst_b + 1,
            "{tag}: SHED: every entered call is attributed, slot-refused, instance-refused, \
             disclosed-shed or pregrant-history-lost: entered {entered} (a {total_a} + b \
             {total_b}) vs api {} + shed {lane_shed} + slot {} + inst {} + history 1",
            api_a + api_b,
            slot_a + slot_b,
            inst_a + inst_b,
        );
        let ended = driver
            .coordinator
            .registry()
            .gaps()
            .iter()
            .cloned()
            .chain(driver.coordinator.registry().staged_gaps_for_test())
            .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
            .collect::<Vec<_>>();
        ensure!(
            ended.is_empty(),
            "{tag}: SHED: no capture-ended gap without a seal (got {ended:?})"
        );
        let unavailable = driver
            .coordinator
            .registry()
            .gaps()
            .iter()
            .cloned()
            .chain(driver.coordinator.registry().staged_gaps_for_test())
            .filter(|gap| gap.reason.contains("semantic_unavailable"))
            .collect::<Vec<_>>();
        ensure!(
            unavailable.is_empty(),
            "{tag}: SHED: no semantic_unavailable (got {unavailable:?})"
        );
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
        ensure!(
            abandon_gap.is_none(),
            "{tag}: SHED: no abandon gap without abandonment (got {abandon_gap:?})"
        );
        eprintln!(
            "P11SCOPE_CELL_BRANCH={tag}:shed:published:{finish_polls}:{wound_polls}:{}:{}",
            u8::from(taken),
            u8::from(minted),
        );
        eprintln!(
            "JOINT_STOP {tag}: SHED h0={h0_stop} taken={taken} minted={minted} \
             shed={lane_shed} entered={entered}"
        );
        return Ok(());
    }
    eprintln!(
        "JOINT_STOP {tag}: q1 published in {q1_polls} polls; \
         the held call stays in flight across the stop"
    );
    eprintln!(
        "JOINT_STOP {tag}: pre-finish baseline: drive={:?} stash={:?} stuck={:?}",
        lane.joint_drive_state_for_test(),
        lane.stash_pending_floor(),
        lane.joint_stuck_diagnostic_for_test(),
    );
    // Hold the seal take across the stop with the test seam, then stop
    // through the PRODUCTION sequencing: the Finish is the single stop
    // (no direct capture stop, no q2 Running quantum), with the held
    // call still in flight. The Finish quantum runs the H0 stop
    // inside FinishStop, then its seal takes for the staged entry
    // hold as partition contention (retry, pending) while the hold
    // masks the Stopped latch; clearing the hold lets the take hit
    // its final Stopped refusal (no retry), falling back with
    // counted loss. Deterministic: the hold flag pins the seal
    // pending by construction, and the phase order (FinishStop
    // before the seal) puts the production stop before the first
    // take. Only an S1 build precludes the cell here (no journal
    // feed at all).
    // The S1 decision needs only installs and linkage: the typed
    // arms never report S1, so the gate leaves them unattributed
    // without consulting receipts, shed or any join.
    if matches!(
        joint_branch_from(
            coordinator.registry().joint_feeds(),
            coordinator.registry().journal_linked(),
            false,
            false,
            false
        ),
        JointBranch::S1
    ) {
        eprintln!("P11SCOPE_CELL_BRANCH={tag}:s1-precluded");
        anyhow::bail!(
            "{tag}: no journal feed: the seal needs a journal-build libtest \
             (P11SCOPE_JOURNAL=1 P11SCOPE_BIRTH_MARKER=1); not attempted"
        );
    }
    {
        use crate::semantics_objects::journal::SealBootstrapCounts as Counts;
        let counts_q1 = coordinator.joint_seal_bootstrap_diagnosis();
        ensure!(
            counts_q1.take_failed_total() == 0,
            "{tag}: control: q1 took nothing (got {:?})",
            counts_q1.take_failed,
        );
        let _ = Counts::take_index(crate::attach::BirthObservationRefusal::Stopped);
    }
    lane.live_capture_mut()
        .expect("live capture")
        .set_hold_takes_for_test(true);
    // The production stop: begin the Finish (it owns the H0 stop via
    // FinishStop). Every loop below is bounded.
    let mut driver = joint_finish_driver(&mut coordinator, lane);
    driver.begin_final_joint_finish();
    let begin = match &driver.joint_finish {
        JointFinishDriver::Polling => "polling",
        JointFinishDriver::Published => "published-at-begin",
        JointFinishDriver::Abandoned => "abandoned-at-begin",
        JointFinishDriver::NotBegun => "not-begun",
    }
    .to_string();
    ensure!(
        begin == "polling",
        "{tag}: the seal-pending finish begins polling (got {begin}; \
         first_error={:?})",
        driver.joint_first_error,
    );
    // Held Finish polls: drive the begun Finish until its seal holds
    // (the first contention take), proving the seal is pending across
    // the production stop. The hold clears at once, so no trip can
    // arm on the held stall.
    let held_polls = {
        use crate::semantics_objects::journal::SealBootstrapCounts as Counts;
        let current = Counts::take_index(crate::attach::BirthObservationRefusal::CurrentPartition);
        let stopped = Counts::take_index(crate::attach::BirthObservationRefusal::Stopped);
        let started = Instant::now();
        let mut held_polls = 0u64;
        loop {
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
            held_polls += 1;
            ensure!(
                matches!(driver.joint_finish, JointFinishDriver::Polling),
                "{tag}: the held finish stays polling (got {:?} after {held_polls} polls; \
                 first_error={:?})",
                driver.joint_finish,
                driver.joint_first_error,
            );
            let counts = driver.coordinator.joint_seal_bootstrap_diagnosis();
            if counts.take_failed[current] >= 1 {
                eprintln!(
                    "JOINT_STOP {tag}: seal held after {held_polls} polls: current={} stopped={} \
                     all={:?}",
                    counts.take_failed[current], counts.take_failed[stopped], counts.take_failed,
                );
                break;
            }
            ensure!(
                held_polls < 1000 && started.elapsed() < Duration::from_secs(120),
                "{tag}: the seal never held after {held_polls} polls"
            );
        }
        let counts = driver.coordinator.joint_seal_bootstrap_diagnosis();
        ensure!(
            counts.take_failed[stopped] == 0,
            "{tag}: the hold masks the stop (got {:?})",
            counts.take_failed,
        );
        held_polls
    };
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .live_capture_mut()
        .expect("live capture")
        .set_hold_takes_for_test(false);
    eprintln!(
        "JOINT_STOP {tag}: hold cleared after {held_polls} polls; \
         the pending seal now hits Stopped"
    );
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
    // Abandon forensics, printed on every run so a red finish stays
    // diagnosable (the lane holds the lane shell for exit, hiding it).
    {
        let seal = driver.coordinator.joint_seal_bootstrap_diagnosis();
        eprintln!(
            "JOINT_STOP {tag}: FORENSIC finish={finish} polls={finish_polls} \
             first_error={first_error:?} takes={:?} reverify={:?} covers={} pin={} other={} \
             shed={} merge_refused={}",
            seal.take_failed,
            seal.reverify_failed,
            seal.covers_failed,
            seal.pin_failed,
            seal.other_failed,
            driver
                .semantic
                .as_ref()
                .map_or(u64::MAX, |lane| lane.shed_calls_disclosed()),
            driver
                .semantic
                .as_ref()
                .map_or(u64::MAX, |lane| lane.merge_refused_births()),
        );
        if let Some(lane) = driver.semantic.as_ref() {
            eprintln!(
                "JOINT_STOP {tag}: FORENSIC latched={} latch={:?} audit={:?} stuck={:?} \
                 drive={:?} branch feeds={} linked={}",
                lane.joint_finish_disposition_required(),
                lane.joint_disposition_reason().map(|reason| reason.code()),
                lane.joint_audit_diagnostic_for_test(),
                lane.joint_stuck_diagnostic_for_test(),
                lane.joint_drive_state_for_test(),
                driver.coordinator.registry().joint_feeds(),
                driver.coordinator.registry().journal_linked(),
            );
        }
        // Map the forensic caller ids to the fixture processes, so
        // the finish's gap owners resolve.
        match (
            caller_of(driver.coordinator, process_a.pid()),
            caller_of(driver.coordinator, process_b.pid()),
        ) {
            (Ok(caller_a), Ok(caller_b)) => {
                let edge_a =
                    joint_edge_snapshot(driver.coordinator, process_a.pid(), "live-joint-held.so")
                        .map(|edge| (edge.joint, edge.reduced, edge.api_returns, edge.mechanisms));
                let edge_b =
                    joint_edge_snapshot(driver.coordinator, process_b.pid(), "soft-copy.so")
                        .map(|edge| (edge.joint, edge.reduced, edge.api_returns, edge.mechanisms));
                eprintln!(
                    "JOINT_STOP {tag}: FORENSIC callers a={caller_a:?} b={caller_b:?} \
                     edge_a={edge_a:?} edge_b={edge_b:?}"
                );
            }
            (caller_a, caller_b) => eprintln!(
                "JOINT_STOP {tag}: FORENSIC callers unresolved: {caller_a:?} {caller_b:?}"
            ),
        }
        for gap in driver.coordinator.registry().gaps().iter() {
            eprintln!(
                "JOINT_STOP {tag}: FORENSIC gap {:?} {:?} caller={:?}",
                gap.subject, gap.reason, gap.caller
            );
        }
        for gap in driver.coordinator.registry().staged_gaps_for_test() {
            eprintln!(
                "JOINT_STOP {tag}: FORENSIC staged {:?} {:?} caller={:?}",
                gap.subject, gap.reason, gap.caller
            );
        }
    }
    // Fail gracefully (not panic) when the finish abandons and holds
    // the lane for exit: the ensures below report the red state.
    ensure!(
        finish == "published",
        "{tag}: the seal-pending finish publishes (got {finish} after {finish_polls} polls; \
         first_error={first_error:?})"
    );
    // The production stop ran inside the finish (a publish without
    // it would mean the stop never sequenced).
    ensure!(
        driver
            .semantic
            .as_mut()
            .expect("lane")
            .live_capture_mut()
            .expect("live capture")
            .capture_stopped_for_test(),
        "{tag}: the finish ran the production stop"
    );
    let lane_ref = driver.semantic.as_ref().expect("lane");
    let latched = lane_ref.joint_finish_disposition_required();
    let latch_code = lane_ref
        .joint_disposition_reason()
        .map(|reason| reason.code().to_string());
    let finish_trip = lane_ref
        .joint_finish_no_progress_trip()
        .map(|trip| (trip.polls, trip.stalled.as_secs()));
    let audit_trip = lane_ref
        .joint_audit_no_progress_trip()
        .map(|trip| (trip.polls, trip.stalled.as_secs()));
    eprintln!(
        "JOINT_STOP {tag}: finish={finish} after {finish_polls} polls; \
         first_error={first_error:?} latched={latched} latch={latch_code:?} \
         finish_trip={finish_trip:?} audit_trip={audit_trip:?}"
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
    // The held call stayed in flight across the stop; release it now
    // so it exits cleanly (its post-stop return is never collected:
    // the call itself was already counted at entry).
    {
        let _release = std::fs::File::create(&release)?;
    }
    process_a.wait_for("DONE ", Duration::from_secs(60))?;
    // Typed records: the final Stopped refusal, the named stop-loss gap
    // with its exact count, exit 0, no semantic_unavailable. The holds
    // above already counted as contention; the final Stopped is the
    // Finish's only new take after the hold clears.
    let counts = driver.coordinator.joint_seal_bootstrap_diagnosis();
    let stopped_index =
        SealBootstrapCounts::take_index(crate::attach::BirthObservationRefusal::Stopped);
    let current_index =
        SealBootstrapCounts::take_index(crate::attach::BirthObservationRefusal::CurrentPartition);
    let stopped_takes = counts.take_failed[stopped_index];
    let current_takes = counts.take_failed[current_index];
    let total_takes = counts.take_failed_total();
    eprintln!(
        "JOINT_STOP {tag}: take_failed stopped={stopped_takes} current={current_takes} \
         total={total_takes} all={:?}",
        counts.take_failed,
    );
    let caller_a = caller_of(driver.coordinator, process_a.pid())?;
    let caller_b = caller_of(driver.coordinator, process_b.pid())?;
    let edge_a = joint_edge_snapshot(driver.coordinator, process_a.pid(), "live-joint-held.so")?;
    let edge_b = joint_edge_snapshot(driver.coordinator, process_b.pid(), "soft-copy.so")?;
    let (per_function_a, total_a, bad_a) = ledger_calls(&process_a.out)?;
    let (per_function_b, total_b, bad_b) = ledger_calls(&process_b.out)?;
    let (a_semantic, a_count_only) = ledger_semantic_split(&per_function_a);
    let (b_semantic, b_count_only) = ledger_semantic_split(&per_function_b);
    let lane_shed = driver
        .semantic
        .as_ref()
        .expect("lane")
        .shed_calls_disclosed();
    eprintln!(
        "JOINT_STOP {tag}: end: ledger_a total={total_a} bad={bad_a} sem={a_semantic} \
         co={a_count_only} api={:?} | ledger_b total={total_b} bad={bad_b} sem={b_semantic} \
         co={b_count_only} api={:?} shed={lane_shed}",
        edge_a.api_returns, edge_b.api_returns,
    );
    let history_subject = crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string();
    let mut ended = driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .cloned()
        .chain(driver.coordinator.registry().staged_gaps_for_test())
        .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
        .collect::<Vec<_>>();
    ended.sort_by_key(|gap| gap.caller);
    let mut feed_endings = driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .cloned()
        .chain(driver.coordinator.registry().staged_gaps_for_test())
        .filter(|gap| {
            gap.subject == history_subject && gap.reason == "joint_seal_bootstrap_mismatch_fallback"
        })
        .collect::<Vec<_>>();
    feed_endings.sort_by_key(|gap| gap.caller);
    for gap in driver.coordinator.registry().gaps().iter() {
        eprintln!(
            "JOINT_STOP {tag}: gap {:?} {:?} caller={:?}",
            gap.subject, gap.reason, gap.caller
        );
    }
    // Exit 0: the finish publishes, winds down and hands off with no
    // latch, no trip and no first error. The post-finish branch fell
    // back (q1's two installed feeds sealed across the stop, then
    // closed to S1Only at their Stopped takes; the link latch held).
    ensure!(
        driver.coordinator.registry().joint_feeds() == 0
            && driver.coordinator.registry().journal_linked(),
        "{tag}: the seal fell back after running linked (feeds={} journal_linked={})",
        driver.coordinator.registry().joint_feeds(),
        driver.coordinator.registry().journal_linked(),
    );
    ensure!(
        finish == "published",
        "{tag}: the seal-pending finish publishes (got {finish} after {finish_polls} polls)"
    );
    ensure!(
        wound == "joined",
        "{tag}: the published lane winds down (got {wound} after {wound_polls} polls)"
    );
    ensure!(taken, "{tag}: the wound-down lane hands off its session");
    ensure!(
        first_error.is_none(),
        "{tag}: no first error (got {first_error:?})"
    );
    ensure!(
        !latched,
        "{tag}: no latched disposition (got {latch_code:?})"
    );
    ensure!(
        finish_trip.is_none(),
        "{tag}: no finish no-progress trip (got {finish_trip:?})"
    );
    ensure!(
        audit_trip.is_none(),
        "{tag}: no audit no-progress trip (got {audit_trip:?})"
    );
    ensure!(
        begin == "polling",
        "{tag}: the finish begins polling (got {begin})"
    );
    // The final Stopped refusal: one seal take per installed feed
    // hits it (the stop latches every take: A's held call and B's
    // drained-but-revisited consumer). The holds above counted as
    // contention (at least one, budget-dependent); nothing else
    // fails a take.
    ensure!(
        stopped_takes == 2,
        "{tag}: one seal take per feed hits Stopped (got {stopped_takes}, total {total_takes})"
    );
    ensure!(
        current_takes >= 1,
        "{tag}: the hold pinned contention takes (got {current_takes}: {:?})",
        counts.take_failed,
    );
    ensure!(
        total_takes == stopped_takes + current_takes,
        "{tag}: no take failure besides the holds and the final Stopped \
         (got total {total_takes}: {:?})",
        counts.take_failed,
    );
    // The named stop-loss gap with its exact count: A's held call
    // lands with 1 call. B's drained consumer lost nothing, so N5
    // gives it no row (its fallback is still named by its feed
    // ending below). Pinned text, sorted by caller.
    let expected_reason_a =
        capture_ended_reason(crate::attach::BirthObservationRefusal::Stopped, 1);
    ensure!(
        expected_reason_a
            == "the capture ended before the seal could take its birth evidence \
                 (Stopped); fell back with counted loss (1 calls)",
        "{tag}: control: the reason renders the refusal and the count"
    );
    let expected = vec![crate::discovery::caller_registry::RegistryGap {
        caller: Some(caller_a),
        module: None,
        pid: None,
        subject: CAPTURE_ENDED_SUBJECT.to_string(),
        reason: expected_reason_a,
        budget: None,
        units: Some(1),
    }];
    let mut expected_sorted = expected;
    expected_sorted.sort_by_key(|gap| gap.caller);
    ensure!(
        ended == expected_sorted,
        "{tag}: capture-ended gap for the losing caller with its exact count (got {ended:?})"
    );
    // Both feeds name their endings: one fallback gap per caller,
    // pinned text, sorted by caller.
    let expected_endings: Vec<crate::discovery::caller_registry::RegistryGap> =
        [caller_a, caller_b]
            .iter()
            .map(|caller| crate::discovery::caller_registry::RegistryGap {
                caller: Some(*caller),
                module: None,
                pid: None,
                subject: history_subject.clone(),
                reason: "joint_seal_bootstrap_mismatch_fallback".to_string(),
                budget: None,
                units: None,
            })
            .collect();
    let mut expected_endings_sorted = expected_endings;
    expected_endings_sorted.sort_by_key(|gap| gap.caller);
    ensure!(
        feed_endings == expected_endings_sorted,
        "{tag}: fallback feed endings for both callers (got {feed_endings:?})"
    );
    // A capture-ended close never fences (no successor can follow an
    // ended capture) and never names its loss twice.
    let fenced = driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .cloned()
        .chain(driver.coordinator.registry().staged_gaps_for_test())
        .filter(|gap| {
            gap.subject == crate::semantics_objects::journal::joint_audit::FALLBACK_FENCED_SUBJECT
        })
        .collect::<Vec<_>>();
    ensure!(
        fenced.is_empty(),
        "{tag}: no fallback-fenced gap on a capture-ended close (got {fenced:?})"
    );
    // End-state equation: every entered call is attributed,
    // slot-refused, instance-refused, disclosed-shed, or named in
    // the capture-ended gap (A: 1, pinned above; B lost nothing and
    // gets no row). A silent drop breaks the equation.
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
    let api_a = edge_a.api_returns.unwrap_or(0);
    let api_b = edge_b.api_returns.unwrap_or(0);
    ensure!(
        api_a <= a_semantic,
        "{tag}: a never over-attributes: api {api_a} <= sem {a_semantic}"
    );
    ensure!(
        api_b <= b_semantic,
        "{tag}: b never over-attributes: api {api_b} <= sem {b_semantic}"
    );
    ensure!(
        slot_a <= a_count_only,
        "{tag}: a never over-refuses: slot {slot_a} <= count-only {a_count_only}"
    );
    ensure!(
        slot_b <= b_count_only,
        "{tag}: b never over-refuses: slot {slot_b} <= count-only {b_count_only}"
    );
    let entered = total_a + total_b;
    ensure!(
        entered == api_a + api_b + lane_shed + slot_a + slot_b + inst_a + inst_b + 1,
        "{tag}: every entered call is attributed, slot-refused, instance-refused, \
         disclosed-shed or capture-ended: entered {entered} (a {total_a} + b \
         {total_b}) vs api {} + shed {lane_shed} + slot {} + inst {} + ended 1",
        api_a + api_b,
        slot_a + slot_b,
        inst_a + inst_b,
    );
    // No semantic_unavailable: the lane never stops with loss, and no
    // abandon gap appears without an abandonment.
    let unavailable = driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .cloned()
        .chain(driver.coordinator.registry().staged_gaps_for_test())
        .filter(|gap| gap.reason.contains("semantic_unavailable"))
        .collect::<Vec<_>>();
    ensure!(
        unavailable.is_empty(),
        "{tag}: no semantic_unavailable (got {unavailable:?})"
    );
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
    ensure!(
        abandon_gap.is_none(),
        "{tag}: no abandon gap without abandonment (got {abandon_gap:?})"
    );
    eprintln!(
        "P11SCOPE_CELL_BRANCH={tag}:fallback:published:{finish_polls}:{wound_polls}:{}:{}",
        u8::from(taken),
        u8::from(minted),
    );
    eprintln!(
        "JOINT_STOP {tag}: h0={h0_stop} taken={taken} minted={minted} \
         stopped={stopped_takes} ended={ended:?}"
    );
    Ok(())
}
