
/// R1.6 cell 1: the first birth through a held q1 to q2 and stop. Process
/// A runs C_SignInit (returns at once) and enters a held C_Sign (its
/// return is genuinely absent until the harness releases the FIFO); the
/// held call is semantic on purpose, since a COUNT_ONLY slot can never
/// birth Joint. Process B completes its whole SoftHSM script meanwhile.
/// q1 publishes with A retained (no replay through the missing END, no
/// fabricated return); the release lands A's return in q2; q2 publishes
/// everything semantic exactly once (B's two count-only calls are
/// counted but refused from conversion by design, each refusal
/// disclosed); the lane stops finite with joined same-owner cleanup.
/// v0.5.0 runs the S1 branch below (`journal_linked() == false`, pinned
/// by `production_seal_is_not_journal_linked`); the Joint asserts stay
/// behind the flag for 0.6.0.
#[test]
#[ignore = "privileged: live Joint first birth through a held q1 to q2 and stop"]
fn privileged_joint_first_birth_q2_and_stop_lp64() -> Result<()> {
    let cell_started = Instant::now();
    let workload = JointWorkload::build()?;
    let release = workload.path("release");
    let fifo = std::ffi::CString::new(release.to_str().context("release path")?)?;
    // SAFETY: a valid NUL-terminated path.
    ensure!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } == 0, "mkfifo");
    let go = workload.path("go");
    let go_arg = go.to_str().context("go path")?.to_string();
    let held_arg = workload.held.to_str().context("held path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    // The lane attaches before A/B spawn: a Joint birth needs a
    // post-attach watched-mapping change, and pre-attach processes can
    // only ever be S1-only.
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "joint-r16-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "joint-r16-held.dr37.json",
    )?;
    let mut lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    let process_a = workload.spawn(
        "a",
        &[
            "a",
            "--cell",
            "A",
            "--module",
            &held_arg,
            "--go",
            &go_arg,
            "--release",
            release.to_str().context("release path")?,
            "--hold",
        ],
        &[],
    )?;
    let process_b = workload.spawn(
        "b",
        &[
            "b", "--cell", "B", "--module", &soft_arg, "--go", &go_arg, "--iters", "2", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process_a.pid(), process_b.pid()])?;
    mapping_diagnosis(
        &coordinator,
        "r16-mapped",
        &[("A", process_a.pid()), ("B", process_b.pid())],
    );
    first_birth_leader_gap_diagnosis(&coordinator, "r16-mapped");
    let revision_before = coordinator.registry().published_revision();
    std::fs::write(&go, b"")?;
    process_a.wait_for("HELD ", Duration::from_secs(30))?;
    process_b.wait_for("DONE ", Duration::from_secs(60))?;
    ensure!(
        !process_a.has("RETURNED "),
        "A's held call returned before release"
    );
    let (b_by_fn, b_total, b_bad) = ledger_calls(&process_b.out)?;
    ensure!(
        b_bad == 0,
        "B's script never fails: {:?}",
        process_b.lines()
    );
    ensure!(b_total > 0, "B completed its script");

    // q1: B completed, A's return genuinely absent. The publication keeps
    // A retained without replaying anything through the missing END.
    //
    // The ring is system-wide: under ambient load one requested publish
    // can saturate on pre-fixture backlog (pending >= MAX_PENDING) and
    // publish ambient-only, leaving B's and A's SignInit calls for a
    // later window. A one-shot q1 would then baseline the idle window
    // before the fixture calls land, and the idle no-movement proof
    // would fail on correct spillover. Keep driving publishes until
    // every pre-release entered call is accounted (attributed, refused
    // or disclosed-shed) and both edges are minted, so the asserts
    // below read the drained publication. Pre-release entered is B's
    // whole ledger plus A's SignInit (the held Sign has no END until
    // the release; both A calls are semantic, pinned by the q2 split).
    // Bounded: a product that never accounts them fails here with its
    // name on it.
    let caller_a = caller_of(&coordinator, process_a.pid())?;
    let caller_b = caller_of(&coordinator, process_b.pid())?;
    let q1_accounted_by = Instant::now() + Duration::from_secs(60);
    let mut q1_polls = 0u64;
    let mut q1_drives = 0u64;
    loop {
        let engine_changed = q1_drives == 0;
        q1_polls += service_to_published(&mut lane, &mut coordinator, engine_changed, "r16-q1")?;
        q1_drives += 1;
        let edge_a_probe =
            joint_edge_snapshot(&coordinator, process_a.pid(), "live-joint-held.so").ok();
        let edge_b_probe = joint_edge_snapshot(&coordinator, process_b.pid(), "soft-copy.so").ok();
        let api_a_probe = edge_a_probe
            .as_ref()
            .and_then(|edge| edge.api_returns)
            .unwrap_or(0);
        let api_b_probe = edge_b_probe
            .as_ref()
            .and_then(|edge| edge.api_returns)
            .unwrap_or(0);
        let slot_probe = count_disclosed_gaps(
            &coordinator,
            "semantic input refused",
            "slot",
            Some(caller_a),
        ) + count_disclosed_gaps(
            &coordinator,
            "semantic input refused",
            "slot",
            Some(caller_b),
        );
        let inst_probe = coordinator.registry().instance_calls_refused(caller_a)
            + coordinator.registry().instance_calls_refused(caller_b);
        let shed_probe = lane.shed_calls_disclosed();
        let api_probe = api_a_probe + api_b_probe;
        eprintln!(
            "JOINT_R16 r16-q1-drive n={q1_drives} revision={} entered={} api={api_probe} \
             shed={shed_probe} slot={slot_probe} inst={inst_probe} \
             a_edge={} b_edge={}",
            coordinator.registry().published_revision(),
            b_total + 1,
            u8::from(edge_a_probe.is_some()),
            u8::from(edge_b_probe.is_some()),
        );
        // A shed call is accounted but mints no edge: the idle
        // fingerprint compares edge presence too, so the baseline needs
        // both edges minted (a late bind mints in the next publish,
        // requested or idle — waiting here keeps it out of the idle
        // window). A coverage-latched drain refuses named below (it
        // can never mint); anything else waits for the deadline.
        if b_total + 1 == api_probe + shed_probe + slot_probe + inst_probe
            && edge_a_probe.is_some()
            && edge_b_probe.is_some()
        {
            break;
        }
        // Early environmental refusal: a coverage-latched drain whose
        // calls shed edgeless can never mint (see the helper), so
        // refuse in milliseconds instead of the 60 s backstop.
        r16_q1_refuse_if_proven_stuck(
            &mut coordinator,
            &lane,
            process_a.pid(),
            process_b.pid(),
            q1_drives,
            b_total + 1,
            api_probe,
            shed_probe,
            slot_probe,
            inst_probe,
            edge_a_probe.is_some(),
            edge_b_probe.is_some(),
        )?;
        if Instant::now() >= q1_accounted_by {
            // Backstop: re-evaluate the refusal at the deadline (a
            // drain that latched on its last drive still refuses
            // named), else fail unaccounted with the stuck dump.
            r16_q1_refuse_if_proven_stuck(
                &mut coordinator,
                &lane,
                process_a.pid(),
                process_b.pid(),
                q1_drives,
                b_total + 1,
                api_probe,
                shed_probe,
                slot_probe,
                inst_probe,
                edge_a_probe.is_some(),
                edge_b_probe.is_some(),
            )?;
            r16_q1_dump_stuck(&mut coordinator, &lane, process_a.pid(), process_b.pid())?;
            bail!(
                "r16-q1: calls still unaccounted after {q1_drives} pre-release publishes: entered {} \
                 vs api {api_probe} + shed {shed_probe} + slot {slot_probe} + inst {inst_probe} \
                 a_edge={} b_edge={}",
                b_total + 1,
                u8::from(edge_a_probe.is_some()),
                u8::from(edge_b_probe.is_some()),
            );
        }
    }
    // Before the revision is noted: settling publishes.
    settle_rows(&mut coordinator);
    // Healthy-baseline coverage state: one line per run, shared with
    // the stuck dump so a refusal names the mechanism it proved.
    joint_coverage_line(&lane, "r16-q1");
    s1_feed_check(
        &coordinator,
        "r16-q1",
        &[("A", process_a.pid(), false), ("B", process_b.pid(), true)],
    )?;
    first_birth_leader_gap_diagnosis(&coordinator, "r16-q1");
    let q1_end_ns = monotonic_ns();
    let edge_a_q1 = joint_edge_snapshot(&coordinator, process_a.pid(), "live-joint-held.so");
    let edge_b_q1 = joint_edge_snapshot(&coordinator, process_b.pid(), "soft-copy.so");
    let reduced_q1: u64 = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| record.feed.reduced())
        .sum();
    ensure!(
        reduced_q1 == 0,
        "r16-q1: no replay through the missing END(A): reduced {reduced_q1}"
    );
    if let Ok(edge) = &edge_a_q1 {
        // A's SignInit return may route at q1, but the held Sign return
        // is genuinely absent: anything below 2 proves no fabrication.
        ensure!(
            edge.api_returns.is_none_or(|count| count <= 1),
            "r16-q1: A's held return is genuinely absent while held: {:?}",
            edge.api_returns
        );
    }
    // Without A's END, further service adds no CALL facts: no replay, no
    // edge movement, no new gaps, no H3 pending. The ring is system-wide,
    // so ambient non-call (FORK/task-newtask) lifecycle records may land
    // mid-window; a demandless service legally collects and publishes
    // them, one H3 take per publish. The revision may advance on ambient
    // lifecycle only; call content must not move.
    let revision_q1 = coordinator.registry().published_revision();
    let h3_q1 = coordinator.reference_h3_audit_state();
    let edges_q1 = joint_edges_fingerprint(&coordinator);
    let gaps_q1 = joint_gaps_fingerprint(&mut coordinator);
    let feeds_q1 = coordinator.registry().joint_feeds();
    let receipts_q1 = coordinator
        .registry()
        .pending_joint_receipts_for_test()
        .len();
    let mut idle_publishes = 0u64;
    for idle in 0..3 {
        // Drive line before the budget starts (see service_to_published):
        // logging latency must not consume the service slice.
        joint_drive_line(&lane, &coordinator, "r16-q1", &format!("idle{idle}"));
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let progress = lane
            .service_joint(
                &mut coordinator,
                crate::inventory_semantics::JointServiceMode::Running,
                &mut budget,
            )
            .map_err(|reason| {
                joint_drive_line(&lane, &coordinator, "r16-q1", "idle-FAILED");
                anyhow::anyhow!("r16-q1: idle service refused: {reason}")
            })?;
        if progress == crate::inventory_semantics::JointServiceProgress::Published {
            idle_publishes += 1;
        }
    }
    first_birth_leader_gap_diagnosis(&coordinator, "r16-idle");
    let revision_idle = coordinator.registry().published_revision();
    let h3_idle = coordinator.reference_h3_audit_state();
    let rev_advance = revision_idle.saturating_sub(revision_q1);
    ensure!(
        rev_advance == idle_publishes,
        "r16-q1: each idle revision comes from exactly one idle publish: \
         {revision_q1}->{revision_idle} with {idle_publishes} publishes"
    );
    ensure!(
        h3_idle.0.saturating_sub(h3_q1.0) == idle_publishes as usize,
        "r16-q1: one H3 take per idle publish: takes {}->{} with {idle_publishes} publishes",
        h3_q1.0,
        h3_idle.0,
    );
    ensure!(
        h3_idle.1 == h3_q1.1,
        "r16-q1: idle service opens no H3 pending"
    );
    ensure!(
        joint_edges_fingerprint(&coordinator) == edges_q1,
        "r16-q1: idle service moves no edge call facts: {:?} vs {:?}",
        joint_edges_fingerprint(&coordinator),
        edges_q1,
    );
    ensure!(
        joint_gaps_fingerprint(&mut coordinator) == gaps_q1,
        "r16-q1: idle service records no gaps: {:?} vs {:?}",
        joint_gaps_fingerprint(&mut coordinator),
        gaps_q1,
    );
    ensure!(
        coordinator.registry().joint_feeds() == feeds_q1
            && coordinator
                .registry()
                .pending_joint_receipts_for_test()
                .len()
                == receipts_q1,
        "r16-q1: idle service mints no feeds or receipts"
    );
    let reduced_idle: u64 = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| record.feed.reduced())
        .sum();
    ensure!(reduced_idle == 0, "r16-q1: idle service replays nothing");
    eprintln!(
        "JOINT_R16 r16-q1-idle revisions={revision_q1}->{revision_idle} \
         takes={}->{} publishes={idle_publishes} edges={} gaps={}",
        h3_q1.0,
        h3_idle.0,
        edges_q1.len(),
        gaps_q1.len(),
    );
    eprintln!(
        "JOINT_R16 r16-q1 polls={q1_polls} drives={q1_drives} \
         revision={revision_before}->{revision_q1} reduced={reduced_q1} b_edge={} a_edge={}",
        edge_b_q1.is_ok(),
        edge_a_q1.is_ok(),
    );
    eprintln!(
        "JOINT_R16 r16-q1-bcount b_api={:?} slot_refusals={}",
        edge_b_q1.as_ref().ok().and_then(|edge| edge.api_returns),
        caller_of(&coordinator, process_b.pid())
            .ok()
            .map_or(0, |caller| count_disclosed_gaps(
                &coordinator,
                "semantic input refused",
                "slot",
                Some(caller),
            )),
    );
    ensure_joint_birth_marker_wired(&coordinator, "r16-q1")?;

    // Release A's return into q2.
    std::fs::OpenOptions::new().write(true).open(&release)?;
    process_a.wait_for("RETURNED ", Duration::from_secs(30))?;
    let t_enter = ledger_stamp(&process_a.out, "HELD ")?;
    let t_exit = ledger_stamp(&process_a.out, "RETURNED ")?;
    ensure!(
        t_enter < q1_end_ns && q1_end_ns < t_exit,
        "the hold genuinely spans q1: enter {t_enter} q1-end {q1_end_ns} exit {t_exit}"
    );
    let (a_by_fn, a_total, a_bad) = ledger_calls(&process_a.out)?;
    ensure!(
        a_bad == 0 && a_total == 2,
        "A made exactly SignInit plus its held Sign"
    );

    // q2: A's genuine END lands; everything semantic completes exactly
    // once. The ledgers' count-only calls (C_Initialize, C_GetSlotList)
    // are counted but refused from semantic conversion by design, each
    // refusal disclosed; `api_returns`/`reduced` cover the semantic
    // side only, never the raw entered total.
    //
    // A demandless idle collection still in flight at the release binds
    // q2's demand and publishes first, without A's END: its collection
    // began pre-release, and service_to_published returns at that first
    // publish. Keep driving publishes until every entered call is
    // accounted (attributed, refused or disclosed-shed), so the asserts
    // below read the post-release publication. Bounded: a product that
    // never accounts the END fails here with its name on it.
    // (caller_a/b hoisted above the q1 loop; joint publishes do not move
    // adapter ids.)
    let q2_accounted_by = Instant::now() + Duration::from_secs(60);
    let mut q2_polls = 0u64;
    let mut q2_drives = 0u64;
    loop {
        q2_polls += service_to_published(&mut lane, &mut coordinator, false, "r16-q2")?;
        q2_drives += 1;
        let api_a_probe = joint_edge_snapshot(&coordinator, process_a.pid(), "live-joint-held.so")
            .ok()
            .and_then(|edge| edge.api_returns)
            .unwrap_or(0);
        let api_b_probe = joint_edge_snapshot(&coordinator, process_b.pid(), "soft-copy.so")
            .ok()
            .and_then(|edge| edge.api_returns)
            .unwrap_or(0);
        let slot_probe = count_disclosed_gaps(
            &coordinator,
            "semantic input refused",
            "slot",
            Some(caller_a),
        ) + count_disclosed_gaps(
            &coordinator,
            "semantic input refused",
            "slot",
            Some(caller_b),
        );
        let inst_probe = coordinator.registry().instance_calls_refused(caller_a)
            + coordinator.registry().instance_calls_refused(caller_b);
        let shed_probe = lane.shed_calls_disclosed();
        let api_probe = api_a_probe + api_b_probe;
        eprintln!(
            "JOINT_R16 r16-q2-drive n={q2_drives} revision={} entered={} api={api_probe} \
             shed={shed_probe} slot={slot_probe} inst={inst_probe}",
            coordinator.registry().published_revision(),
            a_total + b_total,
        );
        if a_total + b_total == api_probe + shed_probe + slot_probe + inst_probe {
            break;
        }
        ensure!(
            Instant::now() < q2_accounted_by,
            "r16-q2: calls still unaccounted after {q2_drives} post-release publishes: entered {} \
             vs api {api_probe} + shed {shed_probe} + slot {slot_probe} + inst {inst_probe}",
            a_total + b_total,
        );
    }
    settle_rows(&mut coordinator);
    // Skipped kernel hooks can cost the calls that then still waited for a
    // scan: they are shed, by design, and the exact statements below need
    // every call routed. Only when calls were shed after a skip does the cell
    // state the bounds and the disclosure alone.
    let skipped: u64 = lane
        .instance_hook_misses_for_test()
        .into_iter()
        .flatten()
        .map(|(_, misses)| misses)
        .sum();
    let shed = lane.shed_calls_disclosed();
    if skipped > 0 && shed > 0 {
        for (pid, module, by_fn, completions) in [
            (process_a.pid(), "live-joint-held.so", &a_by_fn, 1),
            (process_b.pid(), "soft-copy.so", &b_by_fn, 4),
        ] {
            let Ok(edge) = joint_edge_snapshot(&coordinator, pid, module) else {
                continue;
            };
            let (semantic, _) = ledger_semantic_split(by_fn);
            let api = edge.api_returns.unwrap_or(0);
            let (started, completed) = (edge.started.unwrap_or(0), edge.completed.unwrap_or(0));
            ensure!(
                api <= semantic && edge.reduced <= semantic,
                "r16-q2: {module} counts no call twice: api {api} reduced {} of {semantic}",
                edge.reduced
            );
            ensure!(
                completed <= started && started <= completions,
                "r16-q2: {module} invents no operation: {started}/{completed}"
            );
        }
        ensure!(
            coordinator
                .registry()
                .settled_gaps_for_test()
                .iter()
                .any(|gap| gap.subject.starts_with("semantic calls unrouted")),
            "r16-q2: the {shed} shed calls are named"
        );
        let mut driver = joint_finish_driver(&mut coordinator, lane);
        let _completion = finish_stop_take_mint(&mut driver, "r16-stop")?;
        drop(driver);
        eprintln!(
            "JOINT_R16 r16-q2 cut short: {skipped} skipped kernel hooks, {shed} of {} calls \
             shed; exact attribution not checked",
            a_total + b_total
        );
        return Ok(());
    }
    s1_feed_check(
        &coordinator,
        "r16-q2",
        &[("A", process_a.pid(), true), ("B", process_b.pid(), true)],
    )?;
    first_birth_leader_gap_diagnosis(&coordinator, "r16-q2");
    let (a_semantic, a_count_only) = ledger_semantic_split(&a_by_fn);
    let (b_semantic, b_count_only) = ledger_semantic_split(&b_by_fn);
    let edge_a = joint_edge_snapshot(&coordinator, process_a.pid(), "live-joint-held.so")?;
    let edge_b = joint_edge_snapshot(&coordinator, process_b.pid(), "soft-copy.so")?;
    let diagnose = |ok: bool, pid: u32, module: &str, by_fn: &BTreeMap<String, u64>| {
        if !ok {
            for line in exactness_diagnosis(&coordinator, pid, module, by_fn) {
                eprintln!("JOINT_R16 r16-q2-diag {line}");
            }
        }
    };
    diagnose(
        edge_a.api_returns == Some(a_semantic),
        process_a.pid(),
        "live-joint-held.so",
        &a_by_fn,
    );
    diagnose(
        edge_b.api_returns == Some(b_semantic),
        process_b.pid(),
        "soft-copy.so",
        &b_by_fn,
    );
    let api_a = edge_a.api_returns.unwrap_or(0);
    let api_b = edge_b.api_returns.unwrap_or(0);
    let slot_a = count_disclosed_gaps(
        &coordinator,
        "semantic input refused",
        "slot",
        Some(caller_a),
    );
    let slot_b = count_disclosed_gaps(
        &coordinator,
        "semantic input refused",
        "slot",
        Some(caller_b),
    );
    let inst_a = coordinator.registry().instance_calls_refused(caller_a);
    let inst_b = coordinator.registry().instance_calls_refused(caller_b);
    assert_semantic_reconciled(
        &coordinator,
        lane.shed_calls_disclosed(),
        "r16-q2",
        &[
            (
                "A",
                a_semantic,
                a_count_only,
                a_total,
                api_a,
                slot_a,
                inst_a,
            ),
            (
                "B",
                b_semantic,
                b_count_only,
                b_total,
                api_b,
                slot_b,
                inst_b,
            ),
        ],
    )?;
    // Both owners are fully attributed (the equation above), so their
    // operations are exact.
    ensure!(
        edge_a.started == Some(1) && edge_a.completed == Some(1),
        "A's sign operation completes exactly: {:?}/{:?}",
        edge_a.started,
        edge_a.completed
    );
    // B's script starts 2 digests + 1 sign + 1 direct keygen (unit-pinned
    // 1/1 each); session/query calls start nothing.
    ensure!(
        edge_b.started == Some(4) && edge_b.completed == Some(4),
        "B's completions are exact: {:?}/{:?}",
        edge_b.started,
        edge_b.completed
    );
    let receipts = coordinator.registry().pending_joint_receipts_for_test();
    let aggregates = coordinator.registry().keyuse_for_test().aggregates();
    let revision = coordinator.registry().published_revision();
    let observations = coordinator.registry().joint_observations(revision);
    // v0.5.0 seals every production attachment without a journal
    // producer (OD33/R-50): the S1 branch below runs, and the Joint
    // asserts stay for the 0.6.0 linked world. The branch selector is
    // trusted: a linked latch with zero installs is the unattributed
    // test default (total shed), not a linked world.
    match joint_branch(&coordinator) {
        JointBranch::Linked => {
            diagnose(
                edge_a.reduced == a_semantic,
                process_a.pid(),
                "live-joint-held.so",
                &a_by_fn,
            );
            ensure!(
                edge_a.reduced == a_semantic,
                "A reduces exactly once: {} vs {a_semantic}",
                edge_a.reduced
            );
            diagnose(
                edge_b.reduced == b_semantic,
                process_b.pid(),
                "soft-copy.so",
                &b_by_fn,
            );
            ensure!(
                edge_b.reduced == b_semantic,
                "B reduces exactly once: {} vs {b_semantic}",
                edge_b.reduced
            );
            ensure!(edge_a.joint && edge_b.joint, "both feeds are Joint");
            ensure!(
                receipts.len() >= 2,
                "nonzero observed Joint receipts: {}",
                receipts.len()
            );
            ensure!(
                coordinator.registry().joint_feeds() >= 2,
                "both owners hold Joint feeds"
            );
            ensure!(!aggregates.is_empty(), "nonzero observed key receipts");
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Populated,
                "the guarded H9 section populates: {:?} ({})",
                observations.status,
                observations.reason
            );
            ensure!(
                !observations.key_operations.is_empty(),
                "the populated section carries key-operation rows"
            );
            ensure!(
                observations.revision == revision,
                "the section tags the published revision"
            );
        }
        JointBranch::S1 => {
            ensure!(
                !edge_a.joint && !edge_b.joint,
                "both feeds stay S1-only without a journal producer"
            );
            ensure!(
                edge_a.mechanisms == vec![(A_SIGN_MECHANISM, a_semantic, 0)],
                "A's S1 edge carries its mechanism: {:?} vs [(0x251, {a_semantic}, 0)]",
                edge_a.mechanisms
            );
            assert_s1_joint_absence(&coordinator, "r16-q2", &observations)?;
        }
        JointBranch::Unattributed => {
            // Total shed: no installs, no receipts, nothing populated.
            // The latch never ran, so the linked read is the test
            // default, not a world to assert Joint content in.
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16-q2: unattributed installs no Joint feed"
            );
            ensure!(
                receipts.is_empty(),
                "r16-q2: unattributed receipts are empty"
            );
            eprintln!(
                "JOINT_R16 r16-q2-unattributed status={:?} reason={} key_rows={}",
                observations.status,
                observations.reason,
                observations.key_operations.len()
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Unavailable
                    && observations.reason == "bootstrap_unavailable",
                "r16-q2: unattributed is exactly bootstrap-unavailable: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
    }
    // The quiet twins excuse exactly the disclosed populations: slot
    // floors drop to zero (count-only calls shed unrouted when their
    // owner binds late; the equation above pins the totals), timing
    // admission/receipt refusals are tolerated, and the observed
    // unrouted triples are excused (their counts live in the
    // equation, not here).
    let base = vec![
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_a),
            min: 0,
            max: Some(a_count_only),
        },
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_b),
            min: 0,
            max: Some(b_count_only),
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_a),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_b),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: None,
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_a),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_b),
            min: 0,
            max: None,
        },
    ];
    // The fused gate (I14): one spec for the normal gate and the
    // adverse tail below, so the member list and the base have one
    // source, not literals that can rot apart.
    use crate::discovery::sweep_attribution::AttributionLoss;
    let member_a = controlled_member(&coordinator, process_a.pid())?;
    let member_b = controlled_member(&coordinator, process_b.pid())?;
    let spec = joint_quiet_gate::QuietGateSpec {
        tag: "r16-q2",
        base,
        members: vec![member_a, member_b],
        declared: Vec::new(),
        stopped: Vec::new(),
        shed: Vec::new(),
    };
    let key_aggs = aggregates.len();
    let passed = joint_quiet_gate::assert(&mut coordinator, &spec)?;
    eprintln!(
        "JOINT_R16 r16-q2 polls={q2_polls} drives={q2_drives} revision={revision} feeds={} receipts={} key_aggs={} \
         key_rows={} a_api={:?} b_api={:?}",
        coordinator.registry().joint_feeds(),
        receipts.len(),
        key_aggs,
        observations.key_operations.len(),
        edge_a.api_returns,
        edge_b.api_returns,
    );

    // Finite stop with joined same-owner cleanup (the stop helper
    // checks the genuine mint names the wound-down domain).
    let mut driver = joint_finish_driver(&mut coordinator, lane);
    let _completion = finish_stop_take_mint(&mut driver, "r16-stop")?;
    drop(driver);
    // J8 adverse tail: the same spec, a planted member refusal,
    // and the token the gate returned. Runs after the stop checks,
    // so only this site's wiring can fail it.
    joint_quiet_gate::adverse_tail(
        &mut coordinator,
        &spec,
        passed,
        caller_a,
        AttributionLoss::ExecChanged,
    )?;
    eprintln!("adverse tail r16-q2 ok");
    drop(process_a);
    drop(process_b);
    eprintln!(
        "JOINT_R16 r16-stop elapsed_s={} q1_polls={q1_polls} q2_polls={q2_polls}",
        cell_started.elapsed().as_secs(),
    );
    ensure!(
        cell_started.elapsed() < Duration::from_secs(300),
        "the cell stops finite"
    );
    Ok(())
}

/// Tests-only viewed frame for a live promotion request: the scripted
/// frame's presentation with the viewed capture and pair replaced by the
/// live ones. `Promoter::request` verifies the viewed capture and the
/// exact pair against the immutable frame, so a request about a live
/// caller needs a frame that names it; queueing the raw scripted frame
/// (capture 11, pair c3/m5) refuses `ForeignCapture`/`PairNotInView`.
/// The row layout is unchanged (one edge); the render cache resets to
/// the scripted default.
fn promotion_view_for_live_pair_for_test(
    capture: crate::inventory_promotion::CaptureId,
    caller: crate::discovery::caller_registry::CallerId,
    provider: crate::discovery::caller_registry::ModuleId,
) -> std::sync::Arc<crate::inventory_promotion::PromotionView> {
    let scripted = crate::inventory_promotion::lifecycle::scripted_promotion_view_for_test();
    let mut presentation = (**scripted.presentation()).clone();
    let edge = presentation
        .edges
        .first_mut()
        .expect("the scripted frame carries one edge");
    edge.caller = caller;
    edge.module = provider;
    presentation.render_index = Default::default();
    std::sync::Arc::new(crate::inventory_promotion::PromotionView::new(
        capture,
        crate::inventory_promotion::ViewRevision::new(3),
        std::sync::Arc::new(presentation),
    ))
}

/// The rebound live-pair frame queues through the promoter's
/// exact-pair verification, while the raw scripted frame still refuses
/// outside its own capture and pair (the defense the privileged cell
/// used to trip with `ForeignCapture`).
#[test]
fn live_pair_promotion_view_queues_through_verification() -> Result<()> {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    use crate::inventory_promotion::{
        CaptureId, Promoter, PromotionRequestError, lifecycle::scripted_promotion_view_for_test,
    };

    let mut promoter = Promoter::new();
    assert!(promoter.enable(CaptureId::new(41)));
    let view =
        promotion_view_for_live_pair_for_test(CaptureId::new(41), CallerId(254), ModuleId(1));
    promoter
        .request(std::sync::Arc::clone(&view), CallerId(254), ModuleId(1))
        .expect("the rebound frame queues");
    assert!(promoter.take_request().is_some());

    let mut foreign = Promoter::new();
    assert!(foreign.enable(CaptureId::new(41)));
    assert_eq!(
        foreign.request(
            scripted_promotion_view_for_test(),
            CallerId(254),
            ModuleId(1)
        ),
        Err(PromotionRequestError::ForeignCapture)
    );
    let mut unpaired = Promoter::new();
    assert!(unpaired.enable(CaptureId::new(11)));
    assert_eq!(
        unpaired.request(
            scripted_promotion_view_for_test(),
            CallerId(254),
            ModuleId(1)
        ),
        Err(PromotionRequestError::PairNotInView)
    );
    Ok(())
}
