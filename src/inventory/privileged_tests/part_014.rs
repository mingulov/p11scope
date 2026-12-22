
/// R1.6 cell 2: absence and S1Only siblings beside an exec. E execs
/// under native coverage and its successor incarnation is admitted (with
/// its mapped edge) before the semantic lane attaches; then E-post births
/// Joint; C maps only the SoftHSM copy (its unmapped held provider is
/// absence-proven, never a false positive); H holds a semantic call on
/// the held provider so that module genuinely exists in the run; S enters
/// its held call before attach (entries genuinely shed) and returns it
/// late, but the entry-less return is dropped in-kernel before any event,
/// so S stays mapped-but-silent with its admission refusal disclosed:
/// never bound, never an edge, never Joint. Three transactions, one
/// revision each, then a finite stop with joined same-owner cleanup.
/// v0.5.0 runs the S1 branches below (`journal_linked() == false`,
/// pinned by `production_seal_is_not_journal_linked`); the Joint asserts
/// stay behind the flag for 0.6.0.
#[test]
#[ignore = "privileged: live Joint absence and S1Only siblings beside an exec"]
fn privileged_joint_absence_and_s1only_siblings_lp64() -> Result<()> {
    let cell_started = Instant::now();
    let workload = JointWorkload::build()?;
    let release_h = workload.path("release-h");
    let release_s = workload.path("release-s");
    for release in [&release_h, &release_s] {
        let fifo = std::ffi::CString::new(release.to_str().context("release path")?)?;
        // SAFETY: a valid NUL-terminated path.
        ensure!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } == 0, "mkfifo");
    }
    // S spawns before attach (its entries are genuinely pre-attach)
    // and stays S1-only. E's gen 0 spawns before attach too, but E-post
    // is born after attach by the covered exec, and C/H spawn after the
    // lane attaches, so all three are Joint-birth eligible. E's own
    // go/trig gates open under the native exec drive; C's, H's and
    // E-post's gates open after.
    let go = workload.path("go");
    let go_arg = go.to_str().context("go path")?.to_string();
    let go_e = workload.path("go-e");
    let go_e_arg = go_e.to_str().context("go-e path")?.to_string();
    let trig_e = workload.path("trig-e");
    let trig_e_arg = trig_e.to_str().context("trig-e path")?.to_string();
    let exec_e = workload.path("exec-e");
    let exec_e_arg = exec_e.to_str().context("exec-e path")?.to_string();
    let go_s = workload.path("go-s");
    let go_s_arg = go_s.to_str().context("go-s path")?.to_string();
    let late_e = workload.path("late-e");
    let late_e_arg = late_e.to_str().context("late-e path")?.to_string();
    let held_arg = workload.held.to_str().context("held path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    let process_e = workload.spawn(
        "e",
        &[
            "exec",
            "--cell",
            "E",
            "--module",
            &soft_arg,
            "--go",
            &go_e_arg,
            "--trig",
            &trig_e_arg,
            "--execgate",
            &exec_e_arg,
            "--late",
            &late_e_arg,
            "--iters",
            "1",
            "--hold",
        ],
        &[],
    )?;
    let process_s = workload.spawn(
        "s",
        &[
            "a",
            "--cell",
            "S",
            "--module",
            &held_arg,
            "--go",
            &go_s_arg,
            "--release",
            release_s.to_str().context("release-s path")?,
            "--hold",
        ],
        &[],
    )?;
    // S enters its held call before attach; the HELD line plus the
    // post-hoc stamp check prove both entries predate the lane.
    std::fs::write(&go_s, b"")?;
    process_s.wait_for("HELD ", Duration::from_secs(30))?;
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
    let attach_ns = monotonic_ns();
    // C and H spawn after the lane attaches, so their mappings and
    // calls are Joint-birth eligible. E-post is born after attach by
    // the covered exec below.
    let process_c = workload.spawn(
        "c",
        &[
            "absent", "--cell", "C", "--module", &soft_arg, "--go", &go_arg, "--hold",
        ],
        &[],
    )?;
    let process_h = workload.spawn(
        "h",
        &[
            "a",
            "--cell",
            "H",
            "--module",
            &held_arg,
            "--go",
            &go_arg,
            "--release",
            release_h.to_str().context("release-h path")?,
            "--hold",
        ],
        &[],
    )?;
    // Release C/H (`go`) and E-post's late gate (`late_e`) before the
    // spanning drive: the fixture's gate wait times out after 30 s
    // (live-joint.c `wait_for_file`: 3000 x 10 ms, then it exits), and
    // the 16-pass drive runs past that on a loaded host (47 s with 459
    // processes on the dev host, where C/H died waiting and C was
    // unmapped at the check). Neither gate depends on the drive's
    // phase: the lane is already attached, so C/H/E-post still run
    // under it, and q1 is the first semantic service either way. E's
    // exec gates (go_e/exec/trig) stay pass-gated: the mint needs gen
    // 0's bound image, the EXEC record and gen 1's row in that order.
    std::fs::write(&go, b"")?;
    std::fs::write(&late_e, b"")?;
    // One native drive spans mapping and the exec: run_classic gates the
    // coordinator when the drive ends, so a second drive's passes would
    // refuse while its counter never advances. The binder mints the
    // successor only when a single domain sees gen 0's bound image, the
    // EXEC record and gen 1's later-image row, in that order: rows first
    // read after the EXEC record drains refuse against the pre-exec
    // incarnation, so gen 0's probe must be read and settled before the
    // exec. go_e opens once pass 1 has admitted E; the exec gate opens
    // at pass 8, several passes after gen 0's rows bind; trig_e opens
    // once gen 1 readies (its probe proves the later image). Passes take
    // seconds next to the fixture's milliseconds, so the schedule has
    // wide margins; the post-drive ensures check the mapping, the mint
    // and the successor's mapped edge.
    let e_out = process_e.out.clone();
    let mut go_written = false;
    let mut exec_written = false;
    let mut trig_written = false;
    drive_native_passes_until(&mut coordinator, &mut |passes| {
        if !go_written && passes >= 2 {
            std::fs::write(&go_e, b"")?;
            go_written = true;
        }
        if !exec_written && passes >= 8 {
            std::fs::write(&exec_e, b"")?;
            exec_written = true;
        }
        let text = std::fs::read_to_string(&e_out).unwrap_or_default();
        let readys = text
            .lines()
            .filter(|line| line.starts_with("READY "))
            .count();
        if !trig_written && readys >= 2 {
            std::fs::write(&trig_e, b"")?;
            trig_written = true;
        }
        let exec = text.lines().any(|line| line.starts_with("EXEC "));
        let gen0 = text.lines().any(|line| line.starts_with("GEN0DONE "));
        let trig_done = text.lines().any(|line| line.starts_with("TRIGDONE "));
        eprintln!(
            "JOINT_R16 r16b-exec pass={passes} readys={readys} exec={} gen0={} trig={} trigdone={} xgate={}",
            u8::from(exec),
            u8::from(gen0),
            u8::from(trig_written),
            u8::from(trig_done),
            u8::from(exec_written),
        );
        Ok(passes >= 16)
    })?;
    mapping_diagnosis(
        &coordinator,
        "r16b-drive",
        &[
            ("E", process_e.pid()),
            ("C", process_c.pid()),
            ("S", process_s.pid()),
            ("H", process_h.pid()),
        ],
    );
    for (name, pid) in [
        ("E", process_e.pid()),
        ("C", process_c.pid()),
        ("S", process_s.pid()),
        ("H", process_h.pid()),
    ] {
        ensure!(
            has_mapped_edge(&coordinator, pid),
            "the {name} sibling maps in the spanning drive"
        );
    }
    let caller_s = caller_of(&coordinator, process_s.pid())?;
    let exec_records: Vec<_> = coordinator
        .adapter()
        .records()
        .filter(|record| record.pid == process_e.pid())
        .collect();
    eprintln!(
        "JOINT_R16 r16b-exec admitted records={} live={:?} mapped={}",
        exec_records.len(),
        coordinator
            .adapter()
            .live_id(process_e.pid())
            .map(|id| id.0),
        u8::from(has_mapped_edge(&coordinator, process_e.pid())),
    );
    for record in &exec_records {
        eprintln!(
            "JOINT_R16 r16b-exec record id={:?} incarnation={} lifecycle={:?} retired={}",
            record.id, record.incarnation, record.lifecycle, record.retired
        );
    }
    ensure!(
        exec_records.len() >= 2,
        "the exec minted a new incarnation: {} records",
        exec_records.len()
    );
    ensure!(
        has_mapped_edge(&coordinator, process_e.pid()),
        "the exec successor maps in the spanning drive"
    );

    // E-post, C and H run under the attached lane (`go` and `late_e`
    // opened before the drive, so the fixture's 30 s gate wait cannot
    // expire mid-drive). Both probes ran after attach too: gen 0's
    // sheds (its image is retired at conversion) while gen 1's stages,
    // so the ledger counts the b script plus the gen 1 probe.
    process_e.wait_for("DONE ", Duration::from_secs(60))?;
    process_c.wait_for("DONE ", Duration::from_secs(60))?;
    process_h.wait_for("HELD ", Duration::from_secs(30))?;
    ensure!(
        !process_h.has("RETURNED "),
        "H's held call returned before release"
    );
    let (e_by_fn, e_total, e_bad) = ledger_calls(&process_e.out)?;
    let (c_by_fn, c_total, c_bad) = ledger_calls(&process_c.out)?;
    ensure!(e_bad == 0 && c_bad == 0, "E and C never fail");
    ensure!(e_total > 0 && c_total == 3, "E and C ran their scripts");

    // q1: E-post and C completed, H held, S held pre-attach (its
    // entries shed, contributing nothing). Nothing replays through the
    // missing END(H), not even H's own completed SignInit: the frame
    // gates replay as a whole. S is neither bound nor registered: its
    // entries predate attach and it fired no post-attach probe event,
    // so the kernel minted no task cookie for it; the H0 scan refuses
    // and the refresh mints no receipt. Fail-closed absence, disclosed
    // below — not an upgrade to come.
    let q1_polls = service_to_published(&mut lane, &mut coordinator, true, "r16b-q1")?;
    // Print-only at q1: the frame gates replay as a whole while H is
    // held, so edge presence for E/C at q1 is unpinned.
    s1_feed_check(
        &coordinator,
        "r16b-q1",
        &[
            ("E", process_e.pid(), false),
            ("C", process_c.pid(), false),
            ("H", process_h.pid(), false),
            ("S", process_s.pid(), false),
        ],
    )?;
    let q1_end_ns = monotonic_ns();
    let reduced_q1: u64 = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| record.feed.reduced())
        .sum();
    ensure!(reduced_q1 == 0, "r16b-q1: nothing replays while H is held");
    ensure!(
        coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.caller != caller_s),
        "r16b-q1: the pre-attach sibling registers nothing without observed calls"
    );
    ensure!(
        coordinator.semantic_bindings().get(caller_s).is_none(),
        "r16b-q1: the pre-attach sibling stays unbound without a kernel cookie"
    );
    ensure!(
        count_disclosed_gaps(
            &coordinator,
            "semantic admission deferred",
            "semantic_unavailable:no_receipt",
            Some(caller_s),
        ) >= 1,
        "r16b-q1: the pre-attach sibling's admission refusal is disclosed"
    );
    let feeds_q1 = coordinator.registry().joint_feeds();
    let receipts_q1 = coordinator
        .registry()
        .pending_joint_receipts_for_test()
        .len();
    eprintln!(
        "JOINT_R16 r16b-q1 polls={q1_polls} feeds={feeds_q1} receipts={receipts_q1} \
         s_bound={} s_refusals={} census={:?}",
        u8::from(coordinator.semantic_bindings().get(caller_s).is_some()),
        count_disclosed_gaps(
            &coordinator,
            "semantic admission deferred",
            "semantic_unavailable:no_receipt",
            Some(caller_s),
        ),
        joint_edge_census(&coordinator),
    );
    ensure_joint_birth_marker_wired(&coordinator, "r16b-q1")?;

    // Release H into q2; S stays held on its own FIFO.
    std::fs::OpenOptions::new().write(true).open(&release_h)?;
    process_h.wait_for("RETURNED ", Duration::from_secs(30))?;
    // DONE lands after the CALLS flush, so the ledger read below sees
    // H's whole pair.
    process_h.wait_for("DONE ", Duration::from_secs(30))?;
    // Capture the EVENTS producer once right after DONE: no fixture CALL
    // can enter the system-wide ring after this watermark, so a consumer
    // that reaches it has consumed every pre-DONE record, all fixture
    // calls included. Ambient FORKs keep arriving, which is exactly why
    // the drain below anchors on this fixed watermark instead of
    // `producer == consumer` read after publication (that never settles
    // under steady churn).
    let target_producer = lane
        .events_drain_producer_for_test()
        .context("r16b-q2: the live EVENTS drain exposes no producer watermark")?;
    let h_enter = ledger_stamp(&process_h.out, "HELD ")?;
    let h_exit = ledger_stamp(&process_h.out, "RETURNED ")?;
    ensure!(
        h_enter < q1_end_ns && q1_end_ns < h_exit,
        "H's hold genuinely spans q1"
    );
    let (h_by_fn, h_total, h_bad) = ledger_calls(&process_h.out)?;
    ensure!(
        h_bad == 0 && h_total == 2,
        "H made exactly SignInit plus its held Sign"
    );
    // Drain to the post-DONE producer watermark before reading the
    // checkpoint: each transaction delivers at most one H0 quantum, so
    // under a fork flood fixture calls buried behind ambient records
    // surface only after several transactions. Every record below the
    // watermark was committed before DONE (so every fixture call is
    // among them), and a logical consumer at or past the watermark has
    // consumed them into the same transaction's finalize. Records that
    // arrive after DONE are deliberately not chased: the system-wide
    // ring has no quiet point under steady ambient churn, and demanding
    // `producer == consumer` here failed every transaction even with an
    // empty fixture backlog. The bound (15 transactions cover a
    // ~15k-record backlog; the heaviest observed flood needed 8) fails
    // loudly, never passes partial. Quiet runs pay nothing: the first
    // transaction already reaches the watermark.
    let q2_polls = {
        let polls = std::cell::Cell::new(0u64);
        let txns = crate::events::drive_until_idle(15, || {
            let tag = if polls.get() == 0 {
                "r16b-q2"
            } else {
                "r16b-q2drain"
            };
            let taken = service_to_published(&mut lane, &mut coordinator, false, tag)?;
            polls.set(polls.get() + taken);
            Ok::<bool, anyhow::Error>(
                lane.events_drain_reached_for_test(target_producer)
                    .is_some_and(|reached| reached),
            )
        })?;
        let Some(txns) = txns else {
            bail!(
                "r16b-q2: EVENTS backlog never reached the post-DONE watermark \
                 {target_producer} within 15 transactions (collected {:?})",
                lane.semantic_stop_call_counts()
            );
        };
        eprintln!(
            "JOINT_R16 r16b-q2 drained txns={txns} polls={} watermark={target_producer}",
            polls.get()
        );
        polls.get()
    };
    s1_feed_check(
        &coordinator,
        "r16b-q2",
        &[
            ("E", process_e.pid(), true),
            ("C", process_c.pid(), true),
            ("H", process_h.pid(), true),
            ("S", process_s.pid(), false),
        ],
    )?;
    let (e_semantic, e_count_only) = ledger_semantic_split(&e_by_fn);
    let (c_semantic, c_count_only) = ledger_semantic_split(&c_by_fn);
    let (h_semantic, h_count_only) = ledger_semantic_split(&h_by_fn);
    let edge_e = joint_edge_snapshot(&coordinator, process_e.pid(), "soft-copy.so")?;
    let edge_c = joint_edge_snapshot(&coordinator, process_c.pid(), "soft-copy.so")?;
    let edge_h = joint_edge_snapshot(&coordinator, process_h.pid(), "live-joint-held.so")?;
    let caller_e = caller_of(&coordinator, process_e.pid())?;
    let caller_c = caller_of(&coordinator, process_c.pid())?;
    let caller_h = caller_of(&coordinator, process_h.pid())?;
    // v0.5.0 seals every production attachment without a journal
    // producer (OD33/R-50): the S1 branches below run, and the Joint
    // asserts stay for the 0.6.0 linked world. The branch selector is
    // trusted: a linked latch with zero installs is the unattributed
    // test default (total shed), not a linked world.
    let joint_world = matches!(joint_branch(&coordinator), JointBranch::Linked);
    eprintln!(
        "JOINT_R16 r16b-q2-linkage latch={} feeds={} joint_world={joint_world}",
        coordinator.registry().journal_linked(),
        coordinator.registry().joint_feeds(),
    );
    if joint_world {
        ensure!(
            edge_e.joint && edge_c.joint && edge_h.joint,
            "E, C and H are Joint"
        );
    } else {
        ensure!(
            !edge_e.joint && !edge_c.joint && !edge_h.joint,
            "E, C and H stay S1-only (unlinked, or unattributed with no installs)"
        );
    }
    let diagnose = |ok: bool, pid: u32, module: &str, by_fn: &BTreeMap<String, u64>| {
        if !ok {
            for line in exactness_diagnosis(&coordinator, pid, module, by_fn) {
                eprintln!("JOINT_R16 r16b-q2-diag {line}");
            }
        }
    };
    diagnose(
        edge_e.api_returns == Some(e_semantic),
        process_e.pid(),
        "soft-copy.so",
        &e_by_fn,
    );
    // E-post (exec-ordering race): attributed, or its miss is disclosed
    // as a named gap — never dropped silently. The strict Joint shape
    // stays for the 0.6.0 linked world.
    let e_attributed = edge_e.api_returns == Some(e_semantic);
    if joint_world {
        diagnose(
            edge_e.reduced == e_semantic,
            process_e.pid(),
            "soft-copy.so",
            &e_by_fn,
        );
        ensure!(
            e_attributed && edge_e.reduced == e_semantic,
            "E-post is exact: {:?}/{} vs semantic {e_semantic} \
             (entered {e_total}, count-only {e_count_only})",
            edge_e.api_returns,
            edge_e.reduced
        );
    } else if !e_attributed {
        let named = count_named_route_gaps(&coordinator, caller_e);
        eprintln!(
            "JOINT_R16 r16b-q2 e_miss api={:?} expected={e_semantic} named_gaps={named}",
            edge_e.api_returns
        );
        ensure!(
            named > 0,
            "E-post calls missed with no named gap (silent drop): {:?} vs semantic {e_semantic}",
            edge_e.api_returns
        );
    }
    diagnose(
        edge_c.api_returns == Some(c_semantic),
        process_c.pid(),
        "soft-copy.so",
        &c_by_fn,
    );
    diagnose(
        edge_h.api_returns == Some(h_semantic),
        process_h.pid(),
        "live-joint-held.so",
        &h_by_fn,
    );
    // Gen 0's mini probe (Initialize, GetSlotList, Finalize) never
    // emits CALLS, but its 3 entered calls shed at conversion (its
    // image is retired) and the lane counts them: they join E's
    // entered side. It runs exactly once; a row names its own caller.
    ensure_moved_calls_name_the_first_caller(&coordinator, process_e.pid())?;
    let gen0_probes = std::fs::read_to_string(&process_e.out)?
        .lines()
        .filter(|line| line.starts_with("GEN0DONE "))
        .count() as u64;
    ensure!(
        gen0_probes == 1,
        "gen 0 runs its mini probe exactly once: {gen0_probes}"
    );
    eprintln!(
        "JOINT_R16 r16b-q2-gen0 probes={gen0_probes} unledgered_shed={}",
        3 * gen0_probes
    );
    // Uniform reconciliation (release-path §4.3): every entered call of
    // E-post, C and H is attributed, slot-refused or disclosed-shed (S
    // contributes nothing: it fired no post-attach event). Subsumes strict
    // per-owner exactness when nothing sheds.
    let api_e = edge_e.api_returns.unwrap_or(0);
    let api_c = edge_c.api_returns.unwrap_or(0);
    let api_h = edge_h.api_returns.unwrap_or(0);
    let slot_by_caller =
        |caller| count_disclosed_gaps(&coordinator, "semantic input refused", "slot", Some(caller));
    let slot_e = slot_by_caller(caller_e);
    let slot_c = slot_by_caller(caller_c);
    let slot_h = slot_by_caller(caller_h);
    let inst_by_caller = |caller| coordinator.registry().instance_calls_refused(caller);
    let inst_e = inst_by_caller(caller_e);
    let inst_c = inst_by_caller(caller_c);
    let inst_h = inst_by_caller(caller_h);
    assert_semantic_reconciled(
        &coordinator,
        lane.shed_calls_disclosed(),
        "r16b-q2",
        &[
            (
                "E",
                e_semantic,
                e_count_only,
                e_total + 3 * gen0_probes,
                api_e,
                slot_e,
                inst_e,
            ),
            (
                "C",
                c_semantic,
                c_count_only,
                c_total,
                api_c,
                slot_c,
                inst_c,
            ),
            (
                "H",
                h_semantic,
                h_count_only,
                h_total,
                api_h,
                slot_h,
                inst_h,
            ),
        ],
    )?;
    if joint_world {
        diagnose(
            edge_c.reduced == c_semantic,
            process_c.pid(),
            "soft-copy.so",
            &c_by_fn,
        );
        ensure!(
            edge_c.reduced == c_semantic,
            "C reduces exactly: {} vs {c_semantic}",
            edge_c.reduced
        );
        diagnose(
            edge_h.reduced == h_semantic,
            process_h.pid(),
            "live-joint-held.so",
            &h_by_fn,
        );
        ensure!(
            edge_h.reduced == h_semantic,
            "H reduces exactly: {} vs {h_semantic}",
            edge_h.reduced
        );
    }
    // E-post completions are exact when its calls attributed (or on the
    // strict linked branch); a disclosed S1 miss skips them.
    if joint_world || e_attributed {
        ensure!(
            edge_e.started == Some(3) && edge_e.completed == Some(3),
            "E-post completions are exact: {:?}/{:?}",
            edge_e.started,
            edge_e.completed
        );
    }
    // Op-level asserts hold per fully attributed owner; a shed owner
    // skips them loudly (the equation above already proved its calls
    // disclosed).
    if api_c == c_semantic {
        ensure!(
            edge_c.started == Some(0) && edge_c.completed == Some(0),
            "C starts no operation: {:?}/{:?}",
            edge_c.started,
            edge_c.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16b-q2 C ops skipped: api {api_c} < sem {c_semantic} (shed, disclosed)"
        );
    }
    if api_h == h_semantic {
        ensure!(
            edge_h.started == Some(1) && edge_h.completed == Some(1),
            "H's sign operation completes exactly: {:?}/{:?}",
            edge_h.started,
            edge_h.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16b-q2 H ops skipped: api {api_h} < sem {h_semantic} (shed, disclosed)"
        );
    }
    ensure!(
        coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.caller != caller_s),
        "r16b-q2: the still-held sibling registers nothing"
    );
    // No unmapped object ever gains a positive: every edge pairs its
    // owner with a provider it genuinely mapped.
    let census = joint_edge_census(&coordinator);
    for (pid, path) in &census {
        let held = path.contains("live-joint-held.so");
        let soft = path.contains("soft-copy.so");
        ensure!(
            (*pid == process_h.pid() && held)
                || (*pid != process_h.pid() && *pid != u32::MAX && soft),
            "r16b-q2: no false unmapped positive: {census:?}"
        );
    }
    for (pid, want) in [
        (process_e.pid(), "soft-copy.so"),
        (process_c.pid(), "soft-copy.so"),
        (process_h.pid(), "live-joint-held.so"),
    ] {
        ensure!(
            census
                .iter()
                .any(|(edge_pid, path)| *edge_pid == pid && path.contains(want)),
            "r16b-q2: owner {pid} pairs with {want}: {census:?}"
        );
    }
    eprintln!("JOINT_R16 r16b-q2 polls={q2_polls} census={census:?}");
    let feeds_q2 = coordinator.registry().joint_feeds();
    let receipts_q2 = coordinator
        .registry()
        .pending_joint_receipts_for_test()
        .len();

    // q3: S's late return is kernel-silent. Its entries predate
    // attach, so no START row exists for the held call and the return
    // probe drops it before emitting any event: no kernel record, no
    // task cookie, still no binding, still no edge. S stays
    // mapped-but-silent with its admission refusal disclosed per
    // transaction; it never holds a feed, Joint or otherwise.
    let unknown_before = coordinator
        .registry()
        .keyuse_for_test()
        .evidence()
        .unknown_key_rows;
    std::fs::OpenOptions::new().write(true).open(&release_s)?;
    process_s.wait_for("RETURNED ", Duration::from_secs(30))?;
    // DONE lands after the CALLS flush, so the ledger read below sees
    // S's whole pair.
    process_s.wait_for("DONE ", Duration::from_secs(30))?;
    let s_enter = ledger_stamp(&process_s.out, "HELD ")?;
    let s_exit = ledger_stamp(&process_s.out, "RETURNED ")?;
    ensure!(
        s_enter < attach_ns && attach_ns < s_exit,
        "S's entries predate attach and its return postdates it: {s_enter} {attach_ns} {s_exit}"
    );
    let (_, s_total, s_bad) = ledger_calls(&process_s.out)?;
    ensure!(
        s_bad == 0 && s_total == 2,
        "S entered exactly its held pair"
    );
    let q3_polls = service_to_published(&mut lane, &mut coordinator, false, "r16b-q3")?;
    ensure!(
        coordinator.semantic_bindings().get(caller_s).is_none(),
        "r16b-q3: the pre-attach sibling stays unbound after its silent return"
    );
    ensure!(
        joint_edge_snapshot(&coordinator, process_s.pid(), "live-joint-held.so").is_err(),
        "r16b-q3: the pre-attach sibling registers nothing without observed calls"
    );
    ensure!(
        has_mapped_edge(&coordinator, process_s.pid()),
        "r16b-q3: the pre-attach sibling stays mapped"
    );
    ensure!(
        coordinator.semantic_bindings().get(caller_s).is_none()
            && coordinator
                .registry()
                .instance_semantic_edges()
                .all(|record| record.caller != caller_s),
        "S never holds a feed, Joint or otherwise: no binding, no edge"
    );
    // Each transaction Binding sweeps at most 4 consecutive (caller,
    // object) pairs past the persistent refresh cursor
    // (src/discovery/inventory_coordinator/semantics.rs:1301 `for _ in 0..4`),
    // and q1, the q2 drain transactions and q3 sweep at least once each,
    // so S's refusal floor follows from this cell's actual pair count:
    // full coverage while the universe fits the limit, rotation coverage
    // beyond it. Extra drain transactions only add refusals, so the floor
    // below holds a fortiori. The probe below runs the real
    // sweep (same function, same always-true charge as the Binding path) to
    // measure the universe instead of assuming it; a new fixture pair then
    // lowers the floor instead of failing opaquely. Probing advances the
    // persistent cursor, which is nil while the universe fits the limit
    // (every sweep covers all pairs) and harmless beyond it (no later
    // assert depends on sweep order). The universe is stable across q1-q3:
    // no process exits or spawns between them.
    let mut pairs = BTreeSet::new();
    for probe in 0..8usize {
        let attempts = coordinator.semantic_refresh_attempts(&lane, None, |_| true);
        let mut fresh = false;
        for attempt in &attempts {
            let objects: Vec<_> = lane
                .subset()
                .required()
                .iter()
                .filter(|(object, slots)| {
                    slots.first().copied() == Some(attempt.slot)
                        && attempt.module.as_ref().is_none_or(|module| {
                            lane.subset().proves_provider_module(**object, module)
                        })
                })
                .map(|(object, _)| *object)
                .collect();
            ensure!(
                objects.len() == 1,
                "r16b-q3: the swept refresh pair inverts to one object: {:?}",
                attempt.caller
            );
            fresh |= pairs.insert((attempt.caller, objects[0]));
        }
        if !fresh {
            break;
        }
        ensure!(
            probe + 1 < 8,
            "r16b-q3: the refresh pair universe keeps growing past the probe cap: {pairs:?}"
        );
    }
    let pair_count = pairs.len();
    ensure!(
        pairs.iter().any(|(caller, _)| *caller == caller_s),
        "r16b-q3: S's own pair is swept: {pairs:?}"
    );
    let bindings = 3u64;
    let s_floor: u64 = if pair_count <= 4 {
        bindings
    } else {
        (4 * bindings) / pair_count as u64
    };
    let s_refusals = count_disclosed_gaps(
        &coordinator,
        "semantic admission deferred",
        "semantic_unavailable:no_receipt",
        Some(caller_s),
    );
    ensure!(
        s_refusals >= s_floor,
        "r16b-q3: the pre-attach sibling's admission refusals stay disclosed: \
         {s_refusals} over {pair_count} pairs (floor {s_floor}): {pairs:?}"
    );
    ensure!(
        coordinator.registry().joint_feeds() == feeds_q2,
        "S adds no Joint feed: {} vs {feeds_q2}",
        coordinator.registry().joint_feeds()
    );
    ensure!(
        coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .len()
            == receipts_q2,
        "S installs no Joint receipt"
    );
    let census_q3 = joint_edge_census(&coordinator);
    ensure!(
        census_q3
            .iter()
            .all(|(edge_pid, _)| *edge_pid != process_s.pid()),
        "r16b-q3: S pairs with nothing while kernel-silent: {census_q3:?}"
    );
    let unknown_after = coordinator
        .registry()
        .keyuse_for_test()
        .evidence()
        .unknown_key_rows;
    ensure!(
        unknown_after == unknown_before,
        "S contributes no key facts while kernel-silent: {unknown_before} -> {unknown_after}"
    );
    let receipts = coordinator.registry().pending_joint_receipts_for_test();
    let revision = coordinator.registry().published_revision();
    let observations = coordinator.registry().joint_observations(revision);
    // Trusted branch: a linked latch with zero installs is the
    // unattributed test default (total shed), not a linked world.
    match joint_branch(&coordinator) {
        JointBranch::Linked => {
            ensure!(!receipts.is_empty(), "nonzero observed Joint receipts");
            let aggregates = coordinator.registry().keyuse_for_test().aggregates();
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
        }
        JointBranch::S1 => {
            assert_s1_joint_absence(&coordinator, "r16b-q3", &observations)?;
        }
        JointBranch::Unattributed => {
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16b-q3: unattributed installs no Joint feed"
            );
            ensure!(
                receipts.is_empty(),
                "r16b-q3: unattributed receipts are empty"
            );
            eprintln!(
                "JOINT_R16 r16b-q3-unattributed status={:?} reason={} key_rows={}",
                observations.status,
                observations.reason,
                observations.key_operations.len()
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Unavailable
                    && observations.reason == "bootstrap_unavailable",
                "r16b-q3: unattributed is exactly bootstrap-unavailable: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
    }
    // Slot floors drop to zero: count-only calls shed unrouted when
    // their owner binds late (unobserved calls convert nothing) while
    // the ledger max still pins no-over-refusal; the q2 equation pins
    // the totals. Timing admission/receipt refusals are tolerated;
    // E-post's named miss gaps, printed at q2, stay exempt so the miss
    // path passes disclosed.
    let mut base = vec![
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_e),
            min: 0,
            max: Some(e_count_only),
        },
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_c),
            min: 0,
            max: Some(c_count_only),
        },
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_h),
            min: 0,
            max: Some(h_count_only),
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_e),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_c),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_h),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_s),
            min: s_floor,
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
            caller: Some(caller_e),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_c),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_h),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_s),
            min: 0,
            max: None,
        },
    ];
    let mut e_miss_gaps: Vec<(String, String)> = Vec::new();
    if !e_attributed {
        for gap in coordinator.registry().gaps() {
            if gap.caller != Some(caller_e) || gap.subject == "semantic input refused" {
                continue;
            }
            let key = (gap.subject.clone(), gap.reason.clone());
            if !e_miss_gaps.contains(&key) {
                e_miss_gaps.push(key);
            }
        }
    }
    for (subject, reason) in &e_miss_gaps {
        base.push(QuietExemption {
            subject: subject.as_str(),
            reason: reason.as_str(),
            caller: Some(caller_e),
            min: 1,
            max: None,
        });
    }
    // The q3 reads scan retained rows for shed disclosures, so
    // pending aggregates settle first: pending sheds would otherwise
    // hide from the exemption scan and the fault-era gate below
    // (pending carries no reason to check). Later sheds disclose
    // again at the terminal finish; the gate is existence-only and
    // later checks excuse by edge list, never by exact row count.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    // E spawns mode "exec": its ExecChanged join refusal is the
    // scenario's declared loss, excused by exact (member, loss,
    // incarnations) match. Any other member refusal fails: the
    // aggregate excuses ambient churn only. The fused gate (I14)
    // below shares one spec with the declared/adverse tails, so the
    // member list has one source, not three literals that can rot
    // apart.
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::sweep_attribution::AttributionLoss;
    let member_s = controlled_member(&coordinator, process_s.pid())?;
    let member_e = controlled_member(&coordinator, process_e.pid())?;
    let member_c = controlled_member(&coordinator, process_c.pid())?;
    let member_h = controlled_member(&coordinator, process_h.pid())?;
    // E execs exactly once: pre- and post-exec incarnations are both
    // legitimate refusal sides, since a stale scan can refuse against
    // either. A third incarnation, or any other loss kind, fails.
    let e_incarnations: Vec<CallerId> = coordinator
        .adapter()
        .records()
        .filter(|record| record.pid == process_e.pid())
        .map(|record| record.id)
        .collect();
    ensure!(
        e_incarnations.len() == 2,
        "E has exactly pre- and post-exec incarnations"
    );
    let declared = vec![DeclaredLoss {
        member: member_e,
        loss: AttributionLoss::ExecChanged,
        incarnations: e_incarnations,
    }];
    // Fault-world shed edges: when a fault era moved and the q2 equation
    // balanced over disclosed fault-era shed, a lossy owner edge carries
    // exactly the shed disclosure (not a stop): excuse it under the
    // strict shed verdict pinned to its q2 count. Only an edge already
    // lossy at the q2 checkpoint may be excused: an edge that became
    // lossy between q2 and q3 is a new loss, not the shed the equation
    // proved. Non-lossy owners and every other edge keep the twins;
    // without a moved era and a fault-era shed row the list stays empty
    // and the check is exactly the quiet one.
    let fault_shed = lane.semantic_era_counts().1 > 0
        && coordinator
            .registry()
            .settled_gaps_for_test()
            .iter()
            .any(|gap| {
                (gap.subject == "semantic calls unrouted"
                    || gap.subject == "semantic calls unrouted from other callers")
                    && gap.reason.contains("fault_era")
            });
    let shed_edges: Vec<ShedEdge> = if fault_shed {
        let module_soft = module_of(&coordinator, "soft-copy.so")?;
        let module_held = module_of(&coordinator, "live-joint-held.so")?;
        [
            (caller_e, module_soft, edge_e.api_returns, edge_e.lossy),
            (caller_c, module_soft, edge_c.api_returns, edge_c.lossy),
            (caller_h, module_held, edge_h.api_returns, edge_h.lossy),
        ]
        .into_iter()
        .filter(|(_caller, _module, _api_returns, lossy)| *lossy)
        .map(|(caller, module, api_returns, _lossy)| ShedEdge {
            caller,
            module,
            api_returns,
        })
        .collect()
    } else {
        Vec::new()
    };
    eprintln!(
        "JOINT_R16 r16b-q3 fault_shed={fault_shed} shed_edges={}",
        shed_edges.len()
    );
    let spec = joint_quiet_gate::QuietGateSpec {
        tag: "r16b-q3",
        base,
        members: vec![member_s, member_e, member_c, member_h],
        declared,
        stopped: Vec::new(),
        shed: shed_edges,
    };
    let passed = joint_quiet_gate::assert(&coordinator, &spec)?;
    eprintln!(
        "JOINT_R16 r16b-q3 polls={q3_polls} revision={revision} feeds={} receipts={} \
         unknown_key={unknown_before}->{unknown_after} s_refusals={s_refusals} \
         pairs={pair_count} floor={s_floor}",
        coordinator.registry().joint_feeds(),
        receipts.len(),
    );

    // Finite stop with joined same-owner cleanup.
    let mut driver = joint_finish_driver(&mut coordinator, lane);
    let _completion = finish_stop_take_mint(&mut driver, "r16b-stop")?;
    drop(driver);
    // J8 declared tail: the scenario's declared losses pass the
    // member check on every declared incarnation. Runs before the
    // adverse plant below (that refusal would fail this check too)
    // and borrows the token the adverse tail then consumes.
    joint_quiet_gate::declared_tail(&mut coordinator, &spec, &passed)?;
    eprintln!("declared tail r16b-q3 ok");
    // J8 adverse tail: the same spec, a planted undeclared member
    // refusal, and the token the gate returned. Runs after the stop
    // checks, so only this site's wiring can fail it.
    joint_quiet_gate::adverse_tail(
        &mut coordinator,
        &spec,
        passed,
        caller_s,
        AttributionLoss::GenerationChanged,
    )?;
    eprintln!("adverse tail r16b-q3 ok");
    drop(process_e);
    drop(process_c);
    drop(process_s);
    drop(process_h);
    eprintln!(
        "JOINT_R16 r16b-stop elapsed_s={}",
        cell_started.elapsed().as_secs()
    );
    ensure!(
        cell_started.elapsed() < Duration::from_secs(300),
        "the cell stops finite"
    );
    Ok(())
}
