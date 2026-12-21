
#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N10 late-incarnation refusal cell"]
fn privileged_image_bank_late_incarnation_refused() {
    require_root();
    let mut driver = BankProofDriver::setup_shared("late", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    let output = driver.run_simple(&["callfork", "2"]).expect("A tickets");
    assert!(
        output.status.success(),
        "N10 A: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    driver.prepare(1).expect("prepare B");
    driver.flip(1, 2).expect("flip to B");
    let output = driver.run_simple(&["callfork", "1"]).expect("B ticket");
    assert!(
        output.status.success(),
        "N10 B: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    driver.reclaim(0).expect("reclaim A");
    driver.prepare(0).expect("prepare A-prime");
    driver.flip(0, 3).expect("flip to A-prime");
    // The query runs in the A-prime load: only its task-storage
    // and continuity maps hold the holder's cookie.
    driver.load_query_slot(0).expect("load query in A-prime");
    // The A-prime ticket holder stays alive (held call): the cover can
    // only match requests against live tasks.
    let mut holder = driver
        .spawn_controlled(&["hold"])
        .expect("spawn A-prime holder");
    holder.read_line("ENTERED").expect("holder entered");
    assert_eq!(
        driver.control(0).expect("control A-prime").next_ticket,
        1,
        "N10 A-prime ticket 1 issued"
    );
    // Stale run: A-incarnation request against the A-prime slot refuses.
    let before_control = driver.control(0).expect("control A-prime");
    let before_account = driver.account(0).expect("account A-prime");
    driver
        .query_publish(1, 3, 2, &[(1, 0, 1, 0)])
        .expect("publish stale request");
    let rows = driver.query_run_slot(0).expect("stale query run");
    let faults = driver.account(0).expect("account A-prime").faults;
    let control = driver.query_control().expect("query control");
    println!(
        "P11_BANK_N10_stale rows={} faults={faults:#x} failed={}",
        rows.len(),
        control[6]
    );
    assert!(rows.is_empty(), "N10 stale run emits no row");
    assert_eq!(control[6], 1, "N10 stale run marks coverage failed");
    assert_eq!(faults & 1, 1, "N10 incarnation mismatch fault recorded");
    let after_control = driver.control(0).expect("control A-prime");
    let after_account = driver.account(0).expect("account A-prime");
    assert_eq!(
        after_control, before_control,
        "N10 zero successor mutations (control)"
    );
    assert_eq!(
        after_account.admitted, before_account.admitted,
        "N10 zero successor mutations (admitted)"
    );
    assert_eq!(
        after_account.completed, before_account.completed,
        "N10 zero successor mutations (completed)"
    );
    assert_eq!(
        after_account.live, before_account.live,
        "N10 zero successor mutations (live)"
    );
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N10 ref A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N10 ref B balanced");
    // Fresh twin: the current incarnation joins.
    driver
        .query_publish(2, 3, 2, &[(1, 0, 3, 0)])
        .expect("publish fresh request");
    let rows = driver.query_run_slot(0).expect("fresh query run");
    let control = driver.query_control().expect("query control");
    println!(
        "P11_BANK_N10_fresh rows={} failed={}",
        rows.len(),
        control[6]
    );
    assert_eq!(rows.len(), 2, "N10 fresh run emits data plus END");
    assert_eq!(
        rows[0].status, ROW_STATUS_READY,
        "N10 fresh request joins READY"
    );
    assert_eq!(rows[0].cookie, 1, "N10 fresh row names A-prime ticket 1");
    assert_eq!(
        rows[0].slot,
        (3 << ROW_INCARNATION_SHIFT) as u32,
        "N10 fresh row carries incarnation 3"
    );
    assert_eq!(control[6], 0, "N10 fresh run covers");
    holder.release().expect("release holder");
    let output = holder.finish().expect("holder exits");
    assert!(
        output.status.success(),
        "N10 holder: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N11 failure-modes cell"]
fn privileged_image_bank_failure_modes_refuse_and_balance() {
    require_root();
    let mut driver = BankProofDriver::setup("failure", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    // Tail-call failure releases exactly its refs and admits nothing.
    let before = driver.account(0).expect("account A");
    let before_control = driver.control(0).expect("control A");
    driver
        .clear_array("BANK_PROGS_SINGLES", 0)
        .expect("clear slot A");
    let output = driver
        .run_simple(&["call", "5"])
        .expect("calls through empty slot");
    assert!(
        output.status.success(),
        "N11 tailfail: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let failed = driver.account(0).expect("account A");
    let failed_control = driver.control(0).expect("control A");
    println!(
        "P11_BANK_N11_tailfail admitted={} gate0={} gate1={} unavailable={}",
        failed.admitted,
        driver.gate(0).expect("gate A"),
        driver.gate(1).expect("gate B"),
        failed_control.unavailable
    );
    assert_eq!(
        failed.admitted, before.admitted,
        "N11 failed tail call admits nothing"
    );
    assert_eq!(
        failed_control.next_ticket, before_control.next_ticket,
        "N11 failed tail call mints nothing"
    );
    assert_eq!(
        failed_control.unavailable, before_control.unavailable,
        "N11 failed tail call refuses nothing"
    );
    assert_eq!(
        driver.gate(0).expect("gate A"),
        0,
        "N11 failed tail call releases its A ref"
    );
    assert_eq!(
        driver.gate(1).expect("gate B"),
        0,
        "N11 failed tail call touches no B ref"
    );
    driver.reinstall(0).expect("restore slot A");
    let output = driver
        .run_simple(&["call", "1"])
        .expect("call after restore");
    assert!(
        output.status.success(),
        "N11 restore: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        driver.account(0).expect("account A").admitted,
        before.admitted + 1,
        "N11 slot works after restore"
    );
    // Third preparation while A is retained refuses; A stays intact.
    driver.prepare(1).expect("prepare B");
    driver.flip(1, 2).expect("flip to B");
    let retained = driver.control(0).expect("control A");
    assert!(
        driver.prepare(0).is_err(),
        "N11 third preparation while A retained refuses"
    );
    let intact = driver.control(0).expect("control A");
    assert_eq!(intact, retained, "N11 refused preparation leaves A intact");
    let output = driver.run_simple(&["callfork", "1"]).expect("B serves");
    assert!(
        output.status.success(),
        "N11 B: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        driver.control(1).expect("control B").next_ticket,
        1,
        "N11 B usable after refusal"
    );
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N11 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N11 gate B balanced");
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N12 fork-burn and N4 memlock cells"]
fn privileged_image_bank_fork_burn_sentinel() {
    require_root();
    let mut driver = BankProofDriver::setup("forkburn", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    driver.attach_birth().expect("attach birth");
    // Sentinel phase 1: exact counts before the burn.
    let output = driver
        .run_simple(&["call", "100"])
        .expect("sentinel phase 1");
    assert!(
        output.status.success(),
        "N12 sentinel 1: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let phase1 = driver.account(0).expect("account A");
    assert_eq!(
        (phase1.admitted, phase1.completed),
        (100, 100),
        "N12 sentinel exact before burn"
    );
    // Birth spends install usable identity: the next leader's call
    // reuses its birth ticket instead of minting. Every fork is a
    // birth, including the fixture runner of the phase itself.
    let spent = driver.control(0).expect("control A").next_ticket;
    let output = driver
        .run_simple(&["fork", "100"])
        .expect("spend 100 births");
    assert!(
        output.status.success(),
        "N12 spend: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let observed = driver.control(0).expect("control A").next_ticket;
    let ambient = ambient_births(observed - spent, 101)
        .expect("N12 fork 100: test-owned births missing during the window");
    println!("P11_BANK_AMBIENT births={ambient} phase=fork100");
    let after_fork = observed;
    assert_eq!(
        after_fork,
        spent + 101 + ambient,
        "N12 births spend tickets plus ambient"
    );
    let output = driver.run_simple(&["callfork", "1"]).expect("reuse check");
    assert!(
        output.status.success(),
        "N12 reuse: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let observed = driver.control(0).expect("control A").next_ticket;
    let ambient = ambient_births(observed - after_fork, 2)
        .expect("N12 callfork 1: test-owned births missing during the window");
    println!("P11_BANK_AMBIENT births={ambient} phase=callfork1");
    assert_eq!(
        observed,
        fork_birth_tickets(after_fork, 1) + ambient,
        "N12 birth-installed ticket reused by the call, plus ambient"
    );
    // The burn: 263,500 more births saturate A and trigger the cut.
    for batch in 0..(TICKET_LIMIT + 4249) / 4250 {
        let output = driver
            .run_simple(&["fork", "4250"])
            .expect("fork burn batch");
        assert!(
            output.status.success(),
            "N12 burn batch {batch}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let burned = driver.control(0).expect("control A");
    println!(
        "P11_BANK_N12 next={} unavailable={} create_failures={} retry_exhausted={}",
        burned.next_ticket, burned.unavailable, burned.create_failures, burned.retry_exhausted
    );
    assert_eq!(burned.next_ticket, TICKET_LIMIT, "N12 births saturate A");
    assert_eq!(burned.retry_exhausted, 0, "N12 no retry exhaustion");
    // Sentinel phase 2: quota refusals counted exactly through saturation.
    let unavailable_before = burned.unavailable;
    let output = driver
        .run_simple(&["call", "100"])
        .expect("sentinel phase 2");
    assert!(
        output.status.success(),
        "N12 sentinel 2: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let phase2 = driver.control(0).expect("control A");
    assert_eq!(
        phase2.next_ticket, TICKET_LIMIT,
        "N12 saturated admits nothing"
    );
    let ambient = ambient_births(phase2.unavailable - unavailable_before, 101)
        .expect("N12 call 100: test-owned quota refusals missing during the window");
    println!("P11_BANK_AMBIENT births={ambient} phase=call100quota");
    assert_eq!(
        phase2.unavailable,
        quota_unavailable_after(unavailable_before, 100) + ambient,
        "N12 sentinel quota exact through saturation, plus ambient"
    );
    driver.prepare(1).expect("prepare B");
    driver.flip(1, 2).expect("cut after burn");
    // Sentinel phase 3: exact counts on the new bank. The birth
    // hook stays attached across the cut, so ambient forks during
    // this window spend B tickets; count them like the other N12
    // phases, with test-owned exact and a named stop on shortfall.
    let output = driver
        .run_simple(&["call", "100"])
        .expect("sentinel phase 3");
    assert!(
        output.status.success(),
        "N12 sentinel 3: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let phase3 = driver.account(1).expect("account B");
    assert_eq!(
        (phase3.admitted, phase3.completed),
        (100, 100),
        "N12 sentinel exact after cut"
    );
    let b_next = driver.control(1).expect("control B").next_ticket;
    let ambient = ambient_births(b_next, 1)
        .expect("N12 sentinel 3: test-owned B birth missing during the window");
    println!("P11_BANK_AMBIENT births={ambient} phase=sentinel3");
    assert_eq!(
        b_next,
        1 + ambient,
        "N12 one B ticket for one sentinel leader, plus ambient"
    );
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N12 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N12 gate B balanced");
    drop(driver);
    // N4 memlock at worst state: both banks seeded full at 262,144.
    let mut driver = BankProofDriver::setup("memlock", Backend::Singles).expect("memlock setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    assert_eq!(
        driver.proof_map_count(),
        10,
        "N4 exactly 10 added maps under R0"
    );
    for batch in 0..TICKET_LIMIT / 4096 {
        let output = driver
            .run_simple(&["callfork", "4096"])
            .expect("seed bank A batch");
        assert!(
            output.status.success(),
            "N4 seed A batch {batch}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        driver.control(0).expect("control A").next_ticket,
        TICKET_LIMIT,
        "N4 A full"
    );
    driver.prepare(1).expect("prepare B");
    driver.flip(1, 2).expect("flip to B");
    for batch in 0..TICKET_LIMIT / 4096 {
        let output = driver
            .run_simple(&["callfork", "4096"])
            .expect("seed bank B batch");
        assert!(
            output.status.success(),
            "N4 seed B batch {batch}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        driver.control(1).expect("control B").next_ticket,
        TICKET_LIMIT,
        "N4 B full"
    );
    let shared = driver.loads.get("shared").expect("shared load");
    let continuity_b = shared
        .map_memlock("IMAGE_CONTINUITY_B")
        .expect("continuity memlock");
    let tgid_b = shared
        .map_memlock("IMAGE_TGID_INDEX_B")
        .expect("tgid memlock");
    let cookie_b = shared.map_memlock("TASK_COOKIE_B").expect("cookie memlock");
    let ctl_b = shared.map_memlock("COOKIE_CTL_B").expect("ctl memlock");
    let small = driver.shared_memlock().expect("shared memlock");
    let start = shared.map_memlock("START").expect("START memlock");
    println!(
        "P11_BANK_N4 continuity_b={continuity_b} tgid_b={tgid_b} cookie_b={cookie_b} ctl_b={ctl_b} small={small} start={start}"
    );
    let release = kernel_release();
    let tables = continuity_b + tgid_b;
    let tables_budget = n4_second_bank_tables_budget();
    if kernel_reports_htab_usage(&release) {
        let tables_floor = n4_second_bank_tables_floor();
        assert!(
            n4_tables_within_band(tables),
            "N4 second-bank tables within plan 50331648 +-5%: {tables} not in [{tables_floor}, {tables_budget}]"
        );
    } else {
        println!(
            "P11_BANK_N4_static_accounting kernel={release} note=fdinfo-reports-bpf_map_memory_footprint-static-footprint-far-under-htab-usage upper-bound-only"
        );
        assert!(
            tables <= tables_budget,
            "N4 second-bank tables fit plan 50331648 within 5%: {continuity_b} + {tgid_b} <= {tables_budget}"
        );
    }
    assert!(
        cookie_b + ctl_b + small <= 2 * 262144 + 65536,
        "N4 rest fits 2x262144 + headroom: {cookie_b} + {ctl_b} + {small}"
    );
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N11 second-rollover cell"]
fn privileged_image_bank_second_rollover() {
    require_root();
    let mut driver = BankProofDriver::setup_shared("rollover2", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    let output = driver.run_simple(&["callfork", "5"]).expect("A tickets");
    assert!(
        output.status.success(),
        "A-prime A: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let ids_a = [
        driver.bank_map_id(0, "TASK_COOKIE").expect("A cookie id"),
        driver.bank_map_id(0, "COOKIE_CTL").expect("A ctl id"),
        driver
            .bank_map_id(0, "IMAGE_CONTINUITY")
            .expect("A continuity id"),
        driver
            .bank_map_id(0, "IMAGE_TGID_INDEX")
            .expect("A index id"),
    ];
    driver.prepare(1).expect("prepare B");
    driver.flip(1, 2).expect("flip to B");
    let output = driver.run_simple(&["callfork", "3"]).expect("B tickets");
    assert!(
        output.status.success(),
        "A-prime B: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let objects_a = driver.bank_load_objects(0).expect("A objects census");
    for name in [
        "TASK_COOKIE",
        "COOKIE_CTL",
        "IMAGE_CONTINUITY",
        "IMAGE_TGID_INDEX",
        "TAIL_CALLS",
        "STACK_GUARD",
    ] {
        assert!(
            objects_a.maps.iter().any(|(seen, _)| seen == name),
            "A census covers {name}"
        );
    }
    // The reference-free enumerator must see every watched
    // object while A is alive; otherwise the absence poll
    // below would pass vacuously.
    let live_maps =
        live_ids(aya_obj::generated::bpf_cmd::BPF_MAP_GET_NEXT_ID).expect("live map ids");
    let live_progs =
        live_ids(aya_obj::generated::bpf_cmd::BPF_PROG_GET_NEXT_ID).expect("live prog ids");
    for (name, id) in &objects_a.maps {
        assert!(
            live_maps.contains(id),
            "A census map {name}={id} visible before reclaim"
        );
    }
    for (name, id) in &objects_a.progs {
        assert!(
            live_progs.contains(id),
            "A census prog {name}={id} visible before reclaim"
        );
    }
    driver.reclaim(0).expect("reclaim A");
    // Kernel-side teardown of the dropped load (program-array slot
    // release, program unload) can lag the last FD close by an RCU
    // grace period, so the disappearance check polls briefly. The
    // requirement stays exact: every A map and program must be gone.
    let started = Instant::now();
    let waited_ms = loop {
        let live_maps =
            live_ids(aya_obj::generated::bpf_cmd::BPF_MAP_GET_NEXT_ID).expect("live map ids");
        let live_progs =
            live_ids(aya_obj::generated::bpf_cmd::BPF_PROG_GET_NEXT_ID).expect("live prog ids");
        let lingering_maps = lingering_ids(&objects_a.maps, &live_maps);
        let lingering_progs = lingering_ids(&objects_a.progs, &live_progs);
        if lingering_maps.is_empty() && lingering_progs.is_empty() {
            break started.elapsed().as_millis();
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "A-prime: A objects still loaded 30s after reclaim: maps={lingering_maps:?} progs={lingering_progs:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    println!(
        "P11_BANK_APRIME_reclaim waited_ms={waited_ms} watched_maps={} watched_progs={}",
        objects_a.maps.len(),
        objects_a.progs.len()
    );
    driver.prepare(0).expect("prepare A-prime");
    let ids_aprime = [
        driver
            .bank_map_id(0, "TASK_COOKIE")
            .expect("A-prime cookie id"),
        driver.bank_map_id(0, "COOKIE_CTL").expect("A-prime ctl id"),
        driver
            .bank_map_id(0, "IMAGE_CONTINUITY")
            .expect("A-prime continuity id"),
        driver
            .bank_map_id(0, "IMAGE_TGID_INDEX")
            .expect("A-prime index id"),
    ];
    println!("P11_BANK_APRIME a={ids_a:?} aprime={ids_aprime:?}");
    for (old, new) in ids_a.iter().zip(ids_aprime.iter()) {
        assert_ne!(old, new, "A-prime map ids differ from A's");
    }
    driver.flip(0, 3).expect("flip to A-prime");
    // The query runs in the A-prime load: only its task-storage
    // and continuity maps hold the holder's cookie.
    driver.load_query_slot(0).expect("load query in A-prime");
    let mut holder = driver
        .spawn_controlled(&["hold"])
        .expect("spawn A-prime holder");
    holder.read_line("ENTERED").expect("holder entered");
    assert_eq!(
        driver.control(0).expect("control A-prime").next_ticket,
        1,
        "A-prime ticket 1 issued"
    );
    // A-prime ticket 1 joins under incarnation 3.
    driver
        .query_publish(1, 3, 2, &[(1, 0, 3, 0)])
        .expect("publish fresh request");
    let rows = driver.query_run_slot(0).expect("fresh query run");
    assert_eq!(rows.len(), 2, "A-prime fresh run emits data plus END");
    assert_eq!(
        rows[0].status, ROW_STATUS_READY,
        "A-prime ticket 1 joins READY"
    );
    // A ticket 1 never joins A-prime: incarnation 1 refuses.
    driver
        .query_publish(2, 3, 2, &[(1, 0, 1, 0)])
        .expect("publish stale request");
    let rows = driver.query_run_slot(0).expect("stale query run");
    assert!(rows.is_empty(), "A-prime: A ticket 1 never joins");
    holder.release().expect("release holder");
    let output = holder.finish().expect("holder exits");
    assert!(
        output.status.success(),
        "A-prime holder: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        driver.select().expect("SELECT").fixed,
        [3, 2],
        "A-prime fixed 3 rides SELECT"
    );
    assert_eq!(
        driver.gate(0).expect("gate A"),
        0,
        "A-prime gate A balanced"
    );
    assert_eq!(
        driver.gate(1).expect("gate B"),
        0,
        "A-prime gate B balanced"
    );
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N13 omitted-route cell"]
fn privileged_image_bank_omitted_route_refuses() {
    require_root();
    let mut driver = BankProofDriver::setup("omitted", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    driver.prepare(1).expect("prepare B");
    driver.flip(1, 2).expect("flip to B");
    let mut held = driver.spawn_controlled(&["hold"]).expect("spawn held call");
    held.read_line("ENTERED").expect("held call entered");
    let pid = held.pid() as u64;
    let before = driver.account(1).expect("account B");
    assert_eq!(
        (before.admitted, before.live),
        (1, 1),
        "N13 held call live on B"
    );
    // Omit the route: the return finds no row and fabricates nothing.
    driver
        .delete_start_row((pid << 32) | pid)
        .expect("omit the route");
    held.release().expect("release held call");
    let output = held.finish().expect("held call exits");
    assert!(
        output.status.success(),
        "N13 held: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let refused = driver.account(1).expect("account B");
    println!(
        "P11_BANK_N13 admitted={} completed={} live={}",
        refused.admitted, refused.completed, refused.live
    );
    assert_eq!(refused.completed, 0, "N13 missing route completes nothing");
    assert_eq!(
        refused.live, 1,
        "N13 missing route leaks its live ref honestly"
    );
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N13 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N13 gate B balanced");
    // Useful-new-bank twin: the bank still serves after the refusal.
    let output = driver.run_simple(&["callfork", "1"]).expect("twin call");
    assert!(
        output.status.success(),
        "N13 twin: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let twin = driver.account(1).expect("account B");
    assert_eq!(twin.admitted, 2, "N13 twin admitted");
    assert_eq!(twin.completed, 1, "N13 twin completed");
    assert_eq!(twin.live, 1, "N13 only the omitted call stays live");
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N14 exec/query-span cell"]
fn privileged_image_bank_exec_query_span_cut() {
    require_root();
    let mut driver = BankProofDriver::setup("execquery", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    driver.attach_exec().expect("attach exec");
    driver.load_query().expect("load query");
    // Live holders on both banks across the cut.
    let mut holder_a = driver.spawn_controlled(&["hold"]).expect("spawn A holder");
    holder_a.read_line("ENTERED").expect("A holder entered");
    driver.prepare(1).expect("prepare B");
    driver.flip(1, 2).expect("flip to B");
    let mut holder_b = driver.spawn_controlled(&["hold"]).expect("spawn B holder");
    holder_b.read_line("ENTERED").expect("B holder entered");
    // Control query covers both banks READY.
    driver
        .query_publish(1, 1, 2, &[(1, 0, 1, 0), (1, 1, 2, 1)])
        .expect("publish control");
    let rows = driver.query_run().expect("control query run");
    let control = driver.query_control().expect("query control");
    println!(
        "P11_BANK_N14_control rows={} failed={}",
        rows.len(),
        control[6]
    );
    assert_eq!(rows.len(), 3, "N14 control emits two data rows plus END");
    assert_eq!(control[6], 0, "N14 control covers");
    assert!(
        rows[..2].iter().all(|row| row.status == ROW_STATUS_READY),
        "N14 both banks READY"
    );
    // Exec lands between query and re-seed: poison spans, then heals.
    let mut exec = driver.spawn_controlled(&["exec_prep"]).expect("spawn exec");
    exec.read_line("EXECED").expect("child execed");
    driver
        .query_publish(2, 1, 2, &[(2, 1, 2, 0), (1, 0, 1, 1)])
        .expect("publish poison check");
    let rows = driver.query_run().expect("poison query run");
    let control = driver.query_control().expect("query control");
    println!(
        "P11_BANK_N14_poison rows={} failed={}",
        rows.len(),
        control[6]
    );
    assert_eq!(rows.len(), 3, "N14 poison run emits two data rows plus END");
    assert_eq!(control[6], 0, "N14 poison run covers");
    let poisoned = rows
        .iter()
        .find(|row| row.cookie == 2)
        .expect("exec row present");
    assert_eq!(
        poisoned.status, ROW_STATUS_UNKNOWN,
        "N14 exec row UNKNOWN while poisoned"
    );
    let steady = rows
        .iter()
        .find(|row| row.cookie == 1)
        .expect("A row present");
    assert_eq!(
        steady.status, ROW_STATUS_READY,
        "N14 other bank stays READY"
    );
    exec.release().expect("release post-exec call");
    exec.read_line("CALLED").expect("post-exec call ran");
    driver
        .query_publish(3, 1, 2, &[(2, 1, 2, 0)])
        .expect("publish reseed check");
    let rows = driver.query_run().expect("reseed query run");
    let control = driver.query_control().expect("query control");
    println!(
        "P11_BANK_N14_reseed rows={} failed={}",
        rows.len(),
        control[6]
    );
    assert_eq!(rows.len(), 2, "N14 reseed run emits data plus END");
    assert_eq!(
        rows[0].status, ROW_STATUS_READY,
        "N14 post-exec call re-seeds READY"
    );
    assert_eq!(rows[0].cookie, 2, "N14 re-seed keeps B ticket 2");
    assert_eq!(control[6], 0, "N14 reseed run covers");
    exec.release().expect("release exec child");
    let output = exec.finish().expect("exec exits");
    assert!(
        output.status.success(),
        "N14 exec: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    holder_a.release().expect("release A holder");
    holder_b.release().expect("release B holder");
    let output_a = holder_a.finish().expect("A holder exits");
    let output_b = holder_b.finish().expect("B holder exits");
    assert!(
        output_a.status.success() && output_b.status.success(),
        "N14 holders exit"
    );
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N14 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N14 gate B balanced");
}

/// ELF symbol value for the N15 IP assert: st_value is a link-time
/// virtual address, so the runtime address is load bias plus
/// st_value for ET_DYN (identity for a non-PIE executable).
fn elf_symbol_address(path: &Path, bias: u64, want: &str) -> anyhow::Result<u64> {
    let bytes = std::fs::read(path)?;
    let is_dyn = u16_at(&bytes, 16) == 3;
    let shoff = u64_at_le(&bytes, 40) as usize;
    let shentsize = u16_at(&bytes, 58) as usize;
    let shnum = u16_at(&bytes, 60) as usize;
    let mut symtab = None;
    let mut strtab = None;
    for index in 0..shnum {
        let at = shoff + index * shentsize;
        if u32_at_le(&bytes, at + 4) == 2 {
            symtab = Some((
                u64_at_le(&bytes, at + 24) as usize,
                u64_at_le(&bytes, at + 32) as usize,
            ));
            let link = u32_at_le(&bytes, at + 40) as usize;
            let str_at = shoff + link * shentsize;
            strtab = Some((
                u64_at_le(&bytes, str_at + 24) as usize,
                u64_at_le(&bytes, str_at + 32) as usize,
            ));
        }
    }
    let (sym_off, sym_size) = symtab.expect("fixture symtab");
    let (str_off, str_size) = strtab.expect("fixture strtab");
    let mut at = sym_off;
    while at + 24 <= sym_off + sym_size {
        let name_at = u32_at_le(&bytes, at) as usize;
        let end = bytes[str_off + name_at..str_off + str_size]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(0);
        let name = String::from_utf8_lossy(&bytes[str_off + name_at..str_off + name_at + end]);
        if name == want {
            let value = u64_at_le(&bytes, at + 8);
            return Ok(if is_dyn { bias + value } else { value });
        }
        at += 24;
    }
    anyhow::bail!("fixture has no {want} symbol")
}

/// Load bias of the fixture's executable mapping in `pid`: the
/// mapping base minus its file offset, so bias plus a link-time
/// virtual address is the runtime address.
fn fixture_load_bias(pid: u32, fixture: &Path) -> anyhow::Result<u64> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let fixture = fixture.to_string_lossy();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap_or("");
        let perms = fields.next().unwrap_or("");
        let offset = fields.next().unwrap_or("");
        let _dev = fields.next().unwrap_or("");
        let _inode = fields.next().unwrap_or("");
        let path = fields.next().unwrap_or("");
        if perms.starts_with("r-x") && path == fixture {
            let base = range.split('-').next().unwrap_or("0");
            let base = u64::from_str_radix(base, 16)?;
            let offset = u64::from_str_radix(offset, 16)?;
            return Ok(base - offset);
        }
    }
    anyhow::bail!("no executable fixture mapping in {pid}")
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N15 attach-cookie cell"]
fn privileged_image_bank_attach_cookie_through_dispatcher() {
    require_root();
    let mut driver = BankProofDriver::setup("cookie", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    driver
        .attach_ref(Backend::Singles, COOKIE_SINGLES)
        .expect("attach ref");
    let mut held = driver.spawn_controlled(&["hold"]).expect("spawn held call");
    held.read_line("ENTERED").expect("held call entered");
    let entry = driver.account(0).expect("account A");
    let direct = driver.account(2).expect("reference account");
    let bias = fixture_load_bias(held.pid(), &driver.fixture).expect("load bias");
    let symbol = elf_symbol_address(&driver.fixture, bias, TARGET_SYMBOL).expect("symbol address");
    println!(
        "P11_BANK_N15_singles stash_cookie={:#x} obs_cookie={:#x} stash_ip={:#x} obs_ip={:#x} symbol={:#x}",
        entry.stash_cookie, direct.obs_cookie, entry.stash_ip, direct.obs_ip, symbol
    );
    assert_eq!(direct.obs_cookie, COOKIE_SINGLES, "N15 direct cookie exact");
    assert_eq!(
        entry.stash_cookie, COOKIE_SINGLES,
        "N15 dispatched cookie identical"
    );
    assert_ne!(entry.stash_ip, 0, "N15 dispatched IP nonzero");
    assert_eq!(direct.obs_ip, entry.stash_ip, "N15 dispatched IP identical");
    assert_eq!(entry.stash_ip, symbol, "N15 IP is the target entry");
    held.release().expect("release held call");
    let output = held.finish().expect("held call exits");
    assert!(
        output.status.success(),
        "N15 held: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    drop(driver);
    // Multi phase: identical cookies through the Multi dispatcher, or a
    // recorded Multi-impossible on kernels without uprobe.multi links.
    // The functional probe gates the attach: it proves a real link,
    // never a version, so the loader's singles fallback cannot
    // silently substitute a non-multi link.
    let mut driver = BankProofDriver::setup("cookie-multi", Backend::Multi).expect("multi setup");
    match crate::attach::multi_functional_probe() {
        Err(reason) => {
            println!("P11_BANK_N15_MULTI_IMPOSSIBLE reason={reason}");
        }
        Ok(()) => {
            driver.attach_entry(Backend::Multi).expect("multi attach");
            driver
                .attach_ref(Backend::Multi, COOKIE_MULTI)
                .expect("attach multi ref");
            let mut held = driver
                .spawn_controlled(&["hold"])
                .expect("spawn multi held call");
            held.read_line("ENTERED").expect("held call entered");
            let entry = driver.account(0).expect("account A");
            let direct = driver.account(2).expect("reference account");
            let bias = fixture_load_bias(held.pid(), &driver.fixture).expect("load bias");
            let symbol =
                elf_symbol_address(&driver.fixture, bias, TARGET_SYMBOL).expect("symbol address");
            println!(
                "P11_BANK_N15_multi stash_cookie={:#x} obs_cookie={:#x} stash_ip={:#x} obs_ip={:#x} symbol={:#x}",
                entry.stash_cookie, direct.obs_cookie, entry.stash_ip, direct.obs_ip, symbol
            );
            assert_eq!(
                direct.obs_cookie, COOKIE_MULTI,
                "N15 multi direct cookie exact"
            );
            assert_eq!(
                entry.stash_cookie, COOKIE_MULTI,
                "N15 multi dispatched cookie identical"
            );
            assert_ne!(entry.stash_ip, 0, "N15 multi dispatched IP nonzero");
            assert_eq!(
                direct.obs_ip, entry.stash_ip,
                "N15 multi dispatched IP identical"
            );
            assert_eq!(entry.stash_ip, symbol, "N15 multi IP is the target entry");
            held.release().expect("release held call");
            let output = held.finish().expect("held call exits");
            assert!(
                output.status.success(),
                "N15 multi held: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N15 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N15 gate B balanced");
}
