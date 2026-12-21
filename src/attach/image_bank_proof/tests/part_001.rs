
/// Width bits of a stack-memory store to `[r10 - slot]`, if any.
fn mem_store_width(store: &aya_obj::generated::bpf_insn, slot: i32) -> Option<u8> {
    let class = store.code & 7;
    if !matches!(class, 2 | 3)
        || store.code & 0xe0 != 0x60
        || store.dst_reg() != 10
        || store.off as i32 != -slot
    {
        return None;
    }
    Some(store.code & 0x18)
}

fn require_root() {
    // SAFETY: geteuid takes no arguments.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "privileged image-bank cells run as root"
    );
}

fn stats_loader(bytes: &[u8]) -> anyhow::Result<aya::Ebpf> {
    Ok(aya::EbpfLoader::new()
        .allow_unsupported_maps()
        .verifier_log_level(aya::VerifierLogLevel::VERBOSE | aya::VerifierLogLevel::STATS)
        .load(bytes)?)
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N1-N4 verifier/object cells"]
fn privileged_image_bank_verifier_stats() {
    require_root();
    let bytes = proof_object_bytes().expect("proof object present");
    let mut bpf = stats_loader(&bytes).expect("proof object maps create");
    let mut stats = Vec::new();
    for root in PROOF_ROOTS {
        let stat = load_one_root(&mut bpf, root, false).expect("stat load");
        println!(
            "P11_BANK_N1_{} loaded={} impossible={} reason={} verified={:?} xlated={:?}",
            stat.name,
            stat.loaded,
            stat.impossible,
            stat.reason,
            stat.verified_insns,
            stat.xlated_len
        );
        stats.push(stat);
    }
    for stat in &stats {
        assert!(stat.loaded, "N1 {}: {}", stat.name, stat.reason);
        assert!(
            !stat.impossible,
            "N1 {} impossible: {}",
            stat.name, stat.reason
        );
    }
    let mut multi_bpf = stats_loader(&bytes).expect("multi loader maps create");
    let multi =
        load_one_root(&mut multi_bpf, "p11_bank_disp_enter_multi", true).expect("multi stat");
    println!(
        "P11_BANK_N1_multi loaded={} impossible={} reason={} verified={:?} xlated={:?}",
        multi.loaded, multi.impossible, multi.reason, multi.verified_insns, multi.xlated_len
    );
    if multi.loaded {
        let single = stats
            .iter()
            .find(|stat| stat.name == "p11_bank_disp_enter_multi")
            .unwrap();
        assert_eq!(
            multi.verified_insns, single.verified_insns,
            "N1 multi/singles agree"
        );
        assert_eq!(
            multi.xlated_len, single.xlated_len,
            "N1 multi/singles agree"
        );
    } else {
        assert!(
            multi.impossible,
            "N1 multi refused by verifier: {}",
            multi.reason
        );
        println!("P11_BANK_N1_MULTI_IMPOSSIBLE reason={}", multi.reason);
    }
    // Load-vs-attach split: old kernels ignore the expected attach
    // type for kprobe-type programs at load, so load_multi succeeds
    // everywhere; only the multi link itself is impossible pre-6.6.
    // The product's own functional probe decides, never a version
    // check; its link errno is the recorded evidence.
    match crate::attach::multi_functional_probe() {
        Ok(()) => println!("P11_BANK_N1_multi_attach possible=true"),
        Err(reason) => println!("P11_BANK_N1_MULTI_IMPOSSIBLE reason={reason}"),
    }
    let default_bytes = default_object_bytes().expect("default object present");
    let mut default_bpf = stats_loader(&default_bytes).expect("default maps create");
    let entry = load_one_root(&mut default_bpf, "p11_entry", false).expect("entry stat");
    assert!(entry.loaded, "N2 baseline p11_entry: {}", entry.reason);
    // The ia32 root lives behind `unsafe-unvalidated-metadata`, absent
    // from default objects: record context when present, say so loudly
    // when absent. The N2 gate is the 64-bit p11_entry above.
    if default_bpf.program("p11_entry_ia32").is_some() {
        let ia32 = load_one_root(&mut default_bpf, "p11_entry_ia32", false).expect("ia32 stat");
        assert!(ia32.loaded, "N2 baseline p11_entry_ia32: {}", ia32.reason);
        println!(
            "P11_BANK_N2_baseline entry verified={:?} xlated={:?} ia32 verified={:?} xlated={:?}",
            entry.verified_insns, entry.xlated_len, ia32.verified_insns, ia32.xlated_len
        );
    } else {
        println!("P11_BANK_N1_IA32_ABSENT reason=unsafe-unvalidated-metadata-off");
        println!(
            "P11_BANK_N2_baseline entry verified={:?} xlated={:?} ia32=absent",
            entry.verified_insns, entry.xlated_len
        );
    }
    let release = kernel_release();
    println!(
        "P11_BANK_N2_kernel release={release} has_verified_insns={}",
        kernel_has_verified_insns(&release)
    );
    for stat in &stats {
        match n2_count_gate(&stat.name, stat.verified_insns, &release) {
            Ok(N2Gate::Check(processed)) => {
                assert!(
                    processed <= 950_000,
                    "N2 {} processed {processed} exceeds 95%",
                    stat.name
                );
            }
            Ok(N2Gate::LoadOnly) => println!(
                "N2 {} kernel={release} verifier-count=unavailable load-only",
                stat.name
            ),
            Err(reason) => panic!("{reason}"),
        }
        println!(
            "P11_BANK_N2_{} verified={:?} xlated={:?}",
            stat.name, stat.verified_insns, stat.xlated_len
        );
    }
    for name in [
        "p11_bank_disp_enter",
        "p11_bank_disp_enter_multi",
        "p11_bank_disp_birth",
    ] {
        let stat = stats.iter().find(|stat| stat.name == name).unwrap();
        match n2_count_gate(name, stat.verified_insns, &release) {
            Ok(N2Gate::Check(processed)) => {
                assert!(
                    processed <= 5_000,
                    "N2 {name} dispatcher {processed} exceeds 5000"
                );
            }
            // The per-root loop above already printed this root's
            // named load-only line.
            Ok(N2Gate::LoadOnly) => {}
            Err(reason) => panic!("{reason}"),
        }
    }
    for name in ["p11_bank_entry_a", "p11_bank_entry_b"] {
        let stat = stats.iter().find(|stat| stat.name == name).unwrap();
        match n2_count_gate(name, stat.verified_insns, &release) {
            Ok(N2Gate::Check(_)) => {}
            // The per-root loop above already printed this root's
            // named load-only line; the xlated proxy below is the
            // explicit 5.15 gate for the 110% bound.
            Ok(N2Gate::LoadOnly) => {}
            Err(reason) => panic!("{reason}"),
        }
        match (stat.verified_insns, entry.verified_insns) {
            (Some(processed), Some(baseline)) => {
                assert!(
                    u64::from(processed) * 100 <= u64::from(baseline) * 110,
                    "N2 {name} {processed} exceeds 110% of p11_entry {baseline}"
                );
            }
            _ => {
                let (Some(xlated), Some(baseline)) = (stat.xlated_len, entry.xlated_len) else {
                    panic!("N2 {name}: no verified_insns and no xlated length");
                };
                assert!(
                    u64::from(xlated) * 100 <= u64::from(baseline) * 110,
                    "N2 {name} xlated {xlated} exceeds 110% of p11_entry {baseline}"
                );
                println!("P11_BANK_N2_{name}_xlated_proxy xlated={xlated} baseline={baseline}");
            }
        }
    }
    let depths = stack_depths(&bytes).expect("stack scan");
    for root in PROOF_ROOTS {
        println!("P11_BANK_N3_{root} chain={}", depths[root]);
    }
    for name in [
        "p11_bank_disp_enter",
        "p11_bank_disp_enter_multi",
        "p11_bank_disp_birth",
    ] {
        assert!(
            depths[name] <= 64,
            "N3 {name} dispatcher chain {} exceeds 64",
            depths[name]
        );
    }
    for name in ["p11_bank_entry_a", "p11_bank_entry_b"] {
        assert!(
            depths[name] <= 448,
            "N3 {name} bank chain {} exceeds 448",
            depths[name]
        );
    }
    for (name, depth) in &depths {
        if name.starts_with("p11_bank_") {
            assert!(*depth <= 512, "N3 {name} chain {depth} exceeds 512");
        }
    }
    let object = aya_obj::Object::parse(&bytes).expect("parse proof object");
    let have: Vec<_> = PROOF_MAP_NAMES
        .iter()
        .filter(|name| object.maps.contains_key(**name))
        .collect();
    assert_eq!(have.len(), 10, "N4 proof maps: {have:?}");
    let start = &object.maps["START"];
    assert_eq!(
        start.value_size(),
        288,
        "N4 START value carries the R0 route"
    );
    assert_eq!(start.key_size(), 16, "N4 START key");
    assert_eq!(start.max_entries(), 16384, "N4 START capacity");
    println!("P11_BANK_N4 maps=10 start_value=288 start_max=16384");
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N6 exhaustion and N16 saturation cells"]
fn privileged_image_bank_exhaustion_262144_then_quota() {
    require_root();
    let driver = BankProofDriver::setup("exhaustion", Backend::Singles).expect("setup");
    let mut driver = driver;
    driver.attach_entry(Backend::Singles).expect("attach entry");
    let before = driver.control(0).expect("control A");
    assert_eq!(before.next_ticket, 0, "N6 bank A starts fresh");
    for batch in 0..TICKET_LIMIT / 4096 {
        let output = driver
            .run_simple(&["callfork", "4096"])
            .expect("callfork batch");
        assert!(
            output.status.success(),
            "N6 callfork batch {batch}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // Bounded quiescence poll: every fixture task is reaped above,
    // so a healthy bank is quiescent on the first read; a stuck
    // live ref or uncounted shortfall fails after the deadline,
    // never passes through the wait.
    let ((account, after), quiesced) = poll_bank_until_quiescent(
        || {
            (
                driver.account(0).expect("account A"),
                driver.control(0).expect("control A"),
            )
        },
        Duration::from_secs(30),
    );
    println!(
        "P11_BANK_N6 next={} unavailable={} create_failures={} retry_exhausted={} admitted={} completed={} live={}",
        after.next_ticket,
        after.unavailable,
        after.create_failures,
        after.retry_exhausted,
        account.admitted,
        account.completed,
        account.live
    );
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=A cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        account.cookie_failures,
        account.seed_failures,
        account.start_present,
        account.start_insert_failures,
        account.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    println!(
        "P11_BANK_N6_quiesce quiesced={quiesced} gate0={} gate1={} start_rows={}",
        driver.gate(0).expect("gate A"),
        driver.gate(1).expect("gate B"),
        driver.start_rows_for_slot(0).expect("scan START").len()
    );
    assert_eq!(
        after.next_ticket, TICKET_LIMIT,
        "N6 A.next_ticket reaches 262,144"
    );
    assert_eq!(after.retry_exhausted, 0, "N6 no retry exhaustion");
    assert_eq!(
        ledger_with_all_burns(account.admitted, after.create_failures, &account),
        TICKET_LIMIT,
        "N6 successful + burned = 262,144"
    );
    assert_eq!(
        account.cookie_failures, after.create_failures,
        "N6 cookie burns are exactly the control-counted creation failures"
    );
    fresh_bank_admission_clean("A", &account).expect("N6 fresh bank admits clean");
    assert_eq!(
        account.completed, account.admitted,
        "N6 every admission completes"
    );
    assert_eq!(account.live, 0, "N6 nothing held");
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N6 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N6 gate B balanced");
    let output = driver
        .run_simple(&["callfork", "1"])
        .expect("262145th leader");
    assert!(
        output.status.success(),
        "N6 262145th: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let quota = driver.control(0).expect("control A");
    let quota_account = driver.account(0).expect("account A");
    println!(
        "P11_BANK_N6_quota next={} unavailable={} admitted={}",
        quota.next_ticket, quota.unavailable, quota_account.admitted
    );
    assert_eq!(
        quota.next_ticket, TICKET_LIMIT,
        "N6 quota consumes no ticket"
    );
    assert_eq!(
        quota.unavailable,
        after.unavailable + 1,
        "N6 unavailable +1"
    );
    assert_eq!(
        quota_account.admitted, account.admitted,
        "N6 quota admits nothing"
    );
    assert!(
        driver
            .start_rows_for_slot(0)
            .expect("scan START")
            .is_empty(),
        "N6 no record claims one"
    );
    fresh_bank_admission_clean("A", &quota_account).expect("N6 quota refuses clean");
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N6 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N6 gate B balanced");
    // N16: burst past H before the flip completes yields counted QUOTA
    // refusals, never silent loss or identity claims without a ticket.
    driver.prepare(1).expect("prepare B");
    let output = driver
        .run_simple(&["callfork", "2048"])
        .expect("saturation burst");
    assert!(
        output.status.success(),
        "N16 burst: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let saturated = driver.control(0).expect("control A");
    let saturated_account = driver.account(0).expect("account A");
    println!(
        "P11_BANK_N16 next={} unavailable={} admitted={}",
        saturated.next_ticket, saturated.unavailable, saturated_account.admitted
    );
    assert_eq!(
        saturated.next_ticket, TICKET_LIMIT,
        "N16 burst consumes no ticket"
    );
    assert_eq!(
        saturated.unavailable,
        quota.unavailable + 2048,
        "N16 unavailable delta = refused count"
    );
    assert_eq!(
        saturated_account.admitted, account.admitted,
        "N16 burst admits nothing"
    );
    assert!(
        driver
            .start_rows_for_slot(0)
            .expect("scan START")
            .is_empty(),
        "N16 no record claims one"
    );
    fresh_bank_admission_clean("A", &saturated_account).expect("N16 burst refuses clean");
    driver.flip(1, 2).expect("flip to B");
    let output = driver
        .run_simple(&["callfork", "1"])
        .expect("first B leader");
    assert!(
        output.status.success(),
        "N16 B: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bank_b = driver.control(1).expect("control B");
    assert_eq!(bank_b.next_ticket, 1, "N16 B serves after the flip");
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N16 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N16 gate B balanced");
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N7 cut cell with 262,145 leaders"]
fn privileged_image_bank_cut_262145th_leader_in_b() {
    require_root();
    let mut driver = BankProofDriver::setup("cut", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    for batch in 0..(TICKET_LIMIT - CUT_HEADROOM) / 5120 {
        let output = driver
            .run_simple(&["callfork", "5120"])
            .expect("trigger fill batch");
        assert!(
            output.status.success(),
            "N7 trigger fill batch {batch}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        driver.control(0).expect("control A").next_ticket,
        CUT_TRIGGER,
        "N7 trigger at LIMIT - H"
    );
    driver.prepare(1).expect("prepare B at trigger");
    let output = driver
        .run_simple(&["callfork", "1023"])
        .expect("fill to LIMIT-1");
    assert!(
        output.status.success(),
        "N7 top-up: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        driver.control(0).expect("control A").next_ticket,
        TICKET_LIMIT - 1,
        "N7 A at 262,143"
    );
    let mut held = driver
        .spawn_controlled(&["hold"])
        .expect("spawn held A call");
    held.read_line("ENTERED").expect("held call entered");
    assert_eq!(
        driver.control(0).expect("control A").next_ticket,
        TICKET_LIMIT,
        "N7 held call takes A ticket 262,144"
    );
    let frozen = driver.control(0).expect("control A");
    let frozen_account = driver.account(0).expect("account A");
    driver.flip(1, 2).expect("flip to B");
    let select = driver.select().expect("select");
    assert_eq!(
        (select.bank, select.incarnation),
        (1, 2),
        "N7 SELECT names B incarnation 2"
    );
    let output = driver
        .run_simple(&["callfork", "1"])
        .expect("262145th leader");
    assert!(
        output.status.success(),
        "N7 262145th: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bank_b = driver.control(1).expect("control B");
    let account_b = driver.account(1).expect("account B");
    println!(
        "P11_BANK_N7 b_next={} b_admitted={} a_next={} a_admitted={} a_completed={}",
        bank_b.next_ticket,
        account_b.admitted,
        frozen.next_ticket,
        frozen_account.admitted,
        frozen_account.completed
    );
    assert_eq!(
        bank_b.next_ticket, 1,
        "N7 first allocation after the cut is B ticket 1"
    );
    assert_eq!(
        account_b.admitted, 1,
        "N7 leader 262,145 holds a B identity"
    );
    let check = driver.control(0).expect("control A");
    assert_eq!(
        check.next_ticket, frozen.next_ticket,
        "N7 A.next_ticket unchanged"
    );
    assert_eq!(
        check.unavailable, frozen.unavailable,
        "N7 A unavailable frozen"
    );
    assert_eq!(
        check.create_failures, frozen.create_failures,
        "N7 A failures frozen"
    );
    let check_account = driver.account(0).expect("account A");
    assert_eq!(
        check_account.admitted, frozen_account.admitted,
        "N7 A admissions frozen"
    );
    assert_eq!(
        check_account.completed, frozen_account.completed,
        "N7 A completions frozen pre-release"
    );
    held.release().expect("release held A call");
    let output = held.finish().expect("held call exits");
    assert!(
        output.status.success(),
        "N7 held: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let released = driver.account(0).expect("account A");
    assert_eq!(
        released.completed,
        frozen_account.completed + 1,
        "N7 held return completes through its A route"
    );
    assert_eq!(released.live, 0, "N7 A live back to zero");
    let final_a = driver.account(0).expect("account A");
    let final_b = driver.account(1).expect("account B");
    let burns_a = driver.control(0).expect("control A").create_failures;
    let burns_b = driver.control(1).expect("control B").create_failures;
    println!("P11_BANK_N7_burns a={burns_a} b={burns_b}");
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=A cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        final_a.cookie_failures,
        final_a.seed_failures,
        final_a.start_present,
        final_a.start_insert_failures,
        final_a.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=B cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        final_b.cookie_failures,
        final_b.seed_failures,
        final_b.start_present,
        final_b.start_insert_failures,
        final_b.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    assert_eq!(
        ledger_with_all_burns(final_a.admitted, burns_a, &final_a)
            + ledger_with_all_burns(final_b.admitted, burns_b, &final_b),
        TICKET_LIMIT + 1,
        "N7 bank counts plus counted burns sum to ledger calls"
    );
    assert_eq!(
        final_a.cookie_failures, burns_a,
        "N7 A cookie burns are exactly the control-counted creation failures"
    );
    assert_eq!(
        final_b.cookie_failures, burns_b,
        "N7 B cookie burns are exactly the control-counted creation failures"
    );
    fresh_bank_admission_clean("A", &final_a).expect("N7 A admits clean");
    fresh_bank_admission_clean("B", &final_b).expect("N7 B admits clean");
    assert_eq!(
        final_a.completed + final_b.completed,
        final_a.admitted + final_b.admitted,
        "N7 every admission completes"
    );
    assert_eq!(
        driver.select().expect("SELECT").fixed,
        [1, 2],
        "N7 fixed incarnations ride SELECT"
    );
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N7 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N7 gate B balanced");
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N8 concurrent cut counting cell"]
fn privileged_image_bank_concurrent_cut_counts_once() {
    require_root();
    let multi_possible = crate::attach::multi_functional_probe().is_ok();
    let release = kernel_release();
    let exact = n8_requires_exact_count(multi_possible);
    println!(
        "P11_BANK_N8_class multi_possible={multi_possible} kernel={release} verdict={}",
        if exact { "exact" } else { "conservation" }
    );
    let mut driver = BankProofDriver::setup("concurrent", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    driver.prepare(1).expect("prepare B");
    let mut workers = driver
        .spawn_controlled(&["threads", "4", "10000"])
        .expect("spawn workers");
    workers
        .read_line("HALF")
        .expect("workers reach the barrier");
    let half_a = driver.account(0).expect("account A");
    let half_b = driver.account(1).expect("account B");
    let half_ctl_a = driver.control(0).expect("control A");
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=A cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        half_a.cookie_failures,
        half_a.seed_failures,
        half_a.start_present,
        half_a.start_insert_failures,
        half_a.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=B cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        half_b.cookie_failures,
        half_b.seed_failures,
        half_b.start_present,
        half_b.start_insert_failures,
        half_b.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    if let Some(reason) = n8_capacity_failure("A", "first-half", &half_a, &half_ctl_a) {
        panic!("{reason}");
    }
    let half_failures = counted_admission_failures(&half_a);
    if exact {
        assert_eq!(
            half_a.admitted, 20000,
            "N8 first half exact on A (Multi kernel)"
        );
        assert_eq!(
            half_failures, 0,
            "N8 first half zero counted failures on A (Multi kernel)"
        );
    } else {
        assert!(
            admission_conserved(&half_a, 20000),
            "N8 first half conserved on A: admitted={} failures={half_failures} != 20000 calls (silent admission loss)",
            half_a.admitted
        );
        if half_failures == 0 {
            assert_eq!(half_a.admitted, 20000, "N8 first half exact on A");
        }
    }
    assert_eq!(
        half_a.completed, half_a.admitted,
        "N8 first-half completions match admissions on A"
    );
    assert_eq!(half_b.admitted, 0, "N8 B admits nothing before the cut");
    assert_eq!(
        counted_admission_failures(&half_b),
        0,
        "N8 B refuses nothing before the cut"
    );
    driver.flip(1, 2).expect("cut mid-run");
    for _ in 0..4 {
        workers.release().expect("release one thread");
    }
    let output = workers.finish().expect("workers exit");
    assert!(
        output.status.success(),
        "N8 workers: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let final_a = driver.account(0).expect("account A");
    let final_b = driver.account(1).expect("account B");
    let final_ctl_a = driver.control(0).expect("control A");
    let final_ctl_b = driver.control(1).expect("control B");
    println!(
        "P11_BANK_N8 a_admitted={} a_completed={} b_admitted={} b_completed={} a_live={} b_live={}",
        final_a.admitted,
        final_a.completed,
        final_b.admitted,
        final_b.completed,
        final_a.live,
        final_b.live
    );
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=A cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        final_a.cookie_failures,
        final_a.seed_failures,
        final_a.start_present,
        final_a.start_insert_failures,
        final_a.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=B cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        final_b.cookie_failures,
        final_b.seed_failures,
        final_b.start_present,
        final_b.start_insert_failures,
        final_b.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    if let Some(reason) = n8_capacity_failure("A", "final", &final_a, &final_ctl_a) {
        panic!("{reason}");
    }
    if let Some(reason) = n8_capacity_failure("B", "final", &final_b, &final_ctl_b) {
        panic!("{reason}");
    }
    let fail_a = counted_admission_failures(&final_a);
    let fail_b = counted_admission_failures(&final_b);
    if exact {
        assert_eq!(
            final_a.admitted, 20000,
            "N8 A keeps exactly its half (Multi kernel)"
        );
        assert_eq!(fail_a, 0, "N8 A zero counted failures (Multi kernel)");
        assert_eq!(
            final_b.admitted, 20000,
            "N8 B takes exactly its half (Multi kernel)"
        );
        assert_eq!(fail_b, 0, "N8 B zero counted failures (Multi kernel)");
        assert_eq!(
            final_a.admitted + final_b.admitted,
            40000,
            "N8 exactly 40,000 admitted (Multi kernel)"
        );
    } else {
        assert!(
            admission_conserved(&final_a, 20000),
            "N8 A half conserved: admitted={} failures={fail_a} != 20000 calls (silent admission loss)",
            final_a.admitted
        );
        assert!(
            admission_conserved(&final_b, 20000),
            "N8 B half conserved: admitted={} failures={fail_b} != 20000 calls (silent admission loss)",
            final_b.admitted
        );
        if fail_a == 0 {
            assert_eq!(final_a.admitted, 20000, "N8 A keeps exactly its half");
        }
        if fail_b == 0 {
            assert_eq!(final_b.admitted, 20000, "N8 B takes exactly its half");
        }
        assert_eq!(
            final_a.admitted + fail_a + final_b.admitted + fail_b,
            40000,
            "N8 all 40,000 calls accounted exactly once"
        );
    }
    assert_eq!(
        final_a.completed, final_a.admitted,
        "N8 A completions match admissions"
    );
    assert_eq!(
        final_b.completed, final_b.admitted,
        "N8 B completions match admissions"
    );
    assert_eq!(
        final_a.live + final_b.live,
        0,
        "N8 nothing accepted-but-uncounted"
    );
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N8 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N8 gate B balanced");
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N9 held-return-across-cut cell"]
fn privileged_image_bank_held_return_across_cut() {
    require_root();
    let mut driver = BankProofDriver::setup("held", Backend::Singles).expect("setup");
    driver.attach_entry(Backend::Singles).expect("attach entry");
    let mut held = driver.spawn_controlled(&["hold"]).expect("spawn held call");
    held.read_line("ENTERED").expect("held call entered");
    let live = driver.account(0).expect("account A");
    assert_eq!(live.admitted, 1, "N9 held call admitted on A");
    assert_eq!(live.live, 1, "N9 held call live on A");
    let pid = held.pid() as u64;
    let row = driver
        .start_row((pid << 32) | pid)
        .expect("held START row")
        .expect("row present");
    let route = u64_at(&row, ROUTE_OFF);
    println!(
        "P11_BANK_N9_route route={route:#x} marker={} cookie={} exec={}",
        u64_at(&row, MARKER_OFF),
        u64_at(&row, COOKIE_OFF),
        u64_at(&row, EXEC_OFF)
    );
    assert_eq!(route & ROUTE_VALID, ROUTE_VALID, "N9 route valid");
    assert_eq!(route & ROUTE_BANK, 0, "N9 route names bank A");
    assert_eq!(route & ROUTE_INC_MASK, 1, "N9 route names incarnation 1");
    assert_eq!(u64_at(&row, MARKER_OFF), 0, "N9 marker zero");
    assert_eq!(u64_at(&row, COOKIE_OFF), 1, "N9 row carries ticket 1");
    assert_ne!(u64_at(&row, EXEC_OFF), 0, "N9 row carries live exec id");
    driver.prepare(1).expect("prepare B");
    driver.flip(1, 2).expect("cut under the held call");
    assert!(
        !driver.closed_zero(0).expect("closed-zero check"),
        "N9 A not closed-zero while held"
    );
    assert!(
        driver.reclaim(0).is_err(),
        "N9 A not reclaimable while held"
    );
    held.release().expect("release held call");
    let output = held.finish().expect("held call exits");
    assert!(
        output.status.success(),
        "N9 held: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let done = driver.account(0).expect("account A");
    println!(
        "P11_BANK_N9 admitted={} completed={} live={}",
        done.admitted, done.completed, done.live
    );
    assert_eq!(
        done.completed, 1,
        "N9 held return completes through its A route"
    );
    assert_eq!(done.live, 0, "N9 A live back to zero");
    assert!(
        driver.closed_zero(0).expect("closed-zero check"),
        "N9 release reaches closed-zero"
    );
    driver.reclaim(0).expect("reclaim A after release");
    assert_eq!(driver.gate(0).expect("gate A"), 0, "N9 gate A balanced");
    assert_eq!(driver.gate(1).expect("gate B"), 0, "N9 gate B balanced");
}
