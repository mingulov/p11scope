
#[test]
fn install_slot_never_loads_an_already_loaded_program() {
    // Patched aya refuses load()/load_multi() while the program
    // holds an fd (ProgramError::AlreadyLoaded). install_slot is
    // a pure install: it reads the entry FD that load_bank_progs
    // loaded and sets it into this driver's owner array, so no
    // load-while-loaded is possible by construction (the old
    // plain -> multi -> plain reload sequence is gone: loading
    // one entry both ways in one map instance is refused with
    // EINVAL after verification). Each load_bank_progs arm loads
    // the entry exactly once.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let install_start = source
        .find("fn install_slot")
        .expect("install_slot present");
    let tail = source[install_start..]
        .find("/// Re-install")
        .expect("install_slot end");
    let body = &source[install_start..install_start + tail];
    for op in ["entry.unload()", "entry.load_multi()", "entry.load()"] {
        assert!(
            !body.contains(op),
            "install_slot performs no {op} (pure install, no reload)"
        );
    }
    let bank_start = source
        .find("fn load_bank_progs")
        .expect("load_bank_progs present");
    let bank_body = &source[bank_start..install_start];
    assert!(
        bank_body.contains("Backend::Multi") && bank_body.contains("backend"),
        "load_bank_progs selects the entry load by backend"
    );
    assert_eq!(
        bank_body.matches("entry.load()").count(),
        1,
        "load_bank_progs loads the entry plain exactly once"
    );
    assert_eq!(
        bank_body.matches("entry.load_multi()").count(),
        1,
        "load_bank_progs loads the entry multi exactly once"
    );
    assert!(
        bank_body.contains("birth.load("),
        "load_bank_progs still loads the birth program"
    );
}

#[test]
fn multi_backend_attaches_through_multi_links() {
    // Patched aya's load_multi leaves attach_mode untouched, so
    // probe.attach follows the ELF section (plain uprobe -> Single
    // -> perf-event link), which the kernel refuses with EINVAL for
    // a 48-loaded program. Every multi-loaded program must attach
    // through a real uprobe-multi link (BPF_LINK_CREATE
    // attach_type=48), the way the product does for its twins.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let entry_start = source
        .find("pub fn attach_entry")
        .expect("attach_entry present");
    let ref_start = source
        .find("pub fn attach_ref")
        .expect("attach_ref present");
    let entry_body = &source[entry_start..ref_start];
    let birth_start = source
        .find("pub fn attach_birth")
        .expect("attach_birth present");
    let ref_body = &source[ref_start..birth_start];
    assert_eq!(
        entry_body.matches("load_multi()").count(),
        2,
        "attach_entry multi-loads dispatcher and return"
    );
    assert_eq!(
        entry_body.matches("attach_group").count(),
        2,
        "attach_entry multi-links dispatcher and return"
    );
    assert_eq!(
        ref_body.matches("load_multi()").count(),
        1,
        "attach_ref multi-loads ref"
    );
    assert_eq!(
        ref_body.matches("attach_group").count(),
        1,
        "attach_ref multi-links ref"
    );
    assert!(
        entry_body.contains("probe.attach") || entry_body.contains("ret.attach"),
        "singles path keeps aya attach"
    );
    assert!(
        ref_body.contains("probe.attach"),
        "singles ref keeps aya attach"
    );
}

#[test]
fn sentinel3_counts_ambient_births() {
    // The birth hook stays attached across the cut, so ambient
    // forks during sentinel phase 3 spend B tickets. Phase 3 must
    // count them like the other N12 phases, with test-owned exact
    // and a named stop on shortfall.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let start = source
        .find("Sentinel phase 3")
        .expect("sentinel phase 3 present");
    let tail = source[start..]
        .find("// N4 memlock")
        .expect("sentinel phase 3 end");
    let body = &source[start..start + tail];
    assert!(
        body.contains("ambient_births"),
        "sentinel3 counts ambient births"
    );
    assert!(
        body.contains("phase=sentinel3"),
        "sentinel3 prints its ambient line"
    );
    assert!(
        body.contains("1 + ambient") || body.contains("1+ambient"),
        "sentinel3 expects one test-owned ticket plus ambient"
    );
    assert!(
        body.contains("test-owned") && body.contains("missing during the window"),
        "sentinel3 stops loudly on a test-owned shortfall"
    );
}

#[test]
fn fixture_symbol_file_offset_matches_readelf() {
    // Multi links attach by file offset, not symbol: the helper
    // must translate st_value via its section (st_value - sh_addr
    // + sh_offset), the same translation aya uses for Symbol
    // points. Pinned against readelf LOAD segments (independent
    // of the helper's section walk), not the helper itself.
    let dir = std::env::temp_dir().join(format!("p11-bank-off-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("offset test dir");
    let fixture = super::compile_fixture(&dir).expect("compile fixture");
    let got =
        super::fixture_symbol_file_offset(&fixture, super::TARGET_SYMBOL).expect("file offset");
    let symbols = std::process::Command::new("readelf")
        .args(["-sW"])
        .arg(&fixture)
        .output()
        .expect("readelf runs");
    assert!(symbols.status.success(), "readelf -sW succeeds");
    let mut st_value = None;
    for line in String::from_utf8_lossy(&symbols.stdout).lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.last() == Some(&super::TARGET_SYMBOL) {
            st_value = Some(u64::from_str_radix(fields[1], 16).expect("hex value"));
        }
    }
    let st_value = st_value.expect("readelf names the target");
    let segments = std::process::Command::new("readelf")
        .args(["-lW"])
        .arg(&fixture)
        .output()
        .expect("readelf runs");
    assert!(segments.status.success(), "readelf -lW succeeds");
    let mut text_segment = None;
    for line in String::from_utf8_lossy(&segments.stdout).lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.first() == Some(&"LOAD") && fields.contains(&"R") && fields.contains(&"E") {
            let hex = |field: &str| {
                u64::from_str_radix(field.trim_start_matches("0x"), 16).expect("hex field")
            };
            text_segment = Some((hex(fields[1]), hex(fields[2]), hex(fields[4])));
            break;
        }
    }
    let (seg_off, seg_virt, seg_filesiz) = text_segment.expect("readelf names the text LOAD");
    assert!(
        seg_virt <= st_value && st_value < seg_virt + seg_filesiz,
        "the target lives in the text LOAD"
    );
    let want = st_value - seg_virt + seg_off;
    assert_eq!(got, want, "file offset matches the readelf translation");
    assert_ne!(got, 0, "the offset path is exercised");
    assert!(
        super::fixture_symbol_file_offset(&fixture, "no_such_p11_bank_symbol_xyz").is_err(),
        "missing symbols fail loudly"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn admission_conservation_counts_failures_per_cause() {
    // Conservation over one bank's account values: admitted plus
    // the counted failure buckets must equal the ledger calls.
    // Refuses an uncounted shortfall (silent admission loss) and
    // any over-count; accepts an exact count and a shortfall each
    // of whose causes is counted. One row per bucket.
    let cases: [(u64, u64, u64, u64, u64, u64, bool); 8] = [
        // (admitted, cookie, seed, present, insert, calls, conserved)
        (20000, 0, 0, 0, 0, 20000, true),
        (19999, 1, 0, 0, 0, 20000, true),
        (19999, 0, 1, 0, 0, 20000, true),
        (19999, 0, 0, 1, 0, 20000, true),
        (19999, 0, 0, 0, 1, 20000, true),
        (19998, 1, 0, 0, 1, 20000, true),
        (19999, 0, 0, 0, 0, 20000, false),
        (20000, 0, 0, 0, 1, 20000, false),
    ];
    for (admitted, cookie, seed, present, insert, calls, want) in cases {
        let account = super::BankAccount {
            admitted,
            cookie_failures: cookie,
            seed_failures: seed,
            start_present: present,
            start_insert_failures: insert,
            ..Default::default()
        };
        assert_eq!(
            super::counted_admission_failures(&account),
            cookie + seed + present + insert,
            "every bucket lands in the failure sum"
        );
        assert_eq!(
            super::admission_conserved(&account, calls),
            want,
            "admitted={admitted} cookie={cookie} seed={seed} \
                 present={present} insert={insert} calls={calls}"
        );
    }
}

#[test]
fn decode_account_reads_failure_counters() {
    // The Rust decode must read the five failure words at the C
    // layout offsets (64/72/80/88/96) with the attribution words
    // undisturbed. Distinct values per field, so any swapped or
    // shifted offset fails.
    let mut bytes = [0u8; super::BANK_ACCOUNT_SIZE];
    for (index, slot) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *slot = (index as u64 + 1).to_ne_bytes();
    }
    let account = super::decode_account(&bytes);
    assert_eq!(
        [
            account.admitted,
            account.completed,
            account.live,
            account.faults,
            account.obs_cookie,
            account.obs_ip,
            account.stash_cookie,
            account.stash_ip,
            account.cookie_failures,
            account.seed_failures,
            account.start_present,
            account.start_insert_failures,
            account.start_insert_errno,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        "decode reads the 13-word account in order"
    );
    assert_eq!(super::BANK_ACCOUNT_SIZE, 104, "account value size");
}

#[test]
fn concurrent_cut_asserts_conservation() {
    // N8 races 4 threads x 10,000 calls through concurrent hash-map
    // inserts, which can refuse transiently; the cell must assert
    // conservation (admitted + counted failures == ledger) instead
    // of an exact admitted count, print both banks' failure lines,
    // and fail a shortfall with no counted failure by name.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let start = source
        .find("fn privileged_image_bank_concurrent_cut_counts_once")
        .expect("N8 present");
    let tail = source[start..]
        .find("fn privileged_image_bank_held_return_across_cut")
        .expect("N8 end");
    let body = &source[start..start + tail];
    assert!(
        body.contains("admission_conserved"),
        "N8 asserts conservation, not an exact admitted count"
    );
    assert!(
        body.contains("P11_BANK_ADMISSION_FAILURES"),
        "N8 prints its admission-failure lines"
    );
    assert!(
        body.contains("bank=A") && body.contains("bank=B"),
        "N8 prints both banks"
    );
    assert!(
        body.contains("silent admission loss"),
        "N8 fails an uncounted shortfall by name"
    );
}

#[test]
fn bank_account_carries_failure_counters() {
    // The C account must carry one word per admission-failure
    // cause plus the last START insert errno, growing the value
    // to 104 bytes (Rust decode and the checker shape move with
    // it; the attribution offsets stay put).
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    for field in [
        "u64 cookie_failures;",
        "u64 seed_failures;",
        "u64 start_present;",
        "u64 start_insert_failures;",
        "u64 start_insert_errno;",
    ] {
        assert!(native.contains(field), "C account carries {field}");
    }
    assert!(
        native.contains("sizeof(struct bank_account) == 104"),
        "C account ABI is 104 bytes"
    );
}

#[test]
fn enter_cores_count_every_failure() {
    // No enter-core failure path may return without a counter:
    // every return in p11_bank_enter_a/b is the success return or
    // the counting funnel, and each core funnels each cause (bad
    // task and cookie status share the cookie bucket).
    let native = include_str!("../../../../crates/ebpf/native/image_bank_proof.c");
    let start_a = native
        .find("u32 p11_bank_enter_a(")
        .expect("enter A present");
    let start_b = native
        .find("u32 p11_bank_enter_b(")
        .expect("enter B present");
    let end = native
        .find("u32 p11_bank_complete(")
        .expect("enter cores end");
    for (name, body) in [
        ("enter_a", &native[start_a..start_b]),
        ("enter_b", &native[start_b..end]),
    ] {
        let mut returns = 0u32;
        let mut cursor = 0;
        while let Some(rel) = body[cursor..].find("return ") {
            let at = cursor + rel + "return ".len();
            let tail = &body[at..];
            assert!(
                tail.starts_with("COOKIE_STATUS_OK;") || tail.starts_with("bank_enter_fail("),
                "{name} returns only success or the counting funnel"
            );
            returns += 1;
            cursor = at;
        }
        assert_eq!(returns, 6, "{name} keeps its six returns");
        assert_eq!(
            body.matches("BANK_FAIL_COOKIE").count(),
            2,
            "{name} counts bad-task and cookie-status failures"
        );
        for cause in ["BANK_FAIL_SEED", "BANK_FAIL_PRESENT", "BANK_FAIL_INSERT"] {
            assert_eq!(body.matches(cause).count(), 1, "{name} counts {cause} once");
        }
    }
}

#[test]
fn kernel_release_is_parseable() {
    // Scaffolding for the per-kernel verdict lines: the release
    // reads from the live kernel and parses to a version.
    let release = super::kernel_release();
    assert!(!release.is_empty(), "kernel release is present");
    assert!(
        crate::doctor::parse_major_minor(&release).is_some(),
        "kernel release {release} parses to a version"
    );
}

#[test]
fn n2_count_gate_checks_present_counts() {
    // A present verifier count is checked against the gates on
    // every kernel, old or new.
    for release in ["5.15.221", "6.1.188", "6.6.157", "7.0.0-38-generic"] {
        assert_eq!(
            super::n2_count_gate("p11_bank_disp_enter", Some(2366), release),
            Ok(super::N2Gate::Check(2366)),
            "present count checked on {release}"
        );
    }
}

#[test]
fn n2_count_gate_is_load_only_on_515() {
    // 5.15 has no `verified_insns` in program info: an absent
    // count there is explicitly load-only, never a silent pass.
    assert_eq!(
        super::n2_count_gate("p11_bank_disp_enter", None, "5.15.221"),
        Ok(super::N2Gate::LoadOnly),
        "absent count is load-only on 5.15"
    );
}

#[test]
fn n2_count_gate_fails_named_where_counts_exist() {
    // An absent count on a kernel that provides `verified_insns`
    // (5.16+, including 6.1/6.6/host) fails named; an unparsable
    // release fails closed the same way.
    for release in ["6.1.188", "6.6.157", "7.0.0-38-generic", "unknown"] {
        let outcome = super::n2_count_gate("p11_bank_disp_enter", None, release);
        assert!(
            outcome.is_err(),
            "absent count fails on {release}: {outcome:?}"
        );
        let reason = outcome.expect_err("absent count fails");
        assert!(
            reason.contains("p11_bank_disp_enter"),
            "failure names the root: {reason}"
        );
    }
}

#[test]
fn n2_cells_name_load_only_roots() {
    // The N2 cell must route every root through the count gate
    // and print one named line per load-only root.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let start = source
        .find("fn privileged_image_bank_verifier_stats")
        .expect("N2 present");
    let tail = source[start..]
        .find("fn privileged_image_bank_exhaustion_262144_then_quota")
        .expect("N2 end");
    let body = &source[start..start + tail];
    assert!(
        body.contains("n2_count_gate"),
        "N2 routes every root through the count gate"
    );
    assert!(
        body.contains("verifier-count=unavailable load-only"),
        "N2 prints the named load-only line"
    );
}

#[test]
fn n8_multi_probe_success_means_exact_count() {
    // On uprobe_multi kernels the N8 verdict is exact: the
    // functional probe's success selects it, never a version.
    assert!(
        super::n8_requires_exact_count(true),
        "a successful multi probe means the exact N8 verdict"
    );
}

#[test]
fn n8_probe_failure_means_conservation() {
    // Where the multi probe fails (older kernels), N8 keeps the
    // conservation verdict with per-cause buckets.
    assert!(
        !super::n8_requires_exact_count(false),
        "a failed multi probe means the conservation N8 verdict"
    );
}

#[test]
fn n8_capacity_failure_names_map_full_inserts() {
    // A START insert refused with E2BIG is the bank map full at
    // its declared worst case: a capacity failure on every
    // kernel. Other errnos and clean accounts are not capacity.
    let control = super::BankControl {
        limit: super::TICKET_LIMIT,
        next_ticket: 1,
        ..Default::default()
    };
    let full = super::BankAccount {
        admitted: 19999,
        start_insert_failures: 1,
        start_insert_errno: (-(libc::E2BIG as i64)) as u64,
        ..Default::default()
    };
    let reason = super::n8_capacity_failure("A", "final", &full, &control)
        .expect("E2BIG insert is a capacity failure");
    assert!(
        reason.contains("capacity") && reason.contains("bank A"),
        "capacity names its cause and bank: {reason}"
    );
    let busy = super::BankAccount {
        start_insert_errno: (-(libc::EBUSY as i64)) as u64,
        ..full
    };
    assert_eq!(
        super::n8_capacity_failure("A", "final", &busy, &control),
        None,
        "a transient errno is not a capacity failure"
    );
    assert_eq!(
        super::n8_capacity_failure("A", "final", &super::BankAccount::default(), &control),
        None,
        "a clean account is not a capacity failure"
    );
}

#[test]
fn n8_capacity_failure_names_ticket_saturation() {
    // Tickets saturated at the 262,144 limit means the per-bank
    // maps are full at the declared worst case: any counted
    // failure there is capacity, failing closed (the seed errno
    // is unrecorded). Saturation alone, without a failure, and
    // race failures below the limit, are not capacity.
    let saturated = super::BankControl {
        limit: super::TICKET_LIMIT,
        next_ticket: super::TICKET_LIMIT,
        ..Default::default()
    };
    let room = super::BankControl {
        next_ticket: 1,
        ..saturated
    };
    for (cookie, seed) in [(1, 0), (0, 1)] {
        let account = super::BankAccount {
            admitted: 19999,
            cookie_failures: cookie,
            seed_failures: seed,
            ..Default::default()
        };
        assert!(
            super::n8_capacity_failure("B", "final", &account, &saturated).is_some(),
            "saturation plus cookie={cookie} seed={seed} is capacity"
        );
        assert_eq!(
            super::n8_capacity_failure("B", "final", &account, &room),
            None,
            "the same failures below the limit are not capacity"
        );
    }
    assert_eq!(
        super::n8_capacity_failure("B", "final", &super::BankAccount::default(), &saturated),
        None,
        "saturation without a failure is not a capacity failure"
    );
}

#[test]
fn n8_cell_branches_verdict_on_multi_probe() {
    // The N8 cell must decide its verdict from the multi
    // functional probe, print its class, and apply the capacity
    // rule before either verdict.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let start = source
        .find("fn privileged_image_bank_concurrent_cut_counts_once")
        .expect("N8 present");
    let tail = source[start..]
        .find("fn privileged_image_bank_held_return_across_cut")
        .expect("N8 end");
    let body = &source[start..start + tail];
    assert!(
        body.contains("multi_functional_probe"),
        "N8 decides its class from the multi probe"
    );
    assert!(
        body.contains("P11_BANK_N8_class"),
        "N8 prints its verdict class"
    );
    assert!(
        body.contains("n8_requires_exact_count"),
        "N8 branches exact vs conservation on the probe"
    );
    assert!(
        body.contains("n8_capacity_failure"),
        "N8 applies the capacity rule"
    );
}

#[test]
fn n4_tables_figure_matches_plan() {
    // The computed second-bank figure and its +-5% band, pinned
    // as values: 88x262144+72x262144+2x16x262144 = 50331648.
    assert_eq!(super::n4_second_bank_tables_figure(), 50331648);
    assert_eq!(super::n4_second_bank_tables_floor(), 47815065);
    assert_eq!(super::n4_second_bank_tables_budget(), 52848230);
}

#[test]
fn n4_htab_class_follows_kernel_release() {
    // Only kernels whose fdinfo reports htab usage (6.6+ with
    // measured evidence) take the two-sided band; 5.15, the
    // unmeasured 6.1, and unparsable releases stay upper-only.
    assert!(!super::kernel_reports_htab_usage("5.15.221"));
    assert!(!super::kernel_reports_htab_usage("6.1.188"));
    assert!(super::kernel_reports_htab_usage("6.6.157"));
    assert!(super::kernel_reports_htab_usage("7.0.0-38-generic"));
    assert!(!super::kernel_reports_htab_usage("unknown"));
}

#[test]
fn n4_tables_band_binds_both_sides() {
    // The band admits the computed figure and its edges; it refuses
    // above-budget and below-floor sums, including the measured 5.15
    // static footprint and the old-scale figure and host tables,
    // which now sit far below the floor.
    for measured in [47815065, 50331648, 52848230] {
        assert!(
            super::n4_tables_within_band(measured),
            "band admits {measured}"
        );
    }
    for measured in [
        47815064,
        52848231,
        524288 + 262144,
        3145728,
        1704832 + 1442688,
        1704960 + 1442816,
    ] {
        assert!(
            !super::n4_tables_within_band(measured),
            "band refuses {measured}"
        );
    }
}

#[test]
fn n4_cell_asserts_lower_bound_on_htab_kernels() {
    // The N4 cell must branch on the kernel's fdinfo accounting:
    // the two-sided band where htab usage is reported, upper
    // bound only with a named static-footprint note below.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let start = source
        .find("fn privileged_image_bank_fork_burn_sentinel")
        .expect("N4 present");
    let tail = source[start..]
        .find("fn privileged_image_bank_second_rollover")
        .expect("N4 end");
    let body = &source[start..start + tail];
    assert!(
        body.contains("kernel_reports_htab_usage"),
        "N4 branches on the kernel's fdinfo accounting"
    );
    assert!(
        body.contains("n4_second_bank_tables_floor"),
        "N4 asserts the lower bound on htab kernels"
    );
    assert!(
        body.contains("P11_BANK_N4_static_accounting"),
        "N4 prints the static-accounting note below"
    );
}

#[test]
fn ledger_with_all_burns_sums_admitted_and_every_counted_burn() {
    // N6/N7 conservation must count every burn the per-cause
    // buckets name: a ticket burned in any of them is reported,
    // not lost.
    let plain = super::BankAccount {
        admitted: 16384,
        ..Default::default()
    };
    assert_eq!(super::ledger_with_all_burns(16384, 0, &plain), 16384);
    let buckets = super::BankAccount {
        admitted: 16383,
        ..Default::default()
    };
    assert_eq!(
        super::ledger_with_all_burns(16383, 1, &buckets),
        16384,
        "creation burn"
    );
    let seed = super::BankAccount {
        admitted: 16383,
        seed_failures: 1,
        ..Default::default()
    };
    assert_eq!(
        super::ledger_with_all_burns(16383, 0, &seed),
        16384,
        "seed burn"
    );
    let present = super::BankAccount {
        admitted: 16383,
        start_present: 1,
        ..Default::default()
    };
    assert_eq!(
        super::ledger_with_all_burns(16383, 0, &present),
        16384,
        "present burn"
    );
    let insert = super::BankAccount {
        admitted: 16383,
        start_insert_failures: 1,
        ..Default::default()
    };
    assert_eq!(
        super::ledger_with_all_burns(16383, 0, &insert),
        16384,
        "insert burn"
    );
    let combined = super::BankAccount {
        admitted: 16380,
        seed_failures: 1,
        start_present: 1,
        start_insert_failures: 1,
        ..Default::default()
    };
    assert_eq!(
        super::ledger_with_all_burns(16380, 1, &combined),
        16384,
        "combined burns"
    );
}

#[test]
fn tickets_conserved_rejects_silent_drop() {
    // A dropped admission with no counted burn must never
    // conserve: the quiescence poll spins to its deadline and the
    // checkpoint asserts fail by name. An over-count fails closed
    // like a shortfall.
    let control = super::BankControl {
        next_ticket: 16384,
        ..Default::default()
    };
    let exact = super::BankAccount {
        admitted: 16384,
        ..Default::default()
    };
    assert!(
        super::tickets_conserved(&exact, &control),
        "exact count conserves"
    );
    let dropped = super::BankAccount {
        admitted: 16383,
        ..Default::default()
    };
    assert!(
        !super::tickets_conserved(&dropped, &control),
        "silent drop never conserves"
    );
    let over = super::BankAccount {
        admitted: 16384,
        seed_failures: 1,
        ..Default::default()
    };
    assert!(
        !super::tickets_conserved(&over, &control),
        "over-count never conserves"
    );
}

#[test]
fn bank_quiescent_needs_live_zero_and_conservation() {
    let control = super::BankControl {
        next_ticket: 16384,
        ..Default::default()
    };
    let live = super::BankAccount {
        admitted: 16384,
        live: 1,
        ..Default::default()
    };
    assert!(
        !super::bank_quiescent(&live, &control),
        "live ref blocks quiescence"
    );
    let short = super::BankAccount {
        admitted: 16383,
        ..Default::default()
    };
    assert!(
        !super::bank_quiescent(&short, &control),
        "shortfall blocks quiescence"
    );
    let exact = super::BankAccount {
        admitted: 16384,
        ..Default::default()
    };
    assert!(
        super::bank_quiescent(&exact, &control),
        "exact count is quiescent"
    );
    let burned = super::BankAccount {
        admitted: 16383,
        seed_failures: 1,
        ..Default::default()
    };
    assert!(
        super::bank_quiescent(&burned, &control),
        "reported burns do not block quiescence"
    );
}

#[test]
fn poll_bank_until_quiescent_returns_fresh_reads() {
    // The poll must re-read until quiescent and hand the
    // checkpoint the latest reads, not the first ones.
    let control = super::BankControl {
        next_ticket: 2,
        ..Default::default()
    };
    let unq = super::BankAccount {
        admitted: 1,
        live: 1,
        ..Default::default()
    };
    let mid = super::BankAccount {
        admitted: 1,
        ..Default::default()
    };
    let done = super::BankAccount {
        admitted: 2,
        ..Default::default()
    };
    let script = [unq, mid, done];
    let mut reads = 0;
    let ((account, _), quiesced) = super::poll_bank_until_quiescent(
        || {
            let step = script[reads.min(2)];
            reads += 1;
            (step, control)
        },
        std::time::Duration::from_secs(30),
    );
    assert!(quiesced, "quiescent reads stop the poll");
    assert_eq!(reads, 3, "the poll re-reads until quiescent");
    assert_eq!(account.admitted, 2, "the checkpoint gets the latest reads");
}

#[test]
fn poll_bank_until_quiescent_gives_up_after_deadline() {
    // A stuck live ref or silent shortfall must come back with
    // the final reads and quiesced=false so the checkpoint
    // asserts fail by name; the wait never passes a loss through.
    let control = super::BankControl {
        next_ticket: 16384,
        ..Default::default()
    };
    let stuck = super::BankAccount {
        admitted: 16383,
        live: 1,
        ..Default::default()
    };
    let mut reads = 0;
    let ((account, _), quiesced) = super::poll_bank_until_quiescent(
        || {
            reads += 1;
            (stuck, control)
        },
        std::time::Duration::ZERO,
    );
    assert!(!quiesced, "a stuck bank never quiesces");
    assert_eq!(reads, 1, "an expired deadline reads once and gives up");
    assert_eq!(
        (account.admitted, account.live),
        (16383, 1),
        "final reads reach the asserts"
    );
}

#[test]
fn n6_checkpoint_waits_for_quiescence_and_conserves_all_burns() {
    // The host-only 262143/262144 flake: the N6 checkpoint must poll
    // for quiescence with a bounded deadline, print every counted
    // bucket, and conserve over all of them; a silent shortfall or
    // stuck live ref fails by name after the deadline.
    let source = crate::test_support::split_sources::read("src/attach/image_bank_proof.rs");
    let start = source
        .find("fn privileged_image_bank_exhaustion_262144_then_quota")
        .expect("N6 present");
    let tail = source[start..]
        .find("fn privileged_image_bank_cut_262145th_leader_in_b")
        .expect("N6 end");
    let body = &source[start..start + tail];
    assert!(
        body.contains("poll_bank_until_quiescent"),
        "N6 polls for quiescence before reading"
    );
    assert!(
        body.contains("ledger_with_all_burns"),
        "N6 conserves over every counted burn"
    );
    assert!(
        body.contains("P11_BANK_ADMISSION_FAILURES"),
        "N6 prints its admission-failure line"
    );
    assert!(
        body.contains("cookie_failures"),
        "N6 names the cookie burn relation"
    );
    assert!(
        body.contains("P11_BANK_N6_quiesce"),
        "N6 records the quiescence outcome"
    );
}
