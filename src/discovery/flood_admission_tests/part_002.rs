
/// The per-window oracle rejects a stall and names its mix: mix 1's
/// window loses 4 GetSlotInfo calls (a missing suffix), so the mix-1
/// equation fails while the mix-0 equation still holds.
#[test]
fn mix_oracle_rejects_a_stall_and_names_its_mix() {
    let child = |t_ms: u64, k: u64, counts: &[(&str, u64)]| DrivenChild {
        t_ms,
        k,
        provider: String::new(),
        counts: counts
            .iter()
            .map(|(name, count)| (name.to_string(), *count))
            .collect(),
    };
    let children = vec![
        child(1000, 10, &[("slotlist", 11), ("getinfo", 10)]),
        child(61_000, 11, &[("slotlist", 1), ("getslotinfo", 11)]),
    ];
    let observed = BTreeMap::from([
        ("C_GetInfo".to_string(), 10),
        ("C_GetSlotList".to_string(), 2 + 10),
        ("C_GetSlotInfo".to_string(), 7),
        ("C_GetTokenInfo".to_string(), 0),
    ]);
    let error = check_mix_exclusive(&children, &observed).expect_err("the stall must fail");
    assert!(
        error.contains("C_GetSlotInfo") && error.contains("mix-1"),
        "the failure names the stalled mix: {error}"
    );
}

/// The per-window oracle enforces the mix contract the totals-only
/// oracle cannot see: the review's cancellation shape (GetInfo 30/33
/// restated as 31/32, total 63 preserved) keeps the aggregate total
/// exact, but the restated ledger drives GetInfo outside mix 0, so
/// the mix check fails while the totals recomputation passes.
#[test]
fn mix_oracle_rejects_cancellation_the_totals_oracle_misses() {
    let child = |t_ms: u64, k: u64, counts: &[(&str, u64)]| DrivenChild {
        t_ms,
        k,
        provider: String::new(),
        counts: counts
            .iter()
            .map(|(name, count)| (name.to_string(), *count))
            .collect(),
    };
    // Window A is mix 0, window B is mix 1; the restated ledger moves
    // one GetInfo call from B to A.
    let children = vec![
        child(1000, 10, &[("slotlist", 32), ("getinfo", 31)]),
        child(61_000, 11, &[("slotlist", 1), ("getinfo", 32)]),
    ];
    let observed = BTreeMap::from([
        ("C_GetInfo".to_string(), 63),
        ("C_GetSlotList".to_string(), 2 + 31),
        ("C_GetSlotInfo".to_string(), 0),
        ("C_GetTokenInfo".to_string(), 0),
    ]);
    // Totals-only: 31 + 32 == 63, blind to the restatement.
    let total: u64 = children
        .iter()
        .map(|child| child.counts.get("getinfo").copied().unwrap_or(0))
        .sum();
    assert_eq!(total, observed["C_GetInfo"]);
    // Per-mix: window B must not drive GetInfo at all.
    let error = check_mix_exclusive(&children, &observed).expect_err("the restatement must fail");
    assert!(
        error.contains("not mix-0-exclusive"),
        "the failure names the contract breach: {error}"
    );
}

/// Coverage the flood cell requires of its driver ledger: nonzero
/// calls in at least two distinct per-minute windows and through both
/// provider paths (direct copy and bind-mounted alias). Long runs
/// reuse mixes every third minute; the per-mix oracle already
/// qualifies each mix total, so the guard counts distinct windows,
/// not distinct mixes. Returns the first coverage gap.
fn check_flood_coverage(
    children: &[DrivenChild],
    direct: &std::path::Path,
    alias: &std::path::Path,
) -> Result<(), String> {
    let mut windows = std::collections::BTreeSet::new();
    let mut direct_calls = 0u64;
    let mut alias_calls = 0u64;
    for child in children {
        let calls: u64 = child.counts.values().sum();
        if calls == 0 {
            continue;
        }
        windows.insert(child.k);
        if std::path::Path::new(&child.provider) == direct {
            direct_calls += calls;
        } else if std::path::Path::new(&child.provider) == alias {
            alias_calls += calls;
        }
    }
    if windows.len() < 2 {
        return Err(format!(
            "flood coverage: {} driven window(s) with calls, need at least two",
            windows.len()
        ));
    }
    if direct_calls == 0 || alias_calls == 0 {
        return Err(format!(
            "flood coverage: {direct_calls} direct-path calls and {alias_calls} alias-path calls, need nonzero on both aliases"
        ));
    }
    Ok(())
}

/// Characterization of the coverage gap the flood-coverage guard
/// closes: a ledger driving a single window passes the per-mix
/// oracle — the undriven mixes assert zero and hold. This passing
/// test pins today's oracle behavior; the guard above (wired into
/// the cell, not the oracle) is what rejects a one-window run.
#[test]
fn mix_oracle_accepts_a_single_window_ledger_without_coverage() {
    let child = |t_ms: u64, k: u64, counts: &[(&str, u64)]| DrivenChild {
        t_ms,
        k,
        provider: String::new(),
        counts: counts
            .iter()
            .map(|(name, count)| (name.to_string(), *count))
            .collect(),
    };
    // One window (mix 0): two children, 10 rounds each. Nothing else.
    let children = vec![
        child(1000, 10, &[("slotlist", 11), ("getinfo", 10)]),
        child(2000, 10, &[("slotlist", 11), ("getinfo", 10)]),
    ];
    let observed = BTreeMap::from([
        ("C_GetInfo".to_string(), 20),
        ("C_GetSlotList".to_string(), 2 + 20),
        ("C_GetSlotInfo".to_string(), 0),
        ("C_GetTokenInfo".to_string(), 0),
    ]);
    assert_eq!(
        check_mix_exclusive(&children, &observed),
        Ok(()),
        "one window passes the mix oracle: the coverage guard must reject it instead"
    );
}

/// The coverage guard accepts two driven windows across both paths.
#[test]
fn flood_coverage_accepts_two_windows_across_both_paths() {
    let direct = std::path::Path::new("/cell/libflood.so");
    let alias = std::path::Path::new("/cell/libflood-alias.so");
    let child = |t_ms: u64, k: u64, provider: &std::path::Path| DrivenChild {
        t_ms,
        k,
        provider: provider.display().to_string(),
        counts: BTreeMap::from([
            ("init".to_string(), 1),
            ("slotlist".to_string(), 2),
            ("getinfo".to_string(), 1),
        ]),
    };
    let children = vec![
        child(1000, 10, direct),
        child(2000, 10, alias),
        child(61_000, 11, direct),
        child(62_000, 11, alias),
    ];
    assert_eq!(check_flood_coverage(&children, direct, alias), Ok(()));
}

/// The coverage guard rejects a single driven window, however many
/// children it ran and on however many paths.
#[test]
fn flood_coverage_rejects_a_single_window() {
    let direct = std::path::Path::new("/cell/libflood.so");
    let alias = std::path::Path::new("/cell/libflood-alias.so");
    let child = |t_ms: u64, provider: &std::path::Path| DrivenChild {
        t_ms,
        k: 10,
        provider: provider.display().to_string(),
        counts: BTreeMap::from([("init".to_string(), 1), ("getinfo".to_string(), 5)]),
    };
    let children = vec![child(1000, direct), child(2000, alias), child(3000, direct)];
    let error = check_flood_coverage(&children, direct, alias).expect_err("one window must fail");
    assert!(
        error.contains("window"),
        "the failure names the missing window: {error}"
    );
}

/// The coverage guard rejects two windows driven through one path
/// only: the split-domain shape needs both aliases.
#[test]
fn flood_coverage_rejects_a_single_path() {
    let direct = std::path::Path::new("/cell/libflood.so");
    let alias = std::path::Path::new("/cell/libflood-alias.so");
    let child = |t_ms: u64, k: u64| DrivenChild {
        t_ms,
        k,
        provider: direct.display().to_string(),
        counts: BTreeMap::from([("init".to_string(), 1), ("getinfo".to_string(), 5)]),
    };
    let children = vec![child(1000, 10), child(61_000, 11)];
    let error = check_flood_coverage(&children, direct, alias).expect_err("one path must fail");
    assert!(
        error.contains("alias") || error.contains("path"),
        "the failure names the missing path: {error}"
    );
}

/// The coverage guard accepts long runs whose mixes repeat: four
/// driven windows across both paths qualify however the mixes alias.
#[test]
fn flood_coverage_accepts_repeated_mixes_on_long_runs() {
    let direct = std::path::Path::new("/cell/libflood.so");
    let alias = std::path::Path::new("/cell/libflood-alias.so");
    let child = |t_ms: u64, k: u64, provider: &std::path::Path| DrivenChild {
        t_ms,
        k,
        provider: provider.display().to_string(),
        counts: BTreeMap::from([("init".to_string(), 1), ("getinfo".to_string(), 3)]),
    };
    // K = 10..13 reuses mix 0 in the fourth window; coverage counts
    // windows, while the per-mix oracle qualifies each mix total.
    let children = vec![
        child(1000, 10, direct),
        child(61_000, 11, alias),
        child(121_000, 12, direct),
        child(181_000, 13, alias),
    ];
    assert_eq!(check_flood_coverage(&children, direct, alias), Ok(()));
}

#[test]
#[ignore = "privileged: flood-admission --system short-lived exact-count cell"]
fn privileged_profile_system_flood_shortlived_exact_per_window() {
    use crate::fixture_guard::DieWithParent as _;
    // SAFETY: reading the effective uid has no preconditions.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run as root via scripts/run-privileged-lib-tests.sh"
    );
    let dur_s = env_usize("P11SCOPE_FLOOD_DUR_S", 120) as u64;
    let nway = env_usize("P11SCOPE_FLOOD_NWAY", 6);
    let hold_ms = env_usize("P11SCOPE_FLOOD_HOLD_MS", 200) as u64;
    let churn_us = env_usize("P11SCOPE_FLOOD_CHURN_US", 100).to_string();
    assert!(
        dur_s >= 120,
        "the cell floods for at least 120 s to drive two per-minute windows"
    );
    assert!((1..=32).contains(&nway), "sane flood concurrency");

    let dir = tempfile::tempdir().expect("cell dir");
    // Ext4-loop vehicle: the provider copy lives on a private ext4
    // mount while the alias below lands in the cell dir, so the alias
    // bind crosses filesystems. Default runs keep both in the cell dir.
    let ext4: Option<(tempfile::TempDir, Ext4Loop)> = if env_flag("P11SCOPE_FLOOD_EXT4_LOOP") {
        let backing = tempfile::tempdir().expect("ext4 backing dir");
        let mounted = Ext4Loop::create(backing.path());
        assert_fstype_ext4(&mounted.mount);
        Some((backing, mounted))
    } else {
        None
    };
    let provider_dir: &Path = ext4
        .as_ref()
        .map(|(_, mounted)| mounted.mount.as_path())
        .unwrap_or(dir.path());
    let provider = unique_provider_copy(provider_dir);
    let conf = init_token(dir.path());
    // Split-domain shape (addendum d): a bind-mounted alias of the
    // same file, so half the children map the provider through a
    // second mount view even on single-domain filesystems. Held for
    // the whole cell; the anchor and churn stay on the direct path.
    let (_alias_guard, alias) = bind_provider_alias(dir.path(), &provider);
    let child_bin = build_c(dir.path(), "flood-child", CHILD_C);
    let anchor_bin = build_c(dir.path(), "flood-anchor", ANCHOR_C);
    let churn_bin = build_c(dir.path(), "flood-churn", CHURN_C);

    // Apparatus check: one child must report COUNTS through the full
    // run-kill-reap cycle (it never exits by itself).
    assert!(
        run_child(&child_bin, &provider, &conf, 2, Duration::ZERO, 0).is_some(),
        "apparatus child reports COUNTS"
    );

    // Anchor first: mapped before the capture starts so the initial
    // scan learns the provider and attach settles before counted
    // children. Held to capture end so its slots stay active.
    let mut anchor = GuardedChild(
        Command::new(&anchor_bin)
            .arg(&provider)
            .env("SOFTHSM2_CONF", &conf)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .expect("spawn the anchor"),
    );
    {
        use std::io::BufRead as _;
        let stdout = anchor.0.stdout.take().expect("anchor stdout");
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("anchor prints its mapping");
        assert!(
            line.starts_with("ANCHOR pid="),
            "anchor mapped pre-capture: {line:?}"
        );
    }

    // Observer + churn. The driver deadline is measured from the
    // OBSERVER start: ready wait and settle consume capture time, so
    // a driver-relative margin would overrun the capture tail.
    let out = dir.path().join("out.json");
    let obs_start = Instant::now();
    let mut observer = Command::new(observer_binary())
        .env("SOFTHSM2_CONF", &conf)
        .args([
            "profile",
            "--system",
            "--module",
            provider.to_str().expect("utf8 module"),
            "--duration",
            &format!("{dur_s}s"),
            "-v",
            "-o",
        ])
        .arg(&out)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .die_with_parent()
        .spawn()
        .expect("spawn the observer");
    let mut observer_stderr = observer.stderr.take().expect("observer stderr");
    wait_ready(&mut observer, &mut observer_stderr);
    std::thread::sleep(Duration::from_secs(5));
    let churn = GuardedChild(
        Command::new(&churn_bin)
            .arg(&provider)
            .arg(&churn_us)
            .env("SOFTHSM2_CONF", &conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .expect("spawn churn"),
    );

    // Driver: NWAY worker threads spawn SIGKILL children with a
    // per-minute K signature until the deadline margin (12 s before
    // capture end, measured from the observer start). Each worker
    // loops spawn-wait-hold-kill-reap; panics propagate through joins.
    // Children alternate between the direct provider path and its
    // bind-mounted alias, so both mount views churn together.
    let start = Instant::now();
    let end = obs_start + Duration::from_secs(dur_s.saturating_sub(12));
    let hold = Duration::from_millis(hold_ms);
    let (ledger_tx, ledger_rx) = std::sync::mpsc::channel::<Option<DrivenChild>>();
    let child_bin = &child_bin;
    let provider = &provider;
    let alias = &alias;
    let conf = &conf;
    let child_seq = std::sync::atomic::AtomicU64::new(0);
    std::thread::scope(|scope| {
        for _ in 0..nway {
            let ledger_tx = ledger_tx.clone();
            let child_seq = &child_seq;
            scope.spawn(move || {
                while Instant::now() < end {
                    let k = 10 + start.elapsed().as_secs() / 60;
                    let t_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let seq = child_seq.fetch_add(1, Ordering::Relaxed);
                    let path = if seq.is_multiple_of(2) {
                        provider
                    } else {
                        alias
                    };
                    let driven = run_child(child_bin, path, conf, k, hold, t_ms);
                    ledger_tx
                        .send(driven)
                        .expect("the ledger receiver outlives workers");
                }
            });
        }
        drop(ledger_tx);
    });
    let mut children: Vec<DrivenChild> = Vec::new();
    let mut warns = 0u64;
    for driven in ledger_rx {
        match driven {
            Some(child) => children.push(child),
            None => warns += 1,
        }
    }
    assert_eq!(warns, 0, "{warns} flood children failed");
    assert!(
        !children.is_empty(),
        "the driver ran no children in {dur_s}s"
    );
    children.sort_by_key(|child| child.t_ms);
    eprintln!("flood cell: drove {} children", children.len());
    // Coverage gate: two driven windows across both aliases, or the
    // per-window oracle below could pass vacuously — a short or
    // slow-start run drives a single mix whose empty siblings assert
    // zero. Fail loudly here instead of weakening the oracle.
    check_flood_coverage(&children, provider, alias).unwrap_or_else(|gap| {
        panic!(
            "flood cell coverage: {gap} ({} children drove)",
            children.len()
        )
    });
    drop(churn);

    let status = wait_bounded(&mut observer, dur_s + 120).expect("the observer exits");
    assert_eq!(status.code(), Some(0), "profile exits 0");
    drop(anchor);
    // The profile is written and every child reaped: release the ext4
    // loop mount explicitly and prove it is gone (Drop still detaches
    // on panic paths, like `BindMount`).
    if let Some((_, ext4loop)) = &ext4 {
        ext4loop.unmount();
        assert!(
            !ext4loop.is_mounted(),
            "the ext4 loop mount at {} leaked; umount it by hand",
            ext4loop.mount.display()
        );
        eprintln!("flood cell: ext4 loop mount released");
    }
    let capture_end_ms = obs_start.elapsed().as_millis() as u64;
    let driver_start_ms = u64::try_from(start.duration_since(obs_start).as_millis()).unwrap();
    // Persist the profile and ledgers beside the runner's per-test
    // evidence dir when provided, so failures keep their artifacts
    // after the cell tempdir is reaped.
    if let Ok(evidence) = std::env::var("P11SCOPE_TASK4_EVIDENCE_DIR") {
        let evidence = PathBuf::from(evidence);
        let _ = std::fs::copy(&out, evidence.join("flood-profile.json"));
        let mut ledger = format!(
            "children={} driver_start_ms={driver_start_ms} capture_end_ms={capture_end_ms}\n",
            children.len(),
        );
        for child in &children {
            ledger.push_str(&format!(
                "CHILD t_ms={} k={} mix={} via={} getinfo={} slotlist={} getslotinfo={} gettokeninfo={}\n",
                child.t_ms,
                child.k,
                window_mix(child.k),
                child.provider,
                child.counts.get("getinfo").copied().unwrap_or(0),
                child.counts.get("slotlist").copied().unwrap_or(0),
                child.counts.get("getslotinfo").copied().unwrap_or(0),
                child.counts.get("gettokeninfo").copied().unwrap_or(0),
            ));
        }
        let _ = std::fs::write(evidence.join("flood-driver.log"), ledger);
    }
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("profile exists"))
            .expect("the profile parses");

    // Ground truth: the flood children (the anchor makes zero calls).
    let mut expected: BTreeMap<String, u64> = BTreeMap::new();
    for child in &children {
        for (name, count) in &child.counts {
            *expected.entry(name.clone()).or_insert(0) += count;
        }
    }
    // Driver ledger names vs profile function names.
    let rename = |name: &str| match name {
        "init" => "C_Initialize",
        "gfl" => "C_GetFunctionList",
        "slotlist" => "C_GetSlotList",
        "getinfo" => "C_GetInfo",
        "getslotinfo" => "C_GetSlotInfo",
        "gettokeninfo" => "C_GetTokenInfo",
        other => panic!("unknown ledger name: {other}"),
    };
    let sha = record_sha256_any(&profile, &[provider.as_path(), alias.as_path()]);
    let observed = function_calls(&profile, &sha);
    let observed_getinfo = observed.get("C_GetInfo").copied().unwrap_or(0);
    let (matched, break_t_ms, break_k) = break_prefix(&children, observed_getinfo);
    let diagnosis = format!(
        "children={} driver_start_ms={driver_start_ms} \
         capture_end_ms={capture_end_ms} observed_getinfo={observed_getinfo} \
         matched_prefix={matched}/{} break_t_ms={break_t_ms} break_k={break_k}",
        children.len(),
        children.len(),
    );
    eprintln!("flood cell: {diagnosis}");
    for (name, want) in &expected {
        let function = rename(name);
        eprintln!(
            "flood cell: {function} expected={want} observed={}",
            observed.get(function).copied().unwrap_or(0)
        );
    }
    // Per-endpoint break attribution: each mix owns distinct
    // endpoints, so a stall's missing suffix names its mix (and, for
    // short captures, its minute) here.
    for (name, function) in [
        ("getinfo", "C_GetInfo"),
        ("slotlist", "C_GetSlotList"),
        ("getslotinfo", "C_GetSlotInfo"),
        ("gettokeninfo", "C_GetTokenInfo"),
    ] {
        let (at, at_t_ms, at_k) = break_prefix_for(
            &children,
            name,
            observed.get(function).copied().unwrap_or(0),
        );
        eprintln!(
            "flood cell: {function} break matched_prefix={at}/{} break_t_ms={at_t_ms} break_k={at_k}",
            children.len()
        );
    }
    // Per-window oracle: each mix's observed endpoint totals against
    // the driver ledger for that mix's windows. A missing call in one
    // window cannot cancel an extra call in another mix's window —
    // the other mix never drives that endpoint.
    check_mix_exclusive(&children, &observed)
        .unwrap_or_else(|mismatch| panic!("per-window exact counts ({diagnosis}): {mismatch}"));
    // Inits first: whole missing callers (stall/overrun shape) vs
    // partial call loss read differently in the diagnosis above.
    assert_eq!(
        observed.get("C_Initialize").copied().unwrap_or(0),
        expected.get("init").copied().unwrap_or(0),
        "exact count for C_Initialize ({diagnosis})"
    );
    for (name, want) in &expected {
        let function = rename(name);
        assert_eq!(
            observed.get(function).copied().unwrap_or(0),
            *want,
            "exact count for {function} ({diagnosis})"
        );
    }
    let ledger_names: BTreeMap<String, u64> = expected
        .iter()
        .map(|(name, count)| (rename(name).to_string(), *count))
        .collect();
    let spurious: u64 = observed
        .iter()
        .filter(|(name, _)| !ledger_names.contains_key(*name))
        .map(|(_, calls)| calls)
        .sum();
    assert_eq!(spurious, 0, "no calls outside the ledger: {observed:?}");
    assert_eq!(
        profile
            .get("evidence")
            .and_then(|evidence| evidence.get("event_loss"))
            .and_then(|loss| loss.as_u64()),
        Some(0),
        "no event loss"
    );
    // Stall fingerprint: our provider copy's key is unique to this
    // cell, so any ambiguity row is our group rejected mid-capture
    // (the pre-fix stall shape: ambiguous identity, retired slots).
    let ambiguous = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("skipped"))
        .and_then(|skipped| skipped.as_array())
        .map(|skipped| {
            skipped
                .iter()
                .filter(|skip| {
                    skip.get("reason")
                        .and_then(|reason| reason.as_str())
                        .is_some_and(|reason| reason.contains("physical identity is ambiguous"))
                })
                .count()
        })
        .unwrap_or(0);
    assert_eq!(ambiguous, 0, "no ambiguity rows on the fixed code");
    // The anchor is held to capture end: no slot is retired. Every
    // slot is either active or never semantically verified (functions
    // the workload never calls); the pre-fix code retires them all
    // mid-capture (active 0) when the flood's teardown races reject
    // the proven group.
    let evidence = profile.get("evidence").expect("evidence");
    let slots = evidence.get("slots").and_then(|slots| slots.as_u64());
    let active = evidence
        .get("active_slots")
        .and_then(|slots| slots.as_u64());
    let unverified = evidence
        .get("semantic_unverified_slots")
        .and_then(|slots| slots.as_u64());
    let slots = slots.expect("evidence.slots");
    let active = active.expect("evidence.active_slots");
    let unverified = unverified.expect("evidence.semantic_unverified_slots");
    assert_eq!(
        active + unverified,
        slots,
        "no slot retired: every slot is active or never verified"
    );
}
