
fn cell_d_inner(workload: &R071Workload, observer: &Path) -> Result<()> {
    const TAG: &str = "R071D";
    use std::os::unix::fs::MetadataExt as _;

    // One file, two views across filesystems: the provider copy lives
    // on a private ext4 loop mount (orig/) and is bind-mounted into the
    // workload dir (bind/). Both paths name the same kernel file (proven
    // by fstat); the cross-filesystem bind reproduces the ext4 domain
    // split. Declared ext4-before-bind so Drops release bind-first.
    let ext4 = Ext4Loop::create(workload.dir.path(), TAG)?;
    ensure!(
        ext4.is_mounted(),
        "{TAG}: FIXTURE: the ext4 loop mount did not appear"
    );
    let orig = ext4.mount.join("orig");
    std::fs::create_dir(&orig)?;
    let bind = workload.path("d-bind");
    std::fs::create_dir(&bind)?;
    let orig_provider = orig.join("libsofthsm2-copy.so");
    std::fs::copy(&workload.provider_copy, &orig_provider)?;
    ensure!(
        sha256_file(&orig_provider)? == workload.provider_sha256,
        "{TAG}: FIXTURE: orig copy hash mismatch"
    );
    // Both views share this inode (proven by fstat below); the verdict
    // scopes to it, never to the workload copy's inode.
    let orig_ino = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&orig_provider)?.ino()
    };
    let mount = BindMount::bind(&orig, &bind, TAG)?;
    ensure!(
        mount.is_mounted(),
        "{TAG}: FIXTURE: the bind mount did not appear"
    );
    let bind_provider = bind.join("libsofthsm2-copy.so");
    let orig_meta = std::fs::metadata(&orig_provider)?;
    let bind_meta = std::fs::metadata(&bind_provider)?;
    ensure!(
        orig_meta.dev() == bind_meta.dev() && orig_meta.ino() == bind_meta.ino(),
        "{TAG}: FIXTURE: the two views are not one file: {orig_meta:?} vs {bind_meta:?}"
    );
    println!(
        "{TAG} two views of one file: {} <-> {}",
        orig_provider.display(),
        bind_provider.display()
    );
    let views = [orig_provider, bind_provider];
    let view_strs: Vec<String> = views
        .iter()
        .map(|path| path.display().to_string())
        .collect();

    let anchor_out = workload.path("anchor.out");
    let mut anchor = LoggedChild::spawn(
        "anchor",
        workload.bin("r071_anchor")?,
        &[view_strs[0].as_str()],
        &[],
        &anchor_out,
        &workload.conf,
    )?;
    anchor.wait_for_prefix("ANCHOR ", Duration::from_secs(30))?;
    let obs_start = Instant::now();
    let mut obs = Observer::spawn(
        workload,
        observer,
        "profile",
        &[],
        D_DURATION_S,
        "r071d-profile.json",
        TAG,
    )?;
    obs.wait_for("capturing:", Duration::from_secs(120), TAG)?;
    println!("{TAG} observer capturing, settle 5s");
    std::thread::sleep(Duration::from_secs(5));
    let churn_out = workload.path("churn.out");
    let mut churn = LoggedChild::spawn(
        "churn",
        workload.bin("r071_churn")?,
        &[view_strs[0].as_str(), &D_CHURN_US.to_string()],
        &[],
        &churn_out,
        &workload.conf,
    )?;
    churn.wait_for_prefix("CHURN ", Duration::from_secs(30))?;
    println!("{TAG} churn pid={}", churn.pid());
    let loop_start = Instant::now();
    let loop_end = obs_start + Duration::from_secs(D_DURATION_S.saturating_sub(8));
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    for name in [
        "C_Initialize",
        "C_GetFunctionList",
        "C_GetSlotList",
        "C_GetInfo",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
    ] {
        totals.insert(name.to_string(), 0);
    }
    let mut n = 0u64;
    let mut burst = 0u64;
    while n < D_FIXED_CHILDREN && Instant::now() < loop_end {
        if obs.child.try_wait()?.is_some() {
            anyhow::bail!(
                "{TAG}: the observer exited mid-loop: {}",
                obs.evidence("exited")
            );
        }
        burst += 1;
        let mins = loop_start.elapsed().as_secs() / 60;
        let k = D_K0 + mins.min(20);
        let mut batch = Vec::with_capacity(D_NWAY);
        for slot in 0..D_NWAY {
            // Alternate views per slot, rotating each burst so both views
            // see every timing position.
            let view = &view_strs[(slot + burst as usize) % view_strs.len()];
            let out = workload.path(&format!("d{burst}s{slot}.out"));
            let child = LoggedChild::spawn(
                &format!("d{burst}s{slot}"),
                workload.bin("r071_flood_child")?,
                &[view.as_str(), &k.to_string(), &D_MIB.to_string()],
                &[],
                &out,
                &workload.conf,
            )?;
            batch.push(child);
        }
        let mut batch_counts = Vec::with_capacity(D_NWAY);
        for child in batch.iter_mut() {
            child.wait_for_prefix("READY ", Duration::from_secs(180))?;
            child.wait_for_prefix("COUNTS ", Duration::from_secs(120))?;
            let counts = parse_counts_line(&child.line_with_prefix("COUNTS ").unwrap_or_default());
            ensure!(
                counts.get("failed").copied().unwrap_or(1) == 0
                    && counts.get("init").copied().unwrap_or(0) == 1
                    && counts.get("slotlist").copied().unwrap_or(0) == 1 + k
                    && counts.get("getinfo").copied().unwrap_or(0) == k
                    && counts.get("getslotinfo").copied().unwrap_or(0) == k
                    && counts.get("gettokeninfo").copied().unwrap_or(0) == k,
                "{TAG}: FIXTURE: {} unhealthy for K={k}: {counts:?}: {}",
                child.tag,
                child.diagnostics()
            );
            batch_counts.push(counts);
        }
        if D_HOLD_MS > 0 {
            std::thread::sleep(Duration::from_millis(D_HOLD_MS));
        }
        for child in batch.iter_mut() {
            child.kill_and_wait()?;
        }
        for counts in &batch_counts {
            n += 1;
            *totals.get_mut("C_Initialize").unwrap() += 1;
            *totals.get_mut("C_GetFunctionList").unwrap() += 1;
            *totals.get_mut("C_GetSlotList").unwrap() += counts["slotlist"];
            *totals.get_mut("C_GetInfo").unwrap() += counts["getinfo"];
            *totals.get_mut("C_GetSlotInfo").unwrap() += counts["getslotinfo"];
            *totals.get_mut("C_GetTokenInfo").unwrap() += counts["gettokeninfo"];
        }
    }
    println!("{TAG} bursts={burst} children={n}");
    ensure!(
        n >= 800,
        "{TAG}: FIXTURE: the flood drove {n} children, below the 800 bar"
    );
    obs.wait_exit(Duration::from_secs(D_DURATION_S + 120), TAG)?;
    churn.kill_and_wait()?;
    anchor.kill_and_wait()?;
    mount.unmount(TAG)?;
    ensure!(
        !mount.is_mounted(),
        "{TAG}: FIXTURE: the bind mount at {} leaked; umount it by hand",
        mount.target.display()
    );
    ext4.unmount(TAG)?;
    ensure!(
        !ext4.is_mounted(),
        "{TAG}: FIXTURE: the ext4 loop mount at {} leaked; umount it by hand",
        ext4.mount.display()
    );
    println!("{TAG} bind and ext4 loop mounts released");
    let doc = obs.report()?;
    assert_profile_exact(TAG, &doc, &totals, &workload.provider_sha256, orig_ino)
}

// ---------------------------------------------------------------------------
// Unprivileged unit tests for the cell parsers and budgets.
// ---------------------------------------------------------------------------

#[test]
fn counts_line_parses_counters_and_ignores_junk() {
    let counts = parse_counts_line("COUNTS init=1 slotlist=11 getinfo=10 failed=0");
    assert_eq!(counts.get("init"), Some(&1));
    assert_eq!(counts.get("slotlist"), Some(&11));
    assert_eq!(counts.get("getinfo"), Some(&10));
    assert_eq!(counts.get("failed"), Some(&0));
    assert!(!counts.contains_key("COUNTS"));
    let empty = parse_counts_line("READY hello");
    assert!(empty.is_empty());
}

#[test]
fn profile_totals_scope_to_one_file_and_skip_forwarding() {
    let doc = serde_json::json!({
        "functions": [
            {"names": ["C_Initialize"], "calls": 5, "errors": 0,
             "forwarding_layer": false, "module": {"sha256": "owned", "ino": 11}},
            {"names": ["C_GetSlotList"], "calls": 50, "errors": 0,
             "forwarding_layer": false, "module": {"sha256": "owned", "ino": 11}},
            {"names": ["C_Initialize"], "calls": 100, "errors": 1,
             "forwarding_layer": false, "module": {"sha256": "ambient", "ino": 22}},
            {"names": ["C_Initialize"], "calls": 1000, "errors": 0,
             "forwarding_layer": false, "module": {"sha256": "owned", "ino": 33}},
            {"names": ["C_Initialize"], "calls": 7, "errors": 0,
             "forwarding_layer": true, "module": {"sha256": "owned", "ino": 11}},
        ]
    });
    // Same-sha sister files stay out: only the owned inode counts.
    let scoped = profile_fn_totals_scoped(&doc, "owned", 11);
    assert_eq!(scoped.get("C_Initialize"), Some(&(5, 0)));
    assert_eq!(scoped.get("C_GetSlotList"), Some(&(50, 0)));
}

fn verdict_doc(rows: serde_json::Value, slots: u64, active: u64) -> serde_json::Value {
    serde_json::json!({
        "functions": rows,
        "evidence": {"slots": slots, "active_slots": active, "completeness": "PARTIAL",
                      "skipped": [], "scheduling": {}},
    })
}

#[test]
fn verdict_passes_exact_with_zero_count_noise() {
    let doc = verdict_doc(
        serde_json::json!([
            {"names": ["C_Initialize"], "calls": 5, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 11}},
            {"names": ["C_GetSlotList"], "calls": 0, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 11}},
            {"names": ["C_Initialize"], "calls": 99, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 33}},
        ]),
        139,
        68,
    );
    let mut driver = BTreeMap::new();
    driver.insert("C_Initialize".to_string(), 5);
    assert_profile_exact("R071T", &doc, &driver, "owned", 11).unwrap();
}

#[test]
fn verdict_fails_on_mismatch_and_on_nonzero_extras() {
    let mut driver = BTreeMap::new();
    driver.insert("C_Initialize".to_string(), 5);
    let miss = verdict_doc(
        serde_json::json!([
            {"names": ["C_Initialize"], "calls": 4, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 11}},
        ]),
        68,
        68,
    );
    let error = assert_profile_exact("R071T", &miss, &driver, "owned", 11).unwrap_err();
    assert!(error.to_string().contains("UNNAMED LOSS"), "{error}");
    let extra = verdict_doc(
        serde_json::json!([
            {"names": ["C_Initialize"], "calls": 5, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 11}},
            {"names": ["C_GetInfo"], "calls": 3, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 11}},
        ]),
        68,
        68,
    );
    let error = assert_profile_exact("R071T", &extra, &driver, "owned", 11).unwrap_err();
    assert!(
        error.to_string().contains("unexpected owned endpoints"),
        "{error}"
    );
    // Sister-file rows (same bytes, other inode) never join the verdict.
    let scoped = verdict_doc(
        serde_json::json!([
            {"names": ["C_Initialize"], "calls": 5, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 11}},
            {"names": ["C_GetInfo"], "calls": 3, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 33}},
        ]),
        139,
        68,
    );
    assert_profile_exact("R071T", &scoped, &driver, "owned", 11).unwrap();
}

#[test]
fn verdict_fails_when_the_whole_view_stopped() {
    let mut driver = BTreeMap::new();
    driver.insert("C_Initialize".to_string(), 5);
    let doc = verdict_doc(
        serde_json::json!([
            {"names": ["C_Initialize"], "calls": 5, "errors": 0, "forwarding_layer": false,
             "module": {"sha256": "owned", "ino": 11}},
        ]),
        68,
        0,
    );
    let error = assert_profile_exact("R071T", &doc, &driver, "owned", 11).unwrap_err();
    assert!(error.to_string().contains("0 active slots"), "{error}");
}

#[test]
fn inventory_child_shape_accepts_exact_k_rounds() {
    let good = parse_counts_line(
        "COUNTS init=1 slotlist=11 getinfo=10 getslotinfo=10 gettokeninfo=10 finalize=1 failed=0",
    );
    assert!(inv_counts_healthy(&good, 10));
    assert!(!inv_counts_healthy(&good, 11));
    let failed = parse_counts_line(
        "COUNTS init=1 slotlist=11 getinfo=10 getslotinfo=10 gettokeninfo=10 finalize=1 failed=1",
    );
    assert!(!inv_counts_healthy(&failed, 10));
}

#[test]
fn cell_durations_fit_the_five_minute_budget() {
    for (name, duration_s) in [
        ("a", A_DURATION_S),
        ("b", B_DURATION_S),
        ("c", C_DURATION_S),
        ("d", D_DURATION_S),
    ] {
        // Cell (d) carries the fixed-852 acceptance bar: its window
        // must fit 284 bursts at campaign-load rates, past the
        // 5-minute budget the other cells keep.
        let budget = if name == "d" { 560 } else { 285 };
        assert!(
            duration_s <= budget,
            "cell {name} observer duration {duration_s}s exceeds its {budget}s budget with setup"
        );
    }
    assert!(
        u64::from(A_HOLDER_POLLS) * A_HOLDER_POLL_MS / 1000 + A_QUIET_S + 15 < A_DURATION_S,
        "the cell (a) holder must finish its polls inside the capture"
    );
    const {
        assert!(
            C_WAIT_S + C_LINGER_S + 5 < C_END_MARGIN_S,
            "the cell (c) end margin must exceed the child life"
        );
    }
}

/// A planted cell (c) report: departed 7499 of driver 7542, the
/// missing 43 sitting in module-level `unbound_use` with one
/// reason code, one host pid and one exe. Schema-shaped: the folded
/// caller lives only in `departed_use.identities[]` (exited callers
/// leave top-level `callers[]`), and the witness gap carries no pid
/// (its tgid publishes only as `pid_host` in `unbound_use`).
fn planted_shortlived_mismatch_doc() -> serde_json::Value {
    serde_json::json!({
        "callers": [
            {"id": "c2", "pid": 999,
             "image": {"exe": {"path": "/usr/bin/ambient"}}},
        ],
        "modules": [
            {"id": "m1",
             "identity": {"inode": 11, "sha256": "owned"},
             "departed_use": {
                 "entries": {"count": 7499},
                 "callers": 163,
                 "edges": 162,
                 "identities": [
                     {"caller": "c1", "pid": 101, "incarnation": 1,
                      "exec_observed": false},
                 ],
             },
             "unbound_use": {
                 "first_ns": 1,
                 "rows": 5,
                 "reasons": {"caller_exited": 5},
                 "entries": 43,
                 "images": 1,
                 "images_saturated": false,
                 "pids": [{"pid_host": 1234, "first_call_ns": 2}],
                 "pids_dropped": 0,
                 "executables": [
                     {"exe": "/pool/short_007", "pid_host": 1234,
                      "first_call_ns": 2, "calls_at_least": 43},
                 ],
             }},
        ],
        "edges": [
            {"caller": "c2", "module": "m1",
             "entries": {"count": 0,
                         "coverage": {"state": "done", "reason": "-"}}},
        ],
        "gaps": [
            {"caller": null, "module": "m1", "pid": null,
             "subject": "used by an unidentified caller image",
             "reason": "caller_exited", "repeats": 1},
        ],
        "gaps_suppressed": 0,
    })
}

#[test]
fn shortlived_stream_bucket_names_the_unbound_miss() {
    let doc = planted_shortlived_mismatch_doc();
    let (owned, module_id) = inventory_owned_module(&doc, "owned", 11).unwrap();
    assert_eq!(module_id, "m1");
    assert_eq!(r071c_unbound_entries(owned), 43);
    assert_eq!(r071c_bucket(7542, 7499, 43), "unbound_use");
    assert_eq!(r071c_bucket(7542, 7499, 12), "unbound_use_partial");
    assert_eq!(r071c_bucket(7542, 7499, 0), "unnamed");
    assert_eq!(r071c_bucket(7542, 7542, 0), "exact");
    assert_eq!(r071c_bucket(7542, 7600, 0), "overcount");
    let line = r071c_bucket_line(162, 7542, 7499, 163, 0, owned);
    assert!(line.contains("bucket=unbound_use "), "{line}");
    assert!(line.contains("missing=43"), "{line}");
    assert!(line.contains("caller_exited"), "{line}");
    assert!(line.contains("1234"), "{line}");
    assert!(line.contains("/pool/short_007"), "{line}");
}

#[test]
fn shortlived_stream_failure_evidence_writes_every_slice() {
    let doc = planted_shortlived_mismatch_doc();
    let (owned, module_id) = inventory_owned_module(&doc, "owned", 11).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let evdir = tmp.path().join("ev");
    let driver_log = tmp.path().join("driver.log");
    std::fs::write(
        &driver_log,
        "CHILD n=1 k=10 expected=43 pid=1234 exe=/pool/short_007 init=1\n",
    )
    .unwrap();
    let observer_log = tmp.path().join("observer.log");
    std::fs::write(
        &observer_log,
        "p11scope: pass 0: line\np11scope: pass 1: line\n",
    )
    .unwrap();
    write_r071c_failure_evidence(
        "R071T",
        &evdir,
        &doc,
        owned,
        &module_id,
        &driver_log,
        &observer_log,
        162,
        7542,
        7499,
        163,
        0,
    );
    for name in [
        "r071c-verdict.json",
        "r071c-owned-module.json",
        "r071c-owned-edges.json",
        "r071c-callers.json",
        "r071c-gaps.json",
        "r071c-driver.log",
        "r071c-observer-tail.log",
    ] {
        assert!(evdir.join(name).exists(), "{name} missing");
    }
    let verdict: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(evdir.join("r071c-verdict.json")).unwrap())
            .unwrap();
    assert_eq!(verdict["bucket"], serde_json::Value::from("unbound_use"));
    assert_eq!(verdict["missing"], serde_json::Value::from(43));
    assert_eq!(verdict["children"], serde_json::Value::from(162));
    assert_eq!(verdict["departed_callers"], serde_json::Value::from(163));
    let owned_ev: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(evdir.join("r071c-owned-module.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        owned_ev["unbound_use"]["reasons"]["caller_exited"],
        serde_json::Value::from(5)
    );
    assert_eq!(
        owned_ev["departed_use"]["entries"]["count"],
        serde_json::Value::from(7499)
    );
    let callers: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(evdir.join("r071c-callers.json")).unwrap())
            .unwrap();
    assert_eq!(callers["total_callers"], serde_json::Value::from(1));
    // Only the live-edged caller is a live record; the folded
    // departed caller rides the typed identities section instead.
    assert_eq!(callers["kept"], serde_json::Value::from(1));
    assert_eq!(callers["wanted"], serde_json::json!(["c1", "c2"]));
    assert_eq!(
        callers["departed_identities_total"],
        serde_json::Value::from(1)
    );
    assert_eq!(
        callers["departed_identities"][0]["caller"],
        serde_json::Value::from("c1")
    );
    assert_eq!(
        callers["departed_identities"][0]["pid"],
        serde_json::Value::from(101)
    );
    let gaps: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(evdir.join("r071c-gaps.json")).unwrap())
            .unwrap();
    assert_eq!(
        gaps["gaps"][0]["subject"],
        serde_json::Value::from("used by an unidentified caller image")
    );
    // Witness gaps never carry a pid; the tgid publishes as pid_host.
    assert!(gaps["gaps"][0]["pid"].is_null(), "{}", gaps["gaps"][0]);
    assert_eq!(
        owned_ev["unbound_use"]["executables"][0]["pid_host"],
        serde_json::Value::from(1234)
    );
    let driver = std::fs::read_to_string(evdir.join("r071c-driver.log")).unwrap();
    assert!(driver.contains("pid=1234 exe=/pool/short_007"), "{driver}");
    let tail = std::fs::read_to_string(evdir.join("r071c-observer-tail.log")).unwrap();
    assert!(tail.contains("pass 1"), "{tail}");
}

#[test]
fn shortlived_stream_failure_evidence_stays_bounded() {
    assert_eq!(cap_json_array_len(&mut Vec::new(), 4), (0, 0));
    let mut three = vec![
        serde_json::Value::from(1),
        serde_json::Value::from(2),
        serde_json::Value::from(3),
    ];
    assert_eq!(cap_json_array_len(&mut three, 4), (3, 3));
    assert_eq!(cap_json_array_len(&mut three, 2), (2, 3));
    // A loaded-runner flood of ambient records collapses to the caps
    // with totals, through the real writer. The owned module's witness
    // gap sits LAST, past the budget: relevance must still retain it.
    let mut doc = planted_shortlived_mismatch_doc();
    let owned_gap = doc["gaps"][0].clone();
    let mut gaps: Vec<serde_json::Value> = (0..5000)
        .map(|n| serde_json::json!({"subject": "ambient", "repeats": 1, "pid": n}))
        .collect();
    gaps.push(owned_gap);
    doc["gaps"] = serde_json::Value::from(gaps);
    let edges: Vec<serde_json::Value> = (0..5000)
        .map(|_| {
            serde_json::json!({"caller": "c2", "module": "m1",
                               "entries": {"count": 0}})
        })
        .collect();
    doc["edges"] = serde_json::Value::from(edges);
    let identities: Vec<serde_json::Value> = (0..5000)
        .map(|n| serde_json::json!({"caller": "c1", "pid": n}))
        .collect();
    doc["modules"][0]["departed_use"]["identities"] = serde_json::Value::from(identities);
    let (owned, module_id) = inventory_owned_module(&doc, "owned", 11).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let evdir = tmp.path().join("ev");
    let driver_log = tmp.path().join("driver.log");
    std::fs::write(&driver_log, "CHILD n=1\n").unwrap();
    let observer_log = tmp.path().join("observer.log");
    std::fs::write(&observer_log, "x\n").unwrap();
    write_r071c_failure_evidence(
        "R071T",
        &evdir,
        &doc,
        owned,
        &module_id,
        &driver_log,
        &observer_log,
        162,
        7542,
        7499,
        163,
        0,
    );
    let gaps: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(evdir.join("r071c-gaps.json")).unwrap())
            .unwrap();
    assert_eq!(gaps["total"], serde_json::Value::from(5001));
    assert_eq!(
        gaps["kept"],
        serde_json::Value::from(R071C_EVIDENCE_MAX_GAPS)
    );
    assert_eq!(
        gaps["dropped"],
        serde_json::Value::from(5001 - R071C_EVIDENCE_MAX_GAPS)
    );
    assert_eq!(gaps["witness_total"], serde_json::Value::from(1));
    assert_eq!(gaps["witness_kept"], serde_json::Value::from(1));
    assert_eq!(gaps["relevant_total"], serde_json::Value::from(0));
    assert_eq!(gaps["relevant_kept"], serde_json::Value::from(0));
    let kept = gaps["gaps"].as_array().unwrap();
    assert_eq!(kept.len(), R071C_EVIDENCE_MAX_GAPS);
    // The decisive module gap survives the flood, first in line.
    assert_eq!(
        kept[0]["subject"],
        serde_json::Value::from("used by an unidentified caller image")
    );
    assert_eq!(kept[0]["module"], serde_json::Value::from("m1"));
    let edges: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(evdir.join("r071c-owned-edges.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(edges["total"], serde_json::Value::from(5000));
    assert_eq!(
        edges["edges"].as_array().unwrap().len(),
        R071C_EVIDENCE_MAX_EDGES
    );
    let owned_ev: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(evdir.join("r071c-owned-module.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        owned_ev["departed_use"]["identities"]
            .as_array()
            .unwrap()
            .len(),
        R071C_EVIDENCE_MAX_IDENTITIES
    );
    assert_eq!(
        owned_ev["departed_use"]["evidence_identities_total"],
        serde_json::Value::from(5000)
    );
}

#[test]
fn shortlived_stream_evidence_env_name_is_pinned() {
    // The privileged runner exports exactly this name; any other
    // spelling silently disables the whole bundle.
    assert_eq!(R071C_EVIDENCE_DIR_ENV, "P11SCOPE_TASK4_EVIDENCE_DIR");
}

/// The planted mismatch with a nonzero live edge: departed 7499,
/// live 7, so every forwarded scalar is distinct.
fn planted_shortlived_finish_doc() -> serde_json::Value {
    let mut doc = planted_shortlived_mismatch_doc();
    doc["edges"][0]["entries"]["count"] = serde_json::Value::from(7);
    doc
}

fn planted_shortlived_finish_logs(tmp: &Path) -> (PathBuf, PathBuf) {
    let driver_log = tmp.join("driver.log");
    std::fs::write(
        &driver_log,
        "CHILD n=1 k=10 expected=43 pid=1234 exe=/pool/short_007 DRIVER-MARKER\n",
    )
    .unwrap();
    let observer_log = tmp.join("observer.log");
    std::fs::write(&observer_log, "p11scope: pass 0: OBSERVER-MARKER\n").unwrap();
    (driver_log, observer_log)
}

#[test]
fn shortlived_stream_finish_writes_bundle_and_fails_on_mismatch() {
    let _env = R071C_ENV_LOCK.lock().unwrap();
    let doc = planted_shortlived_finish_doc();
    let (owned, module_id) = inventory_owned_module(&doc, "owned", 11).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let (driver_log, observer_log) = planted_shortlived_finish_logs(tmp.path());
    let evdir = tmp.path().join("ev");
    let _restore = RestoreEvidenceDirEnv::set(&evdir);
    let error = finish_r071c_count(
        "R071T",
        &doc,
        owned,
        &module_id,
        &driver_log,
        &observer_log,
        162,
        7542,
    )
    .unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("COUNT MISMATCH (bucket=unbound_use)"),
        "{message}"
    );
    assert!(message.contains("children=162"), "{message}");
    assert!(message.contains("departed_callers=163"), "{message}");
    assert!(message.contains("missing=36"), "{message}");
    for name in [
        "r071c-verdict.json",
        "r071c-owned-module.json",
        "r071c-owned-edges.json",
        "r071c-callers.json",
        "r071c-gaps.json",
        "r071c-driver.log",
        "r071c-observer-tail.log",
    ] {
        assert!(evdir.join(name).exists(), "{name} missing");
    }
    let verdict: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(evdir.join("r071c-verdict.json")).unwrap())
            .unwrap();
    assert_eq!(verdict["tag"], serde_json::Value::from("R071T"));
    assert_eq!(verdict["children"], serde_json::Value::from(162));
    assert_eq!(verdict["expected"], serde_json::Value::from(7542));
    assert_eq!(verdict["departed"], serde_json::Value::from(7499));
    assert_eq!(verdict["departed_callers"], serde_json::Value::from(163));
    assert_eq!(verdict["live"], serde_json::Value::from(7));
    assert_eq!(verdict["counted"], serde_json::Value::from(7506));
    assert_eq!(verdict["missing"], serde_json::Value::from(36));
    assert_eq!(verdict["bucket"], serde_json::Value::from("unbound_use"));
    // Each log lands in its own file: swaps and copies-to-both fail.
    let driver = std::fs::read_to_string(evdir.join("r071c-driver.log")).unwrap();
    assert!(driver.contains("DRIVER-MARKER"), "{driver}");
    assert!(!driver.contains("OBSERVER-MARKER"), "{driver}");
    let tail = std::fs::read_to_string(evdir.join("r071c-observer-tail.log")).unwrap();
    assert!(tail.contains("OBSERVER-MARKER"), "{tail}");
    assert!(!tail.contains("DRIVER-MARKER"), "{tail}");
    let owned_ev: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(evdir.join("r071c-owned-module.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        owned_ev["unbound_use"]["entries"],
        serde_json::Value::from(43)
    );
    let gaps: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(evdir.join("r071c-gaps.json")).unwrap())
            .unwrap();
    assert_eq!(
        gaps["gaps"][0]["subject"],
        serde_json::Value::from("used by an unidentified caller image")
    );
}

#[test]
fn shortlived_stream_finish_writes_bundle_on_overcount() {
    let _env = R071C_ENV_LOCK.lock().unwrap();
    let doc = planted_shortlived_finish_doc();
    let (owned, module_id) = inventory_owned_module(&doc, "owned", 11).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let (driver_log, observer_log) = planted_shortlived_finish_logs(tmp.path());
    let evdir = tmp.path().join("ev");
    let _restore = RestoreEvidenceDirEnv::set(&evdir);
    // Counted 7506 against driver 7490: an overcount still fails and
    // still writes the bundle (the `!=` guard has no exact side here).
    let error = finish_r071c_count(
        "R071T",
        &doc,
        owned,
        &module_id,
        &driver_log,
        &observer_log,
        162,
        7490,
    )
    .unwrap_err();
    assert!(error.to_string().contains("counted 7506"), "{error}");
    let verdict: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(evdir.join("r071c-verdict.json")).unwrap())
            .unwrap();
    assert_eq!(verdict["bucket"], serde_json::Value::from("overcount"));
    assert_eq!(verdict["counted"], serde_json::Value::from(7506));
}

#[test]
fn shortlived_stream_finish_passes_exact_without_writing() {
    let _env = R071C_ENV_LOCK.lock().unwrap();
    let doc = planted_shortlived_finish_doc();
    let (owned, module_id) = inventory_owned_module(&doc, "owned", 11).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let (driver_log, observer_log) = planted_shortlived_finish_logs(tmp.path());
    let evdir = tmp.path().join("ev");
    let _restore = RestoreEvidenceDirEnv::set(&evdir);
    finish_r071c_count(
        "R071T",
        &doc,
        owned,
        &module_id,
        &driver_log,
        &observer_log,
        162,
        7506,
    )
    .unwrap();
    assert!(!evdir.exists());
}

#[test]
fn shortlived_stream_finish_fails_without_writing_when_unset() {
    let _env = R071C_ENV_LOCK.lock().unwrap();
    let doc = planted_shortlived_finish_doc();
    let (owned, module_id) = inventory_owned_module(&doc, "owned", 11).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let (driver_log, observer_log) = planted_shortlived_finish_logs(tmp.path());
    let _restore = RestoreEvidenceDirEnv::cleared();
    let error = finish_r071c_count(
        "R071T",
        &doc,
        owned,
        &module_id,
        &driver_log,
        &observer_log,
        162,
        7542,
    )
    .unwrap_err();
    // A missing evidence dir never turns a mismatch into a pass.
    assert!(error.to_string().contains("COUNT MISMATCH"), "{error}");
    let mut leftovers = Vec::new();
    for entry in std::fs::read_dir(tmp.path()).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.starts_with("r071c-") {
            leftovers.push(name);
        }
    }
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// This file's own source, for the cell-activation pin (see the
/// `host_btf` self-pin idiom), read through the split-source helper
/// so the pin follows file moves.
fn r071c_cell_file() -> &'static str {
    crate::test_support::split_sources::read("src/regress071_privileged_tests.rs")
}

/// The `cell_c_inner` body, between its signature and the next
/// banner comment.
fn cell_c_inner_body() -> &'static str {
    r071c_cell_file()
        .split_once("\nfn cell_c_inner(workload: &R071Workload, observer: &Path) -> Result<()> {")
        .expect("cell_c_inner exists")
        .1
        .split_once("\n// ---")
        .expect("cell_c_inner ends before the next banner")
        .0
}

/// The activation contract on the extracted cell body: exactly one
/// finish call, as the unconditional tail with the pinned argument
/// order; no env spelling and no direct writer call in the cell.
fn check_cell_c_activation(body: &str) -> Result<(), String> {
    if body.matches("finish_r071c_count(").count() != 1 {
        return Err("the cell must call finish_r071c_count exactly once".to_string());
    }
    // The tail statement is everything after the last `;`: the call
    // takes no semicolons, so bypass wrappers and removals reshape it.
    let tail = body.rsplit(';').next().unwrap_or("");
    let flat: String = tail.split_whitespace().collect::<Vec<_>>().join(" ");
    let pinned = "finish_r071c_count( TAG, &doc, owned, &module_id, &driver_log, &obs.log, children, expected_total, ) }";
    if flat != pinned {
        return Err(format!(
            "the cell must tail-call finish_r071c_count unconditionally, got: {flat}"
        ));
    }
    for banned in [
        "P11SCOPE_TASK4_EVIDENCE_DIR",
        "R071C_EVIDENCE_DIR_ENV",
        "write_r071c_failure_evidence",
    ] {
        if body.contains(banned) {
            return Err(format!("the cell must not reference {banned}"));
        }
    }
    Ok(())
}

#[test]
fn shortlived_stream_cell_activation_is_pinned() {
    check_cell_c_activation(cell_c_inner_body()).expect("cell activation pinned");
    // Non-vacuity probes: bypass, removal, transposition and literal
    // edits of the extracted body are all rejected.
    let body = cell_c_inner_body();
    let bypass = body.replacen(
        "    finish_r071c_count(",
        "    if true { Ok(()) } else { finish_r071c_count(",
        1,
    );
    assert_ne!(bypass, body);
    check_cell_c_activation(&bypass).expect_err("bypass must be rejected");
    let removed = body.replacen("finish_r071c_count(", "finish_r071c_count_removed(", 1);
    assert_ne!(removed, body);
    check_cell_c_activation(&removed).expect_err("removal must be rejected");
    let transposed = body.replacen(
        "        children,\n        expected_total,",
        "        expected_total,\n        children,",
        1,
    );
    assert_ne!(transposed, body);
    check_cell_c_activation(&transposed).expect_err("transposition must be rejected");
    let literal = body.replacen(
        "    finish_r071c_count(",
        "    let _ = std::env::var_os(\"P11SCOPE_TASK4_EVIDENCE_DIR\");\n    finish_r071c_count(",
        1,
    );
    assert_ne!(literal, body);
    check_cell_c_activation(&literal).expect_err("env literal must be rejected");
}
