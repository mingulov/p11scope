
fn cell_a_inner(workload: &R071Workload, observer: &Path) -> Result<()> {
    const TAG: &str = "R071A";
    // The holder starts pre-capture: its C_Initialize/C_GetSlotList
    // setup calls are outside the window; only its gated polls count.
    let holder_out = workload.path("holder.out");
    let holder_gate = workload.path("holder.gate");
    let mut holder = LoggedChild::spawn(
        "holder",
        workload.bin("r071_holder")?,
        &[
            workload.provider_copy.to_str().context("provider path")?,
            holder_gate.to_str().context("gate path")?,
            &A_HOLDER_POLLS.to_string(),
            &A_HOLDER_POLL_MS.to_string(),
        ],
        &[],
        &holder_out,
        &workload.conf,
    )?;
    holder.wait_for_prefix("READY ", Duration::from_secs(60))?;
    println!("{TAG} holder ready pid={}", holder.pid());
    let provider = workload.provider_copy.to_str().context("provider path")?;
    // --module scope (like cell (b)): the default lane stays exact on
    // fedora at this pressure; the narrowed scope reproduces the stall.
    let modules = [workload.provider_copy.as_path()];
    let anchor_out = workload.path("anchor.out");
    let mut anchor = LoggedChild::spawn(
        "anchor",
        workload.bin("r071_anchor")?,
        &[provider],
        &[],
        &anchor_out,
        &workload.conf,
    )?;
    anchor.wait_for_prefix("ANCHOR ", Duration::from_secs(30))?;
    println!("{TAG} anchor pid={}", anchor.pid());
    let obs_start = Instant::now();
    let mut obs = Observer::spawn(
        workload,
        observer,
        "profile",
        &modules,
        A_DURATION_S,
        "r071a-profile.json",
        TAG,
    )?;
    obs.wait_for("capturing:", Duration::from_secs(120), TAG)?;
    println!("{TAG} observer capturing, quiet {A_QUIET_S}s");
    std::thread::sleep(Duration::from_secs(A_QUIET_S));
    let churn_out = workload.path("churn.out");
    let mut churn = LoggedChild::spawn(
        "churn",
        workload.bin("r071_churn")?,
        &[provider, &A_CHURN_US.to_string()],
        &[],
        &churn_out,
        &workload.conf,
    )?;
    churn.wait_for_prefix("CHURN ", Duration::from_secs(30))?;
    println!("{TAG} churn pid={}", churn.pid());
    std::fs::write(&holder_gate, b"open\n")?;
    println!("{TAG} holder gate opened");
    let loop_start = Instant::now();
    // No new bursts in the last 8 s (observer-relative, like cell (b)).
    let loop_end = obs_start + Duration::from_secs(A_DURATION_S.saturating_sub(8));
    let mut iters = 0u64;
    let mut reap_sum_ms = 0u64;
    let driver_log = workload.path("r071a-driver.log");
    let mut driver = std::fs::File::create(&driver_log)?;
    use std::io::Write as _;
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
    while Instant::now() < loop_end {
        if obs.child.try_wait()?.is_some() {
            anyhow::bail!(
                "{TAG}: the observer exited mid-loop: {}",
                obs.evidence("exited")
            );
        }
        // One burst: spawn all, gather every READY + COUNTS, then
        // SIGKILL all back-to-back so teardown windows overlap. K grows
        // per minute (cell (b)'s prefix-attribution signature).
        let mins = loop_start.elapsed().as_secs() / 60;
        let k = A_K0 + mins.min(20);
        let mut burst = Vec::with_capacity(A_NWAY);
        for _slot in 0..A_NWAY {
            iters += 1;
            let out = workload.path(&format!("kill-{iters}.out"));
            let child = LoggedChild::spawn(
                &format!("kill-{iters}"),
                workload.bin("r071_flood_child")?,
                &[
                    workload.provider_copy.to_str().context("provider path")?,
                    &k.to_string(),
                    &A_MIB.to_string(),
                ],
                &[],
                &out,
                &workload.conf,
            )?;
            burst.push((iters, child));
        }
        let mut batch_counts = Vec::with_capacity(A_NWAY);
        for (n, child) in burst.iter_mut() {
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
                "{TAG}: FIXTURE: kill-{n} unhealthy for K={k}: {counts:?}: {}",
                child.diagnostics()
            );
            batch_counts.push(counts);
        }
        for ((n, child), counts) in burst.iter_mut().zip(batch_counts.iter()) {
            let pid = child.pid();
            let t0 = Instant::now();
            let status = child.kill_and_wait()?;
            let reap_ms = t0.elapsed().as_millis() as u64;
            reap_sum_ms += reap_ms;
            ensure!(
                !status.success(),
                "{TAG}: FIXTURE: kill-{n} exited {status} instead of dying by signal: {}",
                child.diagnostics()
            );
            *totals.get_mut("C_Initialize").unwrap() += 1;
            *totals.get_mut("C_GetFunctionList").unwrap() += 1;
            *totals.get_mut("C_GetSlotList").unwrap() += counts["slotlist"];
            *totals.get_mut("C_GetInfo").unwrap() += counts["getinfo"];
            *totals.get_mut("C_GetSlotInfo").unwrap() += counts["getslotinfo"];
            *totals.get_mut("C_GetTokenInfo").unwrap() += counts["gettokeninfo"];
            writeln!(
                driver,
                "CHILD n={n} pid={pid} reap_ms={reap_ms} slotlist={} getinfo={}",
                counts["slotlist"], counts["getinfo"]
            )?;
        }
    }
    drop(driver);
    println!("{TAG} loop done iters={iters} reap_sum_ms={reap_sum_ms}");
    ensure!(
        iters > 0,
        "{TAG}: FIXTURE: the kill loop ran zero iterations"
    );
    obs.wait_exit(Duration::from_secs(A_DURATION_S + 120), TAG)?;
    churn.kill_and_wait()?;
    anchor.kill_and_wait()?;
    holder.kill_and_wait()?;
    let holder_text = std::fs::read_to_string(&holder_out)?;
    let polls = holder_text
        .lines()
        .filter(|line| line.starts_with("POLL "))
        .count() as u64;
    ensure!(
        holder_text.lines().any(|line| line.starts_with("DONE ")),
        "{TAG}: FIXTURE: the holder never finished its polls: {}",
        holder.diagnostics()
    );
    ensure!(
        polls == u64::from(A_HOLDER_POLLS),
        "{TAG}: FIXTURE: holder ran {polls} polls, want {}",
        A_HOLDER_POLLS
    );
    // The holder's pre-capture setup (one init, one slotlist) is outside
    // the window; its gated polls join the flood's slotlists.
    *totals.get_mut("C_GetSlotList").unwrap() += polls;
    println!("{TAG} driver: kills={iters} holder_polls={polls}");
    let doc = obs.report()?;
    assert_profile_exact(
        TAG,
        &doc,
        &totals,
        &workload.provider_sha256,
        workload.provider_ino,
    )
}

// ---------------------------------------------------------------------------
// Cell (b): 2-way newcomer flood with loader churn.
// ---------------------------------------------------------------------------

/// Cell (b) shape: sync bursts of short-lived 1 GiB children with K
/// call rounds (K = 10 + elapsed minute, the prefix-attribution
/// signature) under loader churn. Tuned on fedora against 2234b514f
/// (RED) and v0.7.0 (GREEN); see the lane report for the numbers.
const B_DURATION_S: u64 = 270;
const B_K0: u64 = 10;
const B_HOLD_MS: u64 = 50;
const B_NWAY: usize = 2;
const B_MIB: u64 = 1024;
const B_CHURN_US: u64 = 100;

/// Cell (b): `profile --system --module <private copy>` under a fast
/// newcomer flood: 2-way sync bursts of short-lived 1 GiB children with
/// K counted call rounds each, SIGKILLed back-to-back, plus loader
/// churn. The v0.7.1 regression stops counting mid-run (slots retire,
/// `active_slots` 0) with the miss in no counter. Prints R071B lines.
/// Root BPF lane, serial.
#[test]
#[ignore = "privileged: profile --system counts a newcomer flood of short-lived callers exactly"]
fn privileged_profile_system_newcomer_flood_exact_lp64() -> Result<()> {
    let observer = observer_binary()?;
    let workload =
        R071Workload::build(&["r071_flood_child", "r071_anchor", "r071_churn"], "r071b")?;
    let outcome = cell_b_inner(&workload, &observer);
    keep_on_failure(workload, outcome, "R071B")
}

fn cell_b_inner(workload: &R071Workload, observer: &Path) -> Result<()> {
    const TAG: &str = "R071B";
    let provider = workload.provider_copy.to_str().context("provider path")?;
    // Apparatus: one child must print READY + COUNTS with zero failures.
    {
        let out = workload.path("apparatus.out");
        let mut probe = LoggedChild::spawn(
            "apparatus",
            workload.bin("r071_flood_child")?,
            &[provider, "2", &B_MIB.to_string()],
            &[],
            &out,
            &workload.conf,
        )?;
        probe.wait_for_prefix("READY ", Duration::from_secs(120))?;
        probe.wait_for_prefix("COUNTS ", Duration::from_secs(120))?;
        let counts = parse_counts_line(&probe.line_with_prefix("COUNTS ").unwrap_or_default());
        probe.kill_and_wait()?;
        ensure!(
            counts.get("failed").copied().unwrap_or(1) == 0
                && counts.get("init").copied().unwrap_or(0) == 1,
            "{TAG}: FIXTURE: apparatus child unhealthy: {counts:?}"
        );
        println!("{TAG} apparatus ok");
    }
    let anchor_out = workload.path("anchor.out");
    let mut anchor = LoggedChild::spawn(
        "anchor",
        workload.bin("r071_anchor")?,
        &[provider],
        &[],
        &anchor_out,
        &workload.conf,
    )?;
    anchor.wait_for_prefix("ANCHOR ", Duration::from_secs(30))?;
    println!("{TAG} anchor pid={}", anchor.pid());
    let obs_start = Instant::now();
    let mut obs = Observer::spawn(
        workload,
        observer,
        "profile",
        &[workload.provider_copy.as_path()],
        B_DURATION_S,
        "r071b-profile.json",
        TAG,
    )?;
    obs.wait_for("capturing:", Duration::from_secs(120), TAG)?;
    println!("{TAG} observer capturing, settle 5s");
    std::thread::sleep(Duration::from_secs(5));
    let churn_out = workload.path("churn.out");
    let mut churn = LoggedChild::spawn(
        "churn",
        workload.bin("r071_churn")?,
        &[provider, &B_CHURN_US.to_string()],
        &[],
        &churn_out,
        &workload.conf,
    )?;
    churn.wait_for_prefix("CHURN ", Duration::from_secs(30))?;
    println!("{TAG} churn pid={}", churn.pid());
    let loop_start = Instant::now();
    // No new bursts in the last 8 s (observer-relative, like orun.sh);
    // past the end the driver idles until the observer stops.
    let loop_end = obs_start + Duration::from_secs(B_DURATION_S.saturating_sub(8));
    let driver_log = workload.path("r071b-driver.log");
    let mut driver_file = std::fs::File::create(&driver_log)?;
    use std::io::Write as _;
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
    let mut per_child_k: Vec<u64> = Vec::new();
    let mut n = 0u64;
    let mut burst = 0u64;
    while Instant::now() < loop_end {
        if obs.child.try_wait()?.is_some() {
            anyhow::bail!(
                "{TAG}: the observer exited mid-loop: {}",
                obs.evidence("exited")
            );
        }
        burst += 1;
        let mins = loop_start.elapsed().as_secs() / 60;
        let k = B_K0 + mins.min(20);
        let mut batch = Vec::with_capacity(B_NWAY);
        for slot in 0..B_NWAY {
            let out = workload.path(&format!("b{burst}s{slot}.out"));
            let child = LoggedChild::spawn(
                &format!("b{burst}s{slot}"),
                workload.bin("r071_flood_child")?,
                &[provider, &k.to_string(), &B_MIB.to_string()],
                &[],
                &out,
                &workload.conf,
            )?;
            batch.push(child);
        }
        let mut batch_counts = Vec::with_capacity(B_NWAY);
        for child in batch.iter_mut() {
            child.wait_for_prefix("READY ", Duration::from_secs(180))?;
            child.wait_for_prefix("COUNTS ", Duration::from_secs(120))?;
            let counts = parse_counts_line(&child.line_with_prefix("COUNTS ").unwrap_or_default());
            ensure!(
                counts.get("failed").copied().unwrap_or(1) == 0,
                "{TAG}: FIXTURE: {} failed calls: {}",
                child.tag,
                child.diagnostics()
            );
            ensure!(
                counts.get("init").copied().unwrap_or(0) == 1
                    && counts.get("slotlist").copied().unwrap_or(0) == 1 + k
                    && counts.get("getinfo").copied().unwrap_or(0) == k
                    && counts.get("getslotinfo").copied().unwrap_or(0) == k
                    && counts.get("gettokeninfo").copied().unwrap_or(0) == k,
                "{TAG}: FIXTURE: {} counts deviate from K={k}: {counts:?}: {}",
                child.tag,
                child.diagnostics()
            );
            batch_counts.push(counts);
        }
        if B_HOLD_MS > 0 {
            std::thread::sleep(Duration::from_millis(B_HOLD_MS));
        }
        for child in batch.iter_mut() {
            child.kill_and_wait()?;
        }
        for counts in &batch_counts {
            n += 1;
            per_child_k.push(k);
            *totals.get_mut("C_Initialize").unwrap() += 1;
            // Each child calls C_GetFunctionList once via dlsym; the
            // observer counts it (flood legs prove 1:1 with children).
            *totals.get_mut("C_GetFunctionList").unwrap() += 1;
            *totals.get_mut("C_GetSlotList").unwrap() += counts["slotlist"];
            *totals.get_mut("C_GetInfo").unwrap() += counts["getinfo"];
            *totals.get_mut("C_GetSlotInfo").unwrap() += counts["getslotinfo"];
            *totals.get_mut("C_GetTokenInfo").unwrap() += counts["gettokeninfo"];
            writeln!(
                driver_file,
                "CHILD n={n} burst={burst} k={k} t_wall_ms={} init=1 gfl=1 slotlist={} getinfo={} getslotinfo={} gettokeninfo={}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis(),
                counts["slotlist"],
                counts["getinfo"],
                counts["getslotinfo"],
                counts["gettokeninfo"]
            )?;
        }
    }
    drop(driver_file);
    println!("{TAG} bursts={burst} children={n}");
    ensure!(n > 0, "{TAG}: FIXTURE: the flood ran zero children");
    obs.wait_exit(Duration::from_secs(B_DURATION_S + 120), TAG)?;
    churn.kill_and_wait()?;
    anchor.kill_and_wait()?;
    let doc = obs.report()?;
    if let Err(error) = assert_profile_exact(
        TAG,
        &doc,
        &totals,
        &workload.provider_sha256,
        workload.provider_ino,
    ) {
        // Prefix attribution: with the K signature, the observed GetInfo
        // total equals the prefix sum of the first P children when the
        // view stopped after child P. Print P for the failure record.
        let observed =
            profile_fn_totals_scoped(&doc, &workload.provider_sha256, workload.provider_ino);
        let got = observed
            .get("C_GetInfo")
            .map(|(calls, _)| *calls)
            .unwrap_or(0);
        let mut prefix = 0u64;
        let mut at = 0usize;
        for (index, k) in per_child_k.iter().enumerate() {
            prefix += k;
            if prefix == got {
                at = index + 1;
                break;
            }
            if prefix > got {
                break;
            }
        }
        println!(
            "{TAG} prefix attribution: observed getinfo={got} matches the first {at} of {n} children"
        );
        return Err(error);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Inventory helpers + cell (c).
// ---------------------------------------------------------------------------

/// The owned module row (matched by sha256 AND inode: a concurrent
/// lane's bytes-identical provider shares the sha but never the file)
/// plus its id label.
fn inventory_owned_module<'a>(
    doc: &'a serde_json::Value,
    sha256: &str,
    ino: u64,
) -> Result<(&'a serde_json::Value, String)> {
    let modules = doc
        .get("modules")
        .and_then(serde_json::Value::as_array)
        .context("modules array")?;
    for module in modules {
        let identity = module
            .get("identity")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let sha_ok = identity
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            == sha256;
        let ino_ok = identity
            .get("inode")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            == ino;
        if sha_ok && ino_ok {
            let id = module
                .get("id")
                .and_then(serde_json::Value::as_str)
                .context("module id")?
                .to_string();
            return Ok((module, id));
        }
    }
    anyhow::bail!("the owned provider module (sha {sha256} ino {ino}) is absent from the report")
}

/// Sum of `entries.count` over live edges of one module, plus the
/// coverage state/reason histogram that names every uncounted edge.
fn inventory_live_edge_sum(
    doc: &serde_json::Value,
    module_id: &str,
) -> (u64, BTreeMap<String, u64>) {
    let mut sum = 0u64;
    let mut states = BTreeMap::new();
    let edges = doc
        .get("edges")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    for edge in edges {
        if edge.get("module").and_then(serde_json::Value::as_str) != Some(module_id) {
            continue;
        }
        let entries = edge
            .get("entries")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        sum += entries
            .get("count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let coverage = entries
            .get("coverage")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let state = coverage
            .get("state")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        let reason = coverage
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-");
        *states.entry(format!("{state}/{reason}")).or_insert(0) += 1;
    }
    (sum, states)
}

/// True when a reaped inventory child ran exactly its K-round shape.
fn inv_counts_healthy(counts: &BTreeMap<String, u64>, k: u64) -> bool {
    counts.get("failed").copied().unwrap_or(1) == 0
        && counts.get("init").copied().unwrap_or(0) == 1
        && counts.get("slotlist").copied().unwrap_or(0) == 1 + k
        && counts.get("getinfo").copied().unwrap_or(0) == k
        && counts.get("getslotinfo").copied().unwrap_or(0) == k
        && counts.get("gettokeninfo").copied().unwrap_or(0) == k
        && counts.get("finalize").copied().unwrap_or(0) == 1
}

fn inventory_gaps_summary(doc: &serde_json::Value) -> String {
    let gaps = doc
        .get("gaps")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut subjects: BTreeMap<String, u64> = BTreeMap::new();
    for gap in &gaps {
        let subject = gap
            .get("subject")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?")
            .to_string();
        let repeats = gap
            .get("repeats")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(1);
        *subjects.entry(subject).or_insert(0) += repeats;
    }
    format!("gaps={} subjects={subjects:?}", gaps.len())
}

/// Bounds for the cell (c) failure-evidence bundle (written to
/// `P11SCOPE_TASK4_EVIDENCE_DIR`, which the privileged runner uploads
/// with the shard artifact). Every ambient slice is capped with
/// kept/total counts so a loaded runner cannot blow up the upload;
/// the owned module's decisive aggregates are never sampled, only
/// its long identity lists.
const R071C_EVIDENCE_MAX_CALLERS: usize = 2048;
const R071C_EVIDENCE_MAX_EDGES: usize = 4096;
const R071C_EVIDENCE_MAX_GAPS: usize = 4096;
const R071C_EVIDENCE_MAX_IDENTITIES: usize = 4096;
const R071C_EVIDENCE_MAX_UNBOUND_ROWS: usize = 4096;
const R071C_EVIDENCE_OBSERVER_TAIL_BYTES: usize = 512 * 1024;
/// The privileged runner's per-test evidence dir variable (exported
/// for every test, uploaded with the shard artifact). One spelling
/// site, pinned by `shortlived_stream_evidence_env_name_is_pinned`.
const R071C_EVIDENCE_DIR_ENV: &str = "P11SCOPE_TASK4_EVIDENCE_DIR";
/// The schema subject of the owned module's unidentified-caller
/// witness gap (the producer's `UNBOUND_USE_SUBJECT`, which is not
/// visible outside its module). Tier-one gap relevance keys on this
/// plus the typed `module` field; drift-pinned by
/// `shortlived_stream_witness_subject_matches_producer`.
const R071C_UNBOUND_WITNESS_SUBJECT: &str = "used by an unidentified caller image";

/// Cap a JSON array value to `max` entries, returning (kept, total).
fn cap_json_array_len(array: &mut Vec<serde_json::Value>, max: usize) -> (usize, usize) {
    let total = array.len();
    if total > max {
        array.truncate(max);
    }
    (array.len(), total)
}

/// Live edges of one module as JSON values.
fn inventory_owned_edges(doc: &serde_json::Value, module_id: &str) -> Vec<serde_json::Value> {
    doc.get("edges")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|edge| edge.get("module").and_then(serde_json::Value::as_str) == Some(module_id))
        .collect()
}

/// The owned module's `unbound_use.entries`: the module-level
/// unidentified-caller bucket (a lower bound; 0 when absent).
fn r071c_unbound_entries(owned: &serde_json::Value) -> u64 {
    owned
        .get("unbound_use")
        .and_then(|unbound| unbound.get("entries"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

/// Which named bucket holds the missing calls: `exact` (no miss),
/// `overcount`, `unbound_use` (the module-level unidentified bucket
/// covers every missing call), `unbound_use_partial`, or `unnamed`.
fn r071c_bucket(expected: u64, counted: u64, unbound_entries: u64) -> &'static str {
    if counted == expected {
        "exact"
    } else if counted > expected {
        "overcount"
    } else if unbound_entries >= expected - counted {
        "unbound_use"
    } else if unbound_entries > 0 {
        "unbound_use_partial"
    } else {
        "unnamed"
    }
}

/// One-line unbound_use roll-up for the verdict: entries, rows,
/// reasons, images, host pids and exe labels.
fn r071c_unbound_detail(owned: &serde_json::Value) -> String {
    let unbound = owned
        .get("unbound_use")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let entries = unbound
        .get("entries")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let rows = unbound
        .get("rows")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let reasons: BTreeMap<String, u64> = unbound
        .get("reasons")
        .and_then(serde_json::Value::as_object)
        .map(|map| {
            map.iter()
                .map(|(key, value)| (key.clone(), value.as_u64().unwrap_or(0)))
                .collect()
        })
        .unwrap_or_default();
    let images = unbound
        .get("images")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let saturated = unbound
        .get("images_saturated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let dropped = unbound
        .get("pids_dropped")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let pids: Vec<u64> = unbound
        .get("pids")
        .and_then(serde_json::Value::as_array)
        .map(|pids| {
            pids.iter()
                .filter_map(|pid| pid.get("pid_host").and_then(serde_json::Value::as_u64))
                .collect()
        })
        .unwrap_or_default();
    let exes: Vec<String> = unbound
        .get("executables")
        .and_then(serde_json::Value::as_array)
        .map(|exes| {
            exes.iter()
                .map(|exe| {
                    let path = exe
                        .get("exe")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("?");
                    let calls = exe
                        .get("calls_at_least")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    let pid = exe
                        .get("pid_host")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    format!("{path}(calls_at_least={calls} pid={pid})")
                })
                .collect()
        })
        .unwrap_or_default();
    format!(
        "unbound_entries={entries} unbound_rows={rows} unbound_reasons={reasons:?} unbound_images={images} unbound_saturated={saturated} unbound_dropped={dropped} unbound_pids={pids:?} unbound_exes={exes:?}"
    )
}

/// The cell (c) verdict line: names which bucket holds the missing
/// calls, with the child/caller counts that corroborate a double
/// caller identity.
fn r071c_bucket_line(
    children: u64,
    expected: u64,
    departed: u64,
    departed_callers: u64,
    live_sum: u64,
    owned: &serde_json::Value,
) -> String {
    let counted = departed + live_sum;
    let bucket = r071c_bucket(expected, counted, r071c_unbound_entries(owned));
    format!(
        "bucket={bucket} children={children} departed_callers={departed_callers} missing={} {}",
        expected.saturating_sub(counted),
        r071c_unbound_detail(owned),
    )
}
