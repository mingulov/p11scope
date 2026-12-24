
/// Write the bounded cell (c) failure-evidence bundle into `evdir`:
/// the verdict numbers, the owned module slice it compares
/// (departed_use + unbound_use), the owned live edges, the referenced
/// live callers plus the folded departed identities as their own
/// typed section, the gap records (owned-module gaps first, then
/// ambient fill), the driver child->pid->exe map, and a bounded
/// observer tail. Best effort per file: failures print, never fail
/// the cell (the verdict below already failed it).
#[allow(clippy::too_many_arguments)]
fn write_r071c_failure_evidence(
    tag: &str,
    evdir: &Path,
    doc: &serde_json::Value,
    owned: &serde_json::Value,
    module_id: &str,
    driver_log: &Path,
    observer_log: &Path,
    children: u64,
    expected: u64,
    departed: u64,
    departed_callers: u64,
    live_sum: u64,
) {
    let _ = std::fs::create_dir_all(evdir);
    let counted = departed + live_sum;
    let unbound_entries = r071c_unbound_entries(owned);
    let bucket = r071c_bucket(expected, counted, unbound_entries);
    let mut wrote: Vec<String> = Vec::new();
    let mut note = |name: &str, bytes: &[u8]| {
        let path = evdir.join(name);
        match std::fs::write(&path, bytes) {
            Ok(()) => wrote.push(format!("{name}({}B)", bytes.len())),
            Err(error) => println!("{tag} evidence: {name} unwritten: {error}"),
        }
    };
    let unbound = owned
        .get("unbound_use")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let field = |key: &str| unbound.get(key).cloned().unwrap_or(serde_json::Value::Null);
    let verdict = serde_json::json!({
        "tag": tag,
        "children": children,
        "expected": expected,
        "departed": departed,
        "departed_callers": departed_callers,
        "live": live_sum,
        "counted": counted,
        "missing": expected.saturating_sub(counted),
        "bucket": bucket,
        "unbound": {
            "entries": field("entries"),
            "rows": field("rows"),
            "reasons": field("reasons"),
            "images": field("images"),
            "images_saturated": field("images_saturated"),
            "pids_dropped": field("pids_dropped"),
        },
    });
    note(
        "r071c-verdict.json",
        serde_json::to_string_pretty(&verdict)
            .unwrap_or_default()
            .as_bytes(),
    );
    let mut module = owned.clone();
    if let Some(unbound) = module
        .get_mut("unbound_use")
        .and_then(serde_json::Value::as_object_mut)
    {
        for key in ["pids", "executables"] {
            if let Some(array) = unbound
                .get_mut(key)
                .and_then(serde_json::Value::as_array_mut)
            {
                let (_, total) = cap_json_array_len(array, R071C_EVIDENCE_MAX_UNBOUND_ROWS);
                unbound.insert(
                    format!("evidence_{key}_total"),
                    serde_json::Value::from(total),
                );
            }
        }
    }
    if let Some(departed_use) = module
        .get_mut("departed_use")
        .and_then(serde_json::Value::as_object_mut)
    {
        for key in ["identities", "folded_instances"] {
            if let Some(array) = departed_use
                .get_mut(key)
                .and_then(serde_json::Value::as_array_mut)
            {
                let (_, total) = cap_json_array_len(array, R071C_EVIDENCE_MAX_IDENTITIES);
                departed_use.insert(
                    format!("evidence_{key}_total"),
                    serde_json::Value::from(total),
                );
            }
        }
    }
    note(
        "r071c-owned-module.json",
        serde_json::to_string_pretty(&module)
            .unwrap_or_default()
            .as_bytes(),
    );
    let all_edges = inventory_owned_edges(doc, module_id);
    let edges_total = all_edges.len();
    let mut edges = all_edges.clone();
    let (edges_kept, _) = cap_json_array_len(&mut edges, R071C_EVIDENCE_MAX_EDGES);
    note(
        "r071c-owned-edges.json",
        serde_json::to_string_pretty(&serde_json::json!({
            "module": module_id,
            "total": edges_total,
            "kept": edges_kept,
            "edges": edges,
        }))
        .unwrap_or_default()
        .as_bytes(),
    );
    let mut wanted: BTreeSet<String> = BTreeSet::new();
    for edge in &all_edges {
        if let Some(label) = edge.get("caller").and_then(serde_json::Value::as_str) {
            wanted.insert(label.to_string());
        }
    }
    if let Some(identities) = owned
        .get("departed_use")
        .and_then(|departed| departed.get("identities"))
        .and_then(serde_json::Value::as_array)
    {
        for identity in identities {
            if let Some(label) = identity.get("caller").and_then(serde_json::Value::as_str) {
                wanted.insert(label.to_string());
            }
        }
    }
    let callers_all = doc
        .get("callers")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut callers: Vec<serde_json::Value> = callers_all
        .iter()
        .filter(|caller| {
            caller
                .get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| wanted.contains(id))
        })
        .cloned()
        .collect();
    let callers_total = callers.len();
    let (callers_kept, _) = cap_json_array_len(&mut callers, R071C_EVIDENCE_MAX_CALLERS);
    // Folded departed identities are not live caller rows (exited
    // callers leave `callers[]` for `departed_use`): copy them as
    // their own typed section so this file stays self-contained
    // without pretending they are live records.
    let mut identities = owned
        .get("departed_use")
        .and_then(|departed| departed.get("identities"))
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let identities_total = identities.len();
    let (identities_kept, _) = cap_json_array_len(&mut identities, R071C_EVIDENCE_MAX_IDENTITIES);
    note(
        "r071c-callers.json",
        serde_json::to_string_pretty(&serde_json::json!({
            "total_callers": callers_all.len(),
            "referenced": callers_total,
            "kept": callers_kept,
            "wanted": wanted.into_iter().collect::<Vec<_>>(),
            "callers": callers,
            "departed_identities_total": identities_total,
            "departed_identities_kept": identities_kept,
            "departed_identities": identities,
        }))
        .unwrap_or_default()
        .as_bytes(),
    );
    let gaps_all = doc
        .get("gaps")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    // Relevance first, in two tiers: the owned module's
    // unidentified-caller witness rows (typed `module` plus the exact
    // schema subject) are the verdict-relevant rows no flood crowds
    // out; then other owned-module gaps; then ambient fill in report
    // order. The report retains up to 8192+ rows, past this budget.
    let is_owned = |gap: &serde_json::Value| {
        gap.get("module").and_then(serde_json::Value::as_str) == Some(module_id)
    };
    let is_witness = |gap: &serde_json::Value| {
        is_owned(gap)
            && gap.get("subject").and_then(serde_json::Value::as_str)
                == Some(R071C_UNBOUND_WITNESS_SUBJECT)
    };
    let (witness, rest): (Vec<serde_json::Value>, Vec<serde_json::Value>) =
        gaps_all.into_iter().partition(is_witness);
    let (relevant, ambient): (Vec<serde_json::Value>, Vec<serde_json::Value>) =
        rest.into_iter().partition(|gap| is_owned(gap));
    let gaps_total = witness.len() + relevant.len() + ambient.len();
    let witness_total = witness.len();
    let relevant_total = relevant.len();
    let mut gaps: Vec<serde_json::Value> =
        witness.into_iter().take(R071C_EVIDENCE_MAX_GAPS).collect();
    let witness_kept = gaps.len();
    gaps.extend(
        relevant
            .into_iter()
            .take(R071C_EVIDENCE_MAX_GAPS - witness_kept),
    );
    let relevant_kept = gaps.len() - witness_kept;
    gaps.extend(
        ambient
            .into_iter()
            .take(R071C_EVIDENCE_MAX_GAPS - gaps.len()),
    );
    let gaps_kept = gaps.len();
    note(
        "r071c-gaps.json",
        serde_json::to_string_pretty(&serde_json::json!({
            "total": gaps_total,
            "kept": gaps_kept,
            "dropped": gaps_total - gaps_kept,
            "witness_total": witness_total,
            "witness_kept": witness_kept,
            "relevant_total": relevant_total,
            "relevant_kept": relevant_kept,
            "suppressed": doc.get("gaps_suppressed").cloned().unwrap_or(serde_json::Value::Null),
            "gaps": gaps,
        }))
        .unwrap_or_default()
        .as_bytes(),
    );
    match std::fs::read(driver_log) {
        Ok(bytes) => note("r071c-driver.log", &bytes),
        Err(error) => println!("{tag} evidence: driver log unreadable: {error}"),
    }
    match std::fs::read(observer_log) {
        Ok(bytes) => {
            let total = bytes.len();
            let mut tail = bytes.as_slice();
            if tail.len() > R071C_EVIDENCE_OBSERVER_TAIL_BYTES {
                tail = &tail[tail.len() - R071C_EVIDENCE_OBSERVER_TAIL_BYTES..];
                if let Some(pos) = tail.iter().position(|byte| *byte == b'\n') {
                    tail = &tail[pos + 1..];
                }
            }
            let mut out =
                format!("evidence tail: total={total}B kept={}B\n", tail.len()).into_bytes();
            out.extend_from_slice(tail);
            note("r071c-observer-tail.log", &out);
        }
        Err(error) => println!("{tag} evidence: observer log unreadable: {error}"),
    }
    println!(
        "{tag} evidence: {} files in {}",
        wrote.len(),
        evdir.display()
    );
    for entry in &wrote {
        println!("{tag} evidence: {entry}");
    }
}

/// The cell (c) post-report finish: count the owned module's
/// departed entries plus its live edge entries, require the driver
/// total exactly, and on a mismatch write the failure-evidence bundle
/// to the runner evidence dir before failing. The cell tail-calls
/// this (pinned by `shortlived_stream_cell_activation_is_pinned`);
/// unit tests drive it with planted reports. The single `counted !=
/// expected` predicate, the env read, every forwarded argument and
/// the verdict text are all asserted through this seam.
#[allow(clippy::too_many_arguments)]
fn finish_r071c_count(
    tag: &str,
    doc: &serde_json::Value,
    owned: &serde_json::Value,
    module_id: &str,
    driver_log: &Path,
    observer_log: &Path,
    children: u64,
    expected: u64,
) -> Result<()> {
    let departed = owned
        .get("departed_use")
        .and_then(|use_| use_.get("entries"))
        .and_then(|entries| entries.get("count"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let departed_callers = owned
        .get("departed_use")
        .and_then(|use_| use_.get("callers"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let (live_sum, live_states) = inventory_live_edge_sum(doc, module_id);
    let counted = departed + live_sum;
    let ((told, told_children), unexpected) = match r071c_told(doc, driver_log) {
        Ok(told) => (told, None),
        Err(gap) => ((0, 0), Some(gap)),
    };
    println!(
        "{tag} owned {module_id}: departed_entries={departed} departed_callers={departed_callers} live_sum={live_sum} live_states={live_states:?}"
    );
    println!("{tag} {}", inventory_gaps_summary(doc));
    println!("{tag} driver_expected={expected} counted={counted}");
    println!("{tag} rows={counted} told={told} told_children={told_children}");
    let bucket_line = r071c_bucket_line(
        children,
        expected,
        departed,
        departed_callers,
        live_sum,
        owned,
    );
    println!("{tag} {bucket_line}");
    if counted + told != expected || unexpected.is_some() {
        // Failure evidence first (best effort): the privileged runner
        // uploads the evidence dir with the shard artifact, so the
        // compared slices survive the run.
        match std::env::var_os(R071C_EVIDENCE_DIR_ENV) {
            Some(dir) => write_r071c_failure_evidence(
                tag,
                Path::new(&dir),
                doc,
                owned,
                module_id,
                driver_log,
                observer_log,
                children,
                expected,
                departed,
                departed_callers,
                live_sum,
            ),
            None => println!(
                "{tag} evidence: {R071C_EVIDENCE_DIR_ENV} is unset, slices stay in the workload dir"
            ),
        }
        if let Some(gap) = unexpected {
            anyhow::bail!("{tag}: UNEXPECTED GAP on a stream child: {gap}; {bucket_line}");
        }
        let bucket = r071c_bucket(expected, counted, r071c_unbound_entries(owned));
        if bucket == "unbound_use" || bucket == "unbound_use_partial" {
            anyhow::bail!(
                "{tag}: COUNT MISMATCH (bucket={bucket}): driver {expected} entries, counted {counted} (departed {departed} + live {live_sum}); {bucket_line}; {}",
                inventory_gaps_summary(doc)
            );
        }
        anyhow::bail!(
            "{tag}: UNNAMED LOSS: driver {expected} entries, counted {counted} (departed {departed} + live {live_sum}), told in gaps {told}; {bucket_line}; {}",
            inventory_gaps_summary(doc)
        );
    }
    println!("{tag} RESULT verdict=PASS");
    Ok(())
}

/// Cell (c) shape: a 1/s stream of short-lived callers (map, wait for
/// admission, K call rounds, exit) under `inventory --system`. Tuned on
/// fedora against 2234b514f (RED) and v0.7.0 (GREEN); see the lane
/// report for the numbers.
const C_DURATION_S: u64 = 210;
const C_RATE_PER_S: f64 = 1.0;
const C_WAIT_S: u64 = 20;
const C_LINGER_S: u64 = 2;
const C_K0: u64 = 10;
const C_POOL: usize = 64;
const C_END_MARGIN_S: u64 = 35;

/// The calls a report tells for the driver's children instead of counting them in a row, and
/// how many children that covers. Only one kind of gap may take calls from a child here: the
/// count refused for a child that was refused after its exec. Any other gap that takes calls
/// from a child is returned as the error, with its reason.
fn r071c_told(doc: &serde_json::Value, driver_log: &Path) -> Result<(u64, u64), String> {
    const REFUSED_AFTER_EXEC: &str = "exec successor minted without a held predecessor";
    const REFUSED_COUNT: &str = "rejected demoted count";
    let children: BTreeSet<u64> = std::fs::read_to_string(driver_log)
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("pid=")?.parse().ok())
        .collect();
    let gaps: Vec<(u64, &str, &str)> = doc["gaps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|gap| {
            let pid = gap["pid"].as_u64().filter(|pid| children.contains(pid))?;
            Some((pid, gap["subject"].as_str()?, gap["reason"].as_str()?))
        })
        .collect();
    let refused: BTreeSet<u64> = gaps
        .iter()
        .filter(|(_, subject, _)| *subject == REFUSED_AFTER_EXEC)
        .map(|(pid, _, _)| *pid)
        .collect();
    let mut calls = 0;
    let mut told = BTreeSet::new();
    for (pid, subject, reason) in gaps {
        // The product writes "(N unattributed calls)", "N unattributed calls: " or "N calls: ".
        let named: Option<u64> = match reason.split_once(" unattributed calls") {
            Some((head, _)) => head
                .rsplit(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|digits| digits.parse().ok()),
            None => reason
                .split_once(" calls: ")
                .and_then(|(head, _)| head.parse().ok()),
        };
        match named {
            Some(named) if subject == REFUSED_COUNT && refused.contains(&pid) => {
                calls += named;
                told.insert(pid);
            }
            None if subject != REFUSED_COUNT => {}
            _ => return Err(format!("pid {pid}: {subject}: {reason}")),
        }
    }
    Ok((calls, told.len() as u64))
}

/// Wait until the observer's event stream shows the provider watched in the process `pid`:
/// from then on the probes are on the provider.
fn wait_for_watched(obs: &mut Observer, events: &Path, pid: u32, tag: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let watched = std::fs::read_to_string(events)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .any(|record| {
                record["kind"] == "edge_observed"
                    && record["event"]["identity_context"]["caller"]["pid"] == pid
                    && record["event"]["entries"]["coverage"]["state"] == "watched_no_use"
            });
        if watched {
            return Ok(());
        }
        ensure!(
            obs.child.try_wait()?.is_none() && Instant::now() < deadline,
            "{tag}: the provider was never watched in pid {pid}: {}",
            obs.evidence("not watched")
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Cell (c): `inventory --system` over a 1/s stream of short-lived
/// callers (each: map, 20 s admission wait, 4+4K entries, exit). The
/// v0.7.1 regression stops counting entries ~1 min in. The verdict sums
/// the owned module's departed entries (when the fold exists) plus its
/// live edge entries (where exited callers stay as rows, as on v0.7.0),
/// adds the calls told for children refused after their exec, and requires
/// the driver total exactly. Prints R071C lines. Root BPF lane, serial.
#[test]
#[ignore = "privileged: inventory --system counts a 1/s short-lived stream exactly"]
fn privileged_inventory_system_shortlived_stream_exact_lp64() -> Result<()> {
    let observer = observer_binary()?;
    let workload = R071Workload::build(&["r071_inv_child", "r071_anchor"], "r071c")?;
    let outcome = cell_c_inner(&workload, &observer);
    keep_on_failure(workload, outcome, "R071C")
}

fn cell_c_inner(workload: &R071Workload, observer: &Path) -> Result<()> {
    const TAG: &str = "R071C";
    let provider = workload.provider_copy.to_str().context("provider path")?;
    // Distinct exe copies (distinct inodes) so every caller folds as
    // its own identity, like the hostfill-66 pool.
    let pool = workload.path("pool");
    std::fs::create_dir(&pool)?;
    for index in 0..C_POOL {
        std::fs::copy(
            workload.bin("r071_inv_child")?,
            pool.join(format!("short_{index:03}")),
        )?;
    }
    println!("{TAG} pool ready: {C_POOL} copies");
    // Apparatus: one full-life child must exit 0 with zero failures.
    {
        let out = workload.path("apparatus.out");
        let mut probe = LoggedChild::spawn(
            "apparatus",
            &pool.join("short_000"),
            &[
                provider,
                "2",
                &C_WAIT_S.to_string(),
                &C_LINGER_S.to_string(),
            ],
            &[],
            &out,
            &workload.conf,
        )?;
        probe.wait_for_prefix("COUNTS ", Duration::from_secs(C_WAIT_S + 120))?;
        let counts = parse_counts_line(&probe.line_with_prefix("COUNTS ").unwrap_or_default());
        // The apparatus child exits itself after its linger; wait for a
        // clean exit rather than killing it.
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = probe.child.try_wait()? {
                break status;
            }
            ensure!(
                Instant::now() < deadline,
                "{TAG}: FIXTURE: apparatus child never exited: {}",
                probe.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        ensure!(
            status.success() && counts.get("failed").copied().unwrap_or(1) == 0,
            "{TAG}: FIXTURE: apparatus child unhealthy: {status} {counts:?}"
        );
        println!("{TAG} apparatus ok");
    }
    let events = workload.path("r071c-events.jsonl");
    let obs_start = Instant::now();
    let mut obs = Observer::spawn_with(
        workload,
        observer,
        "inventory",
        &[],
        C_DURATION_S,
        "r071c-report.json",
        TAG,
        &["--event-log", events.to_str().context("event log path")?],
    )?;
    obs.wait_for("p11scope: pass 0:", Duration::from_secs(180), TAG)?;
    // The holder maps the provider, calls nothing and stays to the end: the stream starts only when
    // the probes are on the provider, so no child's first call can precede them.
    // It starts after pass 0, so the provider still arrives with a newcomer.
    let mut holder = LoggedChild::spawn(
        "holder",
        workload.bin("r071_anchor")?,
        &[provider],
        &[],
        &workload.path("holder.out"),
        &workload.conf,
    )?;
    holder.wait_for_prefix("ANCHOR ", Duration::from_secs(30))?;
    wait_for_watched(&mut obs, &events, holder.pid(), TAG)?;
    println!("{TAG} provider watched in holder pid={}", holder.pid());
    let stream_start = Instant::now();
    let stream_end = obs_start + Duration::from_secs(C_DURATION_S.saturating_sub(C_END_MARGIN_S));
    let driver_log = workload.path("r071c-driver.log");
    let mut driver_file = std::fs::File::create(&driver_log)?;
    use std::io::Write as _;
    struct Inflight {
        child: LoggedChild,
        k: u64,
        expected: u64,
        index: u64,
        exe: String,
    }
    let mut inflight: Vec<Inflight> = Vec::new();
    let mut children = 0u64;
    let mut expected_total = 0u64;
    let mut next_spawn = Instant::now();
    let mut pool_index = 0usize;
    while Instant::now() < stream_end {
        if obs.child.try_wait()?.is_some() {
            anyhow::bail!(
                "{TAG}: the observer exited mid-stream: {}",
                obs.evidence("exited")
            );
        }
        // Reap completed children first, every pass.
        let mut still = Vec::with_capacity(inflight.len());
        for mut item in inflight.drain(..) {
            match item.child.child.try_wait()? {
                None => still.push(item),
                Some(status) => {
                    let counts = parse_counts_line(
                        &item.child.line_with_prefix("COUNTS ").unwrap_or_default(),
                    );
                    ensure!(
                        status.success() && inv_counts_healthy(&counts, item.k),
                        "{TAG}: FIXTURE: child {} unhealthy for K={}: {status} {counts:?}: {}",
                        item.index,
                        item.k,
                        item.child.diagnostics()
                    );
                    children += 1;
                    expected_total += item.expected;
                    writeln!(
                        driver_file,
                        "CHILD n={children} k={} expected={} pid={} exe={} init={} slotlist={} getinfo={} getslotinfo={} gettokeninfo={} finalize={}",
                        item.k,
                        item.expected,
                        item.child.pid(),
                        item.exe,
                        counts["init"],
                        counts["slotlist"],
                        counts["getinfo"],
                        counts["getslotinfo"],
                        counts["gettokeninfo"],
                        counts["finalize"]
                    )?;
                }
            }
        }
        inflight = still;
        if Instant::now() >= next_spawn {
            next_spawn = Instant::now() + Duration::from_secs_f64(1.0 / C_RATE_PER_S);
            let mins = stream_start.elapsed().as_secs() / 60;
            let k = C_K0 + mins.min(120);
            // The fetch of the function table, C_Initialize, the first
            // C_GetSlotList and C_Finalize, and four calls per round.
            let expected = 4 + 4 * k;
            let exe = pool.join(format!("short_{:03}", pool_index % C_POOL));
            pool_index += 1;
            let index = children + inflight.len() as u64 + 1;
            let out = workload.path(&format!("c{index}.out"));
            let child = LoggedChild::spawn(
                &format!("c{index}"),
                &exe,
                &[
                    provider,
                    &k.to_string(),
                    &C_WAIT_S.to_string(),
                    &C_LINGER_S.to_string(),
                ],
                &[],
                &out,
                &workload.conf,
            )?;
            inflight.push(Inflight {
                child,
                k,
                expected,
                index,
                exe: exe.display().to_string(),
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // The end margin (35 s) exceeds the child life (20 + 2 s): every
    // spawned child must exit before the observer stops.
    let drain_end = Instant::now() + Duration::from_secs(60);
    while !inflight.is_empty() && Instant::now() < drain_end {
        let mut still = Vec::with_capacity(inflight.len());
        for mut item in inflight.drain(..) {
            match item.child.child.try_wait()? {
                None => still.push(item),
                Some(status) => {
                    let counts = parse_counts_line(
                        &item.child.line_with_prefix("COUNTS ").unwrap_or_default(),
                    );
                    ensure!(
                        status.success() && inv_counts_healthy(&counts, item.k),
                        "{TAG}: FIXTURE: child {} unhealthy at drain: {status} {counts:?}",
                        item.index
                    );
                    children += 1;
                    expected_total += item.expected;
                    writeln!(
                        driver_file,
                        "CHILD n={children} k={} expected={} pid={} exe={}",
                        item.k,
                        item.expected,
                        item.child.pid(),
                        item.exe
                    )?;
                }
            }
        }
        inflight = still;
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(driver_file);
    ensure!(
        inflight.is_empty(),
        "{TAG}: FIXTURE: {} children still pending at observer stop",
        inflight.len()
    );
    holder.ensure_alive("before the stream ended")?;
    println!("{TAG} stream done children={children} expected_entries={expected_total}");
    ensure!(children > 0, "{TAG}: FIXTURE: the stream ran zero children");
    obs.wait_exit(Duration::from_secs(C_DURATION_S + 120), TAG)?;
    let doc = obs.report()?;
    let (owned, module_id) =
        inventory_owned_module(&doc, &workload.provider_sha256, workload.provider_ino)?;
    finish_r071c_count(
        TAG,
        &doc,
        owned,
        &module_id,
        &driver_log,
        &obs.log,
        children,
        expected_total,
    )
}

// ---------------------------------------------------------------------------
// Cell (d): two bind-mounted views of one provider file.
// ---------------------------------------------------------------------------

/// A host-namespace bind mount of an owned directory, released on drop
/// and verified gone after the explicit release. The cell runs as root;
/// a failed mount/umount fails the cell naming the stage (never a
/// silent skip), and a leaked mount fails loudly with its path.
struct BindMount {
    target: PathBuf,
}

impl BindMount {
    fn bind(source: &Path, target: &Path, tag: &str) -> Result<Self> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        ensure!(
            source.is_dir(),
            "{tag}: FIXTURE: bind source {} is not a dir",
            source.display()
        );
        ensure!(
            target.is_dir(),
            "{tag}: FIXTURE: bind target {} is not a dir",
            target.display()
        );
        let source_c = CString::new(source.as_os_str().as_bytes())?;
        let target_c = CString::new(target.as_os_str().as_bytes())?;
        // SAFETY: mount(2) with NUL-terminated owned paths; MS_BIND only.
        let rc = unsafe {
            libc::mount(
                source_c.as_ptr(),
                target_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        ensure!(
            rc == 0,
            "{tag}: FIXTURE: bind mount {} -> {} failed: {}",
            source.display(),
            target.display(),
            std::io::Error::last_os_error()
        );
        Ok(Self {
            target: target.to_path_buf(),
        })
    }

    fn is_mounted(&self) -> bool {
        let target = self.target.display().to_string();
        std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|table| {
            table.lines().any(|line| {
                let fields: Vec<&str> = line.split_ascii_whitespace().collect();
                fields.get(4) == Some(&target.as_str())
            })
        })
    }

    fn unmount(&self, tag: &str) -> Result<()> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let target_c = CString::new(self.target.as_os_str().as_bytes())?;
        // SAFETY: umount2(2) on the owned bind target.
        let rc = unsafe { libc::umount2(target_c.as_ptr(), 0) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            // Already gone (a Drop beat us to it) is fine.
            if error.raw_os_error() != Some(libc::EINVAL) {
                anyhow::bail!(
                    "{tag}: FIXTURE: umount {} failed: {error}",
                    self.target.display()
                );
            }
        }
        Ok(())
    }
}

impl Drop for BindMount {
    fn drop(&mut self) {
        let _ = self.unmount("R071D-drop");
    }
}

/// A private ext4 filesystem on a loop device (mounted with `mount -o
/// loop`, released on drop with a lazy fallback), following the
/// established `Ext4Loop` pattern. The provider copy lives here so the
/// cross-filesystem bind below reproduces the ext4 domain split. Root
/// only; every stage fails the cell naming itself (never a skip).
struct Ext4Loop {
    mount: PathBuf,
}

impl Ext4Loop {
    fn create(dir: &Path, tag: &str) -> Result<Self> {
        let image = dir.join("r071d-ext4.img");
        std::fs::File::create(&image)?.set_len(64 << 20)?;
        let mount = dir.join("r071d-ext4");
        std::fs::create_dir(&mount)?;
        let run = |program: &str, args: &[&std::ffi::OsStr]| -> Result<()> {
            let status = Command::new(program)
                .args(args)
                .status()
                .with_context(|| format!("{tag}: FIXTURE: {program} is required"))?;
            ensure!(
                status.success(),
                "{tag}: FIXTURE: {program} {args:?} failed with {status}"
            );
            Ok(())
        };
        run(
            "mkfs.ext4",
            &["-q".as_ref(), "-F".as_ref(), image.as_os_str()],
        )?;
        run(
            "mount",
            &[
                "-o".as_ref(),
                "loop".as_ref(),
                image.as_os_str(),
                mount.as_os_str(),
            ],
        )?;
        println!(
            "{tag} ext4 loop mounted: {} on {}",
            image.display(),
            mount.display()
        );
        Ok(Self { mount })
    }

    fn is_mounted(&self) -> bool {
        let target = self.mount.display().to_string();
        std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|table| {
            table.lines().any(|line| {
                let fields: Vec<&str> = line.split_ascii_whitespace().collect();
                fields.get(4) == Some(&target.as_str())
            })
        })
    }

    fn unmount(&self, tag: &str) -> Result<()> {
        let status = Command::new("umount")
            .arg(&self.mount)
            .status()
            .with_context(|| format!("{tag}: FIXTURE: umount is required"))?;
        if !status.success() {
            let _ = Command::new("umount").arg("-l").arg(&self.mount).status();
            anyhow::bail!(
                "{tag}: FIXTURE: umount {} failed with {status}",
                self.mount.display()
            );
        }
        Ok(())
    }
}

impl Drop for Ext4Loop {
    fn drop(&mut self) {
        let unmounted = Command::new("umount")
            .arg(&self.mount)
            .status()
            .is_ok_and(|status| status.success());
        if !unmounted {
            let _ = Command::new("umount").arg("-l").arg(&self.mount).status();
        }
    }
}

/// Cell (d) shape: flood children alternating two views of one provider
/// file that lives on a private ext4 loop mount and is bind-mounted into
/// the workload dir (the cross-filesystem bind reproduces the ext4 domain
/// split; same-filesystem binds merge and stay exact), under a
/// default-lane `profile --system` with the verdict scoped to the file's
/// inode, plus loader churn. Tuned on fedora against 2234b514f (RED) and
/// v0.7.0 (GREEN); see the lane report for the numbers.
const D_DURATION_S: u64 = 540;
const D_K0: u64 = 10;
const D_HOLD_MS: u64 = 50;
/// Fixed two-view child count for the acceptance bar: the burst loop
/// stops here (284 bursts at 3-way), so the proof covers a fixed
/// count past the old ~720-child stop instead of a timing-variable
/// one. The loop still fails honestly when the host cannot drive
/// the count inside the capture window.
const D_FIXED_CHILDREN: u64 = 852;
/// 3-way bursts (≈3 GiB concurrent, fine on CI runners and fedora; this
/// cell stays out of the 4 GiB vng guests): 2-way breaks too close to
/// the run's end for a reliable margin.
const D_NWAY: usize = 3;
const D_MIB: u64 = 1024;
const D_CHURN_US: u64 = 100;

/// Cell (d): `profile --system` (default lane) over flood children that
/// alternately map one provider file on a private ext4 loop mount through
/// two bind-mounted views, with loader churn. The v0.7.1 identity path
/// rejects the whole key group on the domain split and retires the view;
/// the good build counts every view exactly. Prints R071D lines. Root BPF
/// lane, serial. Needs loop mounts and mkfs.ext4 (like the ext4 cells).
#[test]
#[ignore = "privileged: profile --system counts two bind-mounted views of one provider exactly"]
fn privileged_profile_system_bind_mount_two_view_exact_lp64() -> Result<()> {
    let observer = observer_binary()?;
    let workload =
        R071Workload::build(&["r071_flood_child", "r071_anchor", "r071_churn"], "r071d")?;
    let outcome = cell_d_inner(&workload, &observer);
    keep_on_failure(workload, outcome, "R071D")
}
