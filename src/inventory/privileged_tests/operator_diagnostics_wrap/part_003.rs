
/// Scope-free wrap-export contract: envelope, limits, both-ring wrap,
/// footer reconciliation, truthful references and the terminal pairs.
/// The caller pins the scope header first; `expected_caller` pins the
/// terminal caller identity (system cell) or leaves the single-caller
/// consistency check unpinned (PID cell).
fn check_wrap_records_core(
    records: &[serde_json::Value],
    bytes: u64,
    b_modules: &BTreeSet<String>,
    expected_caller: Option<&str>,
    counted: u64,
    shared: u64,
) -> Result<()> {
    let header = records.first().context("diagnostic header missing")?;
    let footer = records.last().context("diagnostic footer missing")?;
    ensure!(
        header["kind"] == "header"
            && footer["kind"] == "footer"
            && footer["diagnostics_complete"] == true
    );
    ensure!(
        header["limits"]["ordinary_records"] == 24576
            && header["limits"]["exceptional_records"] == 8192
    );
    ensure!(
        header["limits"]["heap_bytes"]
            .as_u64()
            .is_some_and(|heap| heap + 8192 <= 16 * 1024 * 1024)
    );
    ensure!(
        bytes <= 64 * 1024 * 1024
            && footer["bytes_written"] == bytes
            && footer["records_written"] == records.len() as u64 - 2
    );
    let kinds = footer["kinds"]
        .as_array()
        .context("diagnostic kind totals missing")?;
    ensure!(
        kinds.len() == 5
            && kinds
                .iter()
                .all(|kind| kind["omitted"] == 0 && kind["filtered"] == 0)
    );
    ensure!(
        footer["counter_overflow"] == false
            && footer["sequence_exhausted"] == false
            && footer["oversized_records"] == 0
    );
    const KIND_NAMES: [&str; 5] = [
        "count_observation",
        "ownership_transition",
        "count_decision",
        "publication",
        "capture_health",
    ];
    let mut observed = [0u64; 5];
    let mut occupancy = [0u64; 2];
    for row in &records[1..records.len() - 1] {
        let name = row["kind"]
            .as_str()
            .context("diagnostic row kind missing")?;
        let index = KIND_NAMES
            .iter()
            .position(|known| *known == name)
            .context("unknown diagnostic row kind")?;
        observed[index] += 1;
        ensure!(
            row["decision"].is_null()
                || matches!(
                    row["decision"].as_str(),
                    Some("staged" | "placed" | "rejected" | "withheld" | "pending")
                ),
            "unknown diagnostic decision"
        );
        let exceptional = matches!(name, "ownership_transition" | "capture_health")
            || matches!(
                row["decision"].as_str(),
                Some("rejected" | "withheld" | "pending")
            );
        occupancy[usize::from(exceptional)] += 1;
    }
    ensure!(
        occupancy[0] <= 24576 && occupancy[1] <= 8192,
        "retained default ring capacity exceeded"
    );
    ensure!(
        observed.iter().sum::<u64>()
            == footer["records_written"]
                .as_u64()
                .context("export row count")?
    );
    for (index, kind) in kinds.iter().enumerate() {
        let keys: BTreeSet<_> = kind
            .as_object()
            .context("kind counters must be an object")?
            .keys()
            .map(String::as_str)
            .collect();
        ensure!(
            keys == BTreeSet::from(["produced", "retained", "evicted", "filtered", "omitted"]),
            "unexpected footer counter vocabulary/order"
        );
        ensure!(
            kind["retained"].as_u64() == Some(observed[index]),
            "footer retained count differs from actual {} rows",
            KIND_NAMES[index]
        );
    }
    for kind in kinds {
        let total = |name: &str| kind[name].as_u64().context("diagnostic kind counter");
        ensure!(
            total("produced")?
                == total("retained")? + total("evicted")? + total("filtered")? + total("omitted")?
        );
    }
    // CountObservation is always ordinary. OwnershipTransition/CaptureHealth
    // are always exceptional. Their actual evictions prove each default ring
    // really filled; CountDecision totals alone cannot distinguish the rings.
    let ordinary_evicted = kinds[0]["evicted"]
        .as_u64()
        .context("ordinary eviction total")?;
    let exceptional_evicted = kinds[1]["evicted"]
        .as_u64()
        .context("transition eviction total")?
        + kinds[4]["evicted"]
            .as_u64()
            .context("health eviction total")?;
    ensure!(
        ordinary_evicted > 0 && exceptional_evicted > 0,
        "both default rings must actually wrap"
    );
    ensure!(
        occupancy == [24576, 8192],
        "wrapped default rings must retain their complete capacities without omissions"
    );
    let produced: u64 = kinds
        .iter()
        .map(|kind| kind["produced"].as_u64().unwrap_or(0))
        .sum();
    ensure!(produced > 24576 + 8192);
    let sequences: BTreeSet<_> = records
        .iter()
        .filter_map(|row| row["seq"].as_u64())
        .collect();
    ensure!(sequences.len() == records.len() - 2);
    let mut previous = 0;
    let mut missing_context = false;
    for row in &records[1..records.len() - 1] {
        let seq = row["seq"].as_u64().context("diagnostic sequence")?;
        ensure!(seq > previous);
        previous = seq;
        for field in ["observation_ref", "transition_ref"] {
            if !row[field].is_null() {
                let reference = row[field]["seq"].as_u64().context("reference sequence")?;
                ensure!(reference < seq);
                match row[field]["status"].as_str() {
                    Some("retained") => ensure!(sequences.contains(&reference)),
                    Some("not_retained") => {
                        ensure!(
                            !sequences.contains(&reference) && row["history_complete"] == false
                        );
                        missing_context = true;
                    }
                    _ => bail!("diagnostic reference invented an unknown retention status"),
                }
            }
        }
    }
    let (fence_sum, proof_sum, staged_sum) =
        check_terminal_pairs_schedule(records, b_modules, expected_caller, counted, shared)?;
    let (shared_from, shared_through) =
        check_retained_shared_suffix(records, b_modules, expected_caller, counted, shared)?;
    ensure!(
        missing_context,
        "wrapped export needs truthful lost-history context"
    );
    eprintln!(
        "G21_WRAP ordinary_produced_lower_bound={} exceptional_produced_lower_bound={} records={} retained_shared=({shared_from},{shared_through}] fence_abs_sum={fence_sum} proof_abs_sum={proof_sum} staged_sum={staged_sum}",
        24576 + ordinary_evicted,
        8192 + exceptional_evicted,
        records.len() - 2
    );
    Ok(())
}

/// Validate the useful retained shared suffix against the same32 indexed B
/// terminal pairs. The first retained shared unit may straddle either ring's
/// eviction boundary. Every later unit through the independently issued final
/// shared absolute must remain once per pair; only the common suffix with
/// retained original reads is reported as proven. No lost prefix is rebuilt.
fn check_retained_shared_suffix(
    records: &[serde_json::Value],
    b_modules: &BTreeSet<String>,
    expected_caller: Option<&str>,
    counted: u64,
    shared: u64,
) -> Result<(u64, u64)> {
    ensure!(
        (3..=COUNTED).contains(&counted) && (1..=SHARED).contains(&shared),
        "invalid retained suffix schedule"
    );
    let end = counted + shared;
    let by_seq: BTreeMap<_, _> = records
        .iter()
        .filter_map(|row| row["seq"].as_u64().map(|seq| (seq, row)))
        .collect();
    let terminal: Vec<_> = records
        .iter()
        .filter(|row| {
            row["kind"] == "publication"
                && row["decision"] == "placed"
                && row["module_id"]
                    .as_str()
                    .is_some_and(|module| b_modules.contains(module))
        })
        .collect();
    ensure!(
        terminal.len() == TARGETS as usize && b_modules.len() == TARGETS as usize,
        "need all32 indexed terminal pairs"
    );
    let caller = expected_caller
        .or_else(|| terminal.first().and_then(|row| row["caller"].as_str()))
        .context("terminal caller missing")?;
    let mut pairs = BTreeSet::new();
    for row in terminal {
        ensure!(row["caller"] == caller, "foreign terminal caller");
        ensure!(
            pairs.insert(row["pair"].as_str().context("terminal pair")?),
            "duplicate terminal pair"
        );
    }
    let exceptional_cut = records
        .iter()
        .filter(|row| {
            matches!(
                row["kind"].as_str(),
                Some("ownership_transition" | "capture_health")
            ) || matches!(
                row["decision"].as_str(),
                Some("rejected" | "withheld" | "pending")
            )
        })
        .filter_map(|row| row["seq"].as_u64())
        .min()
        .context("retained exceptional boundary missing")?;
    let mut units: BTreeMap<&str, BTreeMap<u64, &serde_json::Value>> = BTreeMap::new();
    for row in records
        .iter()
        .filter(|row| row["kind"] == "count_decision" && row["decision"] == "withheld")
    {
        let interval = row["after"].as_u64().zip(row["through"].as_u64());
        let in_shared = interval.is_some_and(|(after, through)| after < end && through > counted);
        if row["reason"] != "shared_owner" && !in_shared {
            continue;
        }
        let pair = row["pair"].as_str().context("shared suffix pair")?;
        let (after, through) = interval.context("shared suffix interval")?;
        ensure!(
            pairs.contains(pair)
                && row["caller"] == caller
                && row["module_id"].is_null()
                && row["reason"] == "shared_owner"
                && after >= counted
                && after.checked_add(1) == Some(through)
                && through <= end
                && row["absolute"] == through,
            "retained shared interval or lineage invalid: {row}"
        );
        let seq = row["seq"].as_u64().context("shared decision seq")?;
        let reference = row["observation_ref"]["seq"]
            .as_u64()
            .context("shared original ref")?;
        ensure!(
            reference < seq,
            "shared reference does not precede decision"
        );
        match row["observation_ref"]["status"].as_str() {
            Some("retained") => {
                original_diagnostic_read(&by_seq, row, caller, true)?;
            }
            Some("not_retained") => ensure!(
                !by_seq.contains_key(&reference) && row["history_complete"] == false,
                "lost shared original must remain explicitly unavailable"
            ),
            _ => bail!("shared original has no truthful retention status"),
        }
        ensure!(
            units
                .entry(pair)
                .or_default()
                .insert(through, row)
                .is_none(),
            "duplicate retained shared pair/unit"
        );
    }
    let mut common_start = counted + 1;
    let mut first_units = BTreeSet::new();
    for pair in &pairs {
        let held = units
            .get(pair)
            .context("terminal pair has no retained shared suffix")?;
        let first = *held.first_key_value().context("empty shared suffix")?.0;
        first_units.insert(first);
        let mut retained_from = end + 1;
        let mut seen_retained = false;
        let mut previous_post = None;
        for absolute in first..=end {
            let row = held
                .get(&absolute)
                .context("hole in retained shared pair suffix")?;
            let pre = row["pre"].as_u64().context("shared PRE")?;
            let post = row["post"].as_u64().context("shared POST")?;
            ensure!(
                pre <= post && previous_post.is_none_or(|previous| previous < pre),
                "retained shared read intervals overlap/reverse"
            );
            previous_post = Some(post);
            if row["observation_ref"]["status"] == "retained" {
                if !seen_retained {
                    retained_from = absolute;
                }
                seen_retained = true;
            } else {
                ensure!(
                    !seen_retained,
                    "lost original inside a retained read suffix"
                );
            }
        }
        ensure!(
            retained_from <= end,
            "last issued shared unit lacks its retained original"
        );
        common_start = common_start.max(retained_from);
        let fences: Vec<_> = records
            .iter()
            .filter(|row| {
                row["kind"] == "count_decision"
                    && row["decision"] == "withheld"
                    && row["reason"] == "awaiting_fence"
                    && row["pair"] == *pair
                    && row["caller"] == caller
                    && row["after"] == end
                    && row["through"] == end + 1
            })
            .collect();
        ensure!(
            fences.len() == 1
                && fences[0]["pre"]
                    .as_u64()
                    .is_some_and(|pre| previous_post.is_some_and(|post| post < pre)),
            "shared suffix must precede its own unique terminal fence"
        );
    }
    ensure!(
        first_units.last().unwrap() - first_units.first().unwrap() <= 1,
        "retained boundary spans more than one issued round"
    );
    // A retained read at/after the exceptional cut cannot lose its later
    // withheld decision. Older reads may point into the genuinely lost prefix.
    let mut observed = BTreeSet::new();
    for row in records
        .iter()
        .filter(|row| row["kind"] == "count_observation")
    {
        let Some(absolute) = row["absolute"]
            .as_u64()
            .filter(|absolute| counted < *absolute && *absolute <= end)
        else {
            continue;
        };
        let pair = row["pair"].as_str().context("shared raw pair")?;
        ensure!(
            pairs.contains(pair) && row["caller"] == caller && observed.insert((pair, absolute)),
            "foreign/duplicate shared raw unit"
        );
        if row["seq"].as_u64().context("shared raw seq")? >= exceptional_cut {
            ensure!(
                units
                    .get(pair)
                    .is_some_and(|held| held.contains_key(&absolute)),
                "retained shared read lost its decision inside exceptional boundary"
            );
        }
    }
    Ok((common_start - 1, end))
}

/// Validate a bounded-system wrap export (cell 3): header `scope:
/// "system"` with an explicit null PID filter, every pid-bearing row
/// owned, and the terminal pairs bound to the live-observed owned
/// caller. Otherwise the full PID wrap contract applies unchanged.
/// Production stamps caller identity (with the adapter PID) on every
/// non-health record and leaves global health rows pid-less, so any
/// foreign or pid-less data row fails closed here.
fn check_wrap_records_system(
    records: &[serde_json::Value],
    bytes: u64,
    b_modules: &BTreeSet<String>,
    owned_pid: u32,
    owned_caller: &str,
) -> Result<()> {
    let header = records.first().context("diagnostic header missing")?;
    ensure!(
        header["kind"] == "header"
            && header["scope"] == "system"
            && header["mode"] == "native"
            && header.get("pid_filter") == Some(&serde_json::Value::Null),
        "system wrap needs an unfiltered native system header: {header}"
    );
    for row in &records[1..records.len() - 1] {
        if row["kind"] == "capture_health" {
            ensure!(
                row["pid"].is_null(),
                "global health row carries a pid: {row}"
            );
        } else {
            ensure!(
                row["pid"] == owned_pid,
                "system export carries a non-owned row: {row}"
            );
        }
    }
    check_wrap_records_core(
        records,
        bytes,
        b_modules,
        Some(owned_caller),
        COUNTED,
        SHARED,
    )
}

/// Bounded-system wrap export under an explicit schedule.
fn check_wrap_records_system_schedule(
    records: &[serde_json::Value],
    bytes: u64,
    b_modules: &BTreeSet<String>,
    owned_pid: u32,
    owned_caller: &str,
    counted: u64,
    shared: u64,
) -> Result<()> {
    let header = records.first().context("diagnostic header missing")?;
    ensure!(
        header["kind"] == "header"
            && header["scope"] == "system"
            && header["mode"] == "native"
            && header.get("pid_filter") == Some(&serde_json::Value::Null),
        "system wrap needs an unfiltered native system header: {header}"
    );
    for row in &records[1..records.len() - 1] {
        if row["kind"] == "capture_health" {
            ensure!(
                row["pid"].is_null(),
                "global health row carries a pid: {row}"
            );
        } else {
            ensure!(
                row["pid"] == owned_pid,
                "system export carries a non-owned row: {row}"
            );
        }
    }
    check_wrap_records_core(
        records,
        bytes,
        b_modules,
        Some(owned_caller),
        counted,
        shared,
    )
}

fn time_shape(value: &serde_json::Value, field: &str) -> Result<bool> {
    let stamp = value
        .get(field)
        .with_context(|| format!("missing temporal field {field}"))?;
    ensure!(
        stamp.is_null() || stamp.as_u64().is_some(),
        "invalid temporal field {field}"
    );
    Ok(!stamp.is_null())
}

fn primary_facts(document: &serde_json::Value, pid: u32, k: u64) -> Result<serde_json::Value> {
    primary_facts_schedule(document, pid, k, COUNTED)
}

/// Owned primary facts under an explicit counted-round schedule.
fn primary_facts_schedule(
    document: &serde_json::Value,
    pid: u32,
    k: u64,
    counted: u64,
) -> Result<serde_json::Value> {
    let caller = primary_pid_caller(document, pid)?;
    Ok(primary_facts_core_schedule(document, pid, k, caller, counted)?.0)
}

/// PID capture admits exactly the owned workload: one caller entry, the
/// owned PID, mapped and unretired.
fn primary_pid_caller(document: &serde_json::Value, pid: u32) -> Result<&serde_json::Value> {
    let callers = document["callers"].as_array().context("primary callers")?;
    ensure!(
        callers.len() == 1
            && callers[0]["pid"] == pid
            && callers[0]["lifecycle"] == "mapped"
            && callers[0]["retired"] == false
    );
    Ok(&callers[0])
}

/// System capture admits the machine: the owned caller must appear
/// exactly once, mapped and unretired. Foreign-only presence is allowed
/// here; borrowing owned modules is rejected separately.
fn primary_system_caller(
    document: &serde_json::Value,
    owned_pid: u32,
) -> Result<&serde_json::Value> {
    let callers = document["callers"].as_array().context("primary callers")?;
    let owned: Vec<_> = callers
        .iter()
        .filter(|caller| caller["pid"] == owned_pid)
        .collect();
    ensure!(
        owned.len() == 1,
        "system capture must admit the owned caller exactly once: pid={owned_pid}"
    );
    ensure!(
        owned[0]["lifecycle"] == "mapped" && owned[0]["retired"] == false,
        "owned caller is not an active mapping: {}",
        owned[0]["id"]
    );
    Ok(owned[0])
}

/// No foreign caller may carry an edge on an owned module: the fixture
/// providers exist only in the owned workload, so any such edge is
/// misattribution, never system-capture honesty.
fn check_owned_module_exclusivity(
    document: &serde_json::Value,
    owned_pid: u32,
    owned_modules: &BTreeSet<String>,
) -> Result<()> {
    let owned_ids: BTreeSet<&str> = document["callers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|caller| caller["pid"] == owned_pid)
        .filter_map(|caller| caller["id"].as_str())
        .collect();
    for edge in document["edges"].as_array().into_iter().flatten() {
        if edge["module"]
            .as_str()
            .is_some_and(|module| owned_modules.contains(module))
        {
            ensure!(
                edge["caller"]
                    .as_str()
                    .is_some_and(|id| owned_ids.contains(id)),
                "foreign caller borrows an owned module edge: {edge}"
            );
        }
    }
    Ok(())
}

/// Owned provider label from a module's paths: exactly one indexed
/// `provider-A-%02d.so` / `provider-B-%02d.so` suffix match. Returns the
/// label with whether it is an A-side provider.
fn provider_label(module: &serde_json::Value) -> Result<(String, bool)> {
    let mut labels = BTreeSet::new();
    if let Some(paths) = module["paths"].as_array() {
        for path in paths.iter().filter_map(|path| path.as_str()) {
            for side in ['A', 'B'] {
                if let Some(index) = provider_index(path, side) {
                    labels.insert((format!("provider-{side}-{index:02}.so"), side == 'A'));
                }
            }
        }
    }
    ensure!(
        labels.len() == 1,
        "owned module must identify exactly one expected indexed provider"
    );
    labels.into_iter().next().context("indexed provider label")
}

/// Shared owned-population core: loss-free native observation plus the
/// pinned indexed A/B edges for the validated caller. Returns the primary
/// facts with the owned module ids for exclusivity checks.
fn primary_facts_core_schedule(
    document: &serde_json::Value,
    pid: u32,
    k: u64,
    caller: &serde_json::Value,
    counted: u64,
) -> Result<(serde_json::Value, BTreeSet<String>)> {
    ensure!(
        (3..=COUNTED).contains(&counted),
        "invalid primary counted schedule"
    );
    ensure!(
        k == 0 || k == TARGETS,
        "startup disposition is all pairs or none: k={k}"
    );
    let observation = &document["observation"];
    ensure!(
        observation["lane"] == "native"
            && observation["settlement"] == "unsettled"
            && observation["retirement"] == "closed"
            && !ab_lifecycle_loss_detected(document),
        "expected loss-free native observation, closed retirement and explicitly unsettled capture"
    );
    let lifecycle = &observation["lifecycle"];
    for field in ["ring_loss", "malformed", "failed_quanta"] {
        ensure!(
            lifecycle[field].as_u64() == Some(0),
            "lifecycle failure or unavailable counter: {field}"
        );
    }
    ensure!(
        lifecycle["records"].as_u64().is_some() && lifecycle["recovery_rescans"].as_u64().is_some()
    );
    let witnesses = &observation["native_witnesses"];
    ensure!(witnesses["integrity"].as_u64() == Some(0) && witnesses["pending"].as_u64().is_some());
    let reasons = witnesses["unbound_reasons"]
        .as_object()
        .context("native unbound reasons missing")?;
    ensure!(reasons.values().all(|count| count.as_u64().is_some()));
    for field in ["ambiguous", "unresolved"] {
        ensure!(witnesses["placement"][field].as_u64().is_some());
    }
    let edges = doc_edges(document, pid);
    ensure!(
        edges.len() == 2 * TARGETS as usize,
        "need all64 owned edges, got {}",
        edges.len()
    );
    let modules = document["modules"].as_array().context("primary modules")?;
    let mut facts = BTreeMap::new();
    let mut module_ids = BTreeSet::new();
    let mut a_sum = 0u64;
    let mut b_sum = 0u64;
    for edge in edges {
        let matching: Vec<_> = modules
            .iter()
            .filter(|module| module["id"] == edge["module"])
            .collect();
        ensure!(matching.len() == 1, "edge module must be unique");
        let module = matching[0];
        ensure!(module_ids.insert(edge["module"].as_str().context("module ID")?.to_owned()));
        let (label, a) = provider_label(module)?;
        // Per-edge expectations come from the independently issued schedule.
        // Full cells keep260/259 on A and1 on each B; the short pilot keeps
        // its declared C projection. Diagnostics never supply these totals.
        let expected = if a { expected_a(counted, k) } else { 1 };
        let entries = &edge["entries"];
        let coverage = &entries["coverage"];
        ensure!(
            entries["count"] == expected
                && entries["observation"] == "observed"
                && entries["saturated"] == false
                && entries["in_flight"] == false
                && entries["cap"].as_u64().is_some()
        );
        // Snapshot edges carry mapping/module lifecycle, never the
        // event-only `presence`/`capture` presentation states.
        let expected_mapping = if a { "ended" } else { "mapped" };
        let expected_lifecycle = if a { "unloaded" } else { "mapped" };
        ensure!(
            edge["mapping"]["state"] == expected_mapping
                && module["lifecycle"] == expected_lifecycle
        );
        ensure!(module["unloaded_observed"].is_boolean());
        let state = coverage["state"].as_str().context("coverage state")?;
        ensure!(matches!(
            state,
            "counted" | "witnessed" | "watched_no_use" | "unknown"
        ));
        ensure!(
            coverage.get("reason").is_some()
                && coverage.get("detail").is_some()
                && coverage.get("lossy").is_some()
        );
        ensure!(
            (coverage["reason"].is_null() || coverage["reason"].is_string())
                && (coverage["detail"].is_null() || coverage["detail"].is_string())
                && (coverage["lossy"].is_null() || coverage["lossy"].is_boolean())
        );
        ensure!(
            coverage["reason"] != "loss" && coverage["lossy"] != true,
            "a genuine observation loss cannot qualify useful-count parity"
        );
        if !a {
            ensure!(state == "counted" && coverage["lossy"] == false);
        }
        let coverage_facts = serde_json::json!({"state":coverage["state"],
            "lossy":coverage["lossy"],"reason":coverage["reason"],"detail":coverage["detail"],
            "has_since":time_shape(coverage,"since_ns")?,"has_until":time_shape(coverage,"until_ns")?,
            "has_first":time_shape(coverage,"first_ns")?});
        let mapping = &edge["mapping"];
        let value = serde_json::json!({"mapping_state":mapping["state"],"mapping_evidence":mapping["evidence"],
            "mapping_reason":mapping["reason"],"mapping_interruptions":mapping["interruptions"],
            "has_mapping_first":time_shape(mapping,"first_seen_ns")?,"has_mapping_last":time_shape(mapping,"last_seen_ns")?,
            "count":entries["count"],"observation":entries["observation"],"saturated":entries["saturated"],
            "in_flight":entries["in_flight"],"cap":entries["cap"],
            "has_entry_first":time_shape(entries,"first_seen_ns")?,"has_entry_last":time_shape(entries,"last_seen_ns")?,
            "coverage":coverage_facts,"module_lifecycle":module["lifecycle"],
            "module_unloaded_observed":module["unloaded_observed"]});
        if a {
            a_sum += entries["count"].as_u64().context("A edge count")?;
        } else {
            b_sum += entries["count"].as_u64().context("B edge count")?;
        }
        ensure!(
            facts.insert(label, value).is_none(),
            "duplicate provider label"
        );
    }
    ensure!(
        facts.len() == 2 * TARGETS as usize
            && (0..TARGETS).all(|index| {
                facts.contains_key(&format!("provider-A-{index:02}.so"))
                    && facts.contains_key(&format!("provider-B-{index:02}.so"))
            }),
        "need one facts entry per indexed provider"
    );
    // Independently fixed totals; full cells retain12,800-k on A and32 on B.
    ensure!(
        a_sum == TARGETS * expected_a(counted, k),
        "A total {a_sum} differs from declared C={counted} k={k}"
    );
    ensure!(b_sum == TARGETS, "B total {b_sum} != 32");
    Ok((
        serde_json::json!({"edges":facts,"lane":observation["lane"],"settlement":observation["settlement"],
        "retirement":observation["retirement"],"caller_lifecycle":caller["lifecycle"],
        "caller_lifecycle_reason":caller["lifecycle_reason"],"caller_retired":caller["retired"],
        "lifecycle_failures":{"ring_loss":lifecycle["ring_loss"],"malformed":lifecycle["malformed"],
            "failed_quanta":lifecycle["failed_quanta"],"recovery_rescans":lifecycle["recovery_rescans"]},
        "native_failure_facts":{"integrity":witnesses["integrity"],"pending":witnesses["pending"],
            "unbound_reasons":witnesses["unbound_reasons"],"ambiguous":witnesses["placement"]["ambiguous"],
            "unresolved":witnesses["placement"]["unresolved"]}}),
        module_ids,
    ))
}

/// Extract owned primary facts from a bounded-system capture (cell 3):
/// the owned caller exactly once with the pinned A/B edges, and no
/// foreign caller borrowing an owned module. Foreign-only activity is
/// system-capture honesty, never owned evidence.
fn primary_facts_system(
    document: &serde_json::Value,
    owned_pid: u32,
    k: u64,
) -> Result<serde_json::Value> {
    primary_facts_system_schedule(document, owned_pid, k, COUNTED)
}

/// Owned primary facts from a bounded-system capture under an explicit
/// counted-round schedule.
fn primary_facts_system_schedule(
    document: &serde_json::Value,
    owned_pid: u32,
    k: u64,
    counted: u64,
) -> Result<serde_json::Value> {
    let caller = primary_system_caller(document, owned_pid)?;
    let (facts, modules) = primary_facts_core_schedule(document, owned_pid, k, caller, counted)?;
    check_owned_module_exclusivity(document, owned_pid, &modules)?;
    Ok(facts)
}

/// Post-run exact gap verification on the live-accumulated evidence (the
/// pre-`ended` flush makes repeats exact) under an explicit schedule:
/// startup `(1,2]` repeats must equal the live-validated `k`, each issued
/// shared unit needs exactly32 caller-bound retirement disclosures,
/// and the fence `(counted + shared, counted + shared + 1]` repeats must
/// be 32. Live accumulation — not a post-run file replay — because rotated
/// segments beyond retention are evicted: the refresh loop observes every
/// gap record exactly once (a sequence gap fails loudly), so its evidence
/// is the complete exact record including the flush rows.
fn verify_final_gaps_as(
    gaps: &[GapEvidence],
    caller: &str,
    modules_a: &[String],
    modules_b: &[String],
    k: u64,
    counted: u64,
    shared: u64,
) -> Result<()> {
    ensure!(
        modules_a.len() == TARGETS as usize && modules_b.len() == TARGETS as usize,
        "need all64 sharer module ids"
    );
    ensure!(k == 0 || k == TARGETS, "invalid startup disposition k={k}");
    let startup = startup_fence_repeats(gaps, caller);
    ensure!(
        startup == k,
        "final startup-fence repeats {startup} != live k={k}"
    );
    check_retirement_shared_checkpoint(gaps, caller, counted, shared)?;
    let fence = fence_gap_repeats_as(gaps, caller, counted, shared);
    ensure!(fence == TARGETS, "final fence repeats {fence} != 32");
    eprintln!(
        "G21_WRAP_GAPS caller={caller} k={k} startup={startup} shared_ranges={shared} repeats_per_range={TARGETS} fence={fence}"
    );
    Ok(())
}

/// Full-gate final gap verification (400 counted, 258 shared rounds).
fn verify_final_gaps(
    gaps: &[GapEvidence],
    caller: &str,
    modules_a: &[String],
    modules_b: &[String],
    k: u64,
) -> Result<()> {
    verify_final_gaps_as(gaps, caller, modules_a, modules_b, k, COUNTED, SHARED)
}

/// Consume terminal flush rows before checking exact repetitions. Stop
/// callbacks stop refreshing at proof completion, before the final writer flush.
fn verify_final_view_gaps(
    view: &mut PassView,
    events: &Path,
    pid: u32,
    k: u64,
    counted: u64,
    shared: u64,
) -> Result<()> {
    view.refresh(events, pid)?;
    verify_final_gaps_as(
        &view.evidence,
        view.caller_id.as_deref().context("final caller missing")?,
        &view.modules_a().context("final A module ids missing")?,
        &view.modules_b().context("final B module ids missing")?,
        k,
        counted,
        shared,
    )
}

/// The 32 owned B module ids from a primary document, matched by indexed
/// provider path suffix. Independent of the count oracle: the export
/// validator needs the module set even where counts already passed.
fn wrap_b_modules(document: &serde_json::Value, pid: u32) -> Result<BTreeSet<String>> {
    let modules = document["modules"].as_array().context("primary modules")?;
    let mut found = BTreeMap::new();
    for edge in doc_edges(document, pid) {
        let matching: Vec<_> = modules
            .iter()
            .filter(|module| module["id"] == edge["module"])
            .collect();
        if matching.len() != 1 {
            continue;
        }
        let module = matching[0];
        let id = edge["module"]
            .as_str()
            .context("edge module id")?
            .to_owned();
        if let Some(paths) = module["paths"].as_array() {
            for path in paths.iter().filter_map(|path| path.as_str()) {
                if let Some(index) = provider_index(path, 'B') {
                    found.insert(index, id.clone());
                }
            }
        }
    }
    ensure!(
        found.len() == TARGETS as usize,
        "need all32 B edges in the primary document, found {}",
        found.len()
    );
    Ok(found.into_values().collect())
}

/// G21 wrap cell shape: the PID wrap pair (cell 2) filters diagnostics
/// to the owned workload; the bounded system wrap pair (cell 3) captures
/// system-wide without a diagnostics PID filter, and the validators scope
/// every owned-population check to the owned caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WrapCell {
    Pid,
    System,
}

/// Validated wrap capture scope: a PID leg always carries the owned PID
/// as its diagnostics filter; a system leg is always unfiltered
/// (`pid_filter: None`, header `scope: "system"`, `pid_filter: null`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WrapScope {
    Pid { pid: u32 },
    System { owned_pid: u32 },
}
