
/// `check_terminal_pairs` with the terminal caller identity pinned to
/// the live-observed owned caller (system cell) and an explicit schedule.
/// `None` keeps the single-caller consistency check unpinned (PID cell).
/// The fence/proof shapes scale with the schedule: fence
/// `(counted + shared, counted + shared + 1]` withheld prefix and proof
/// placement `(base counted + shared + 1, absolute counted + shared + 2,
/// staged 1)` — `(658, 659]`/`(659, 660]` on the full schedule,
/// `(36, 37]`/`(37, 38]` on the pilot schedule.
fn check_terminal_pairs_schedule(
    records: &[serde_json::Value],
    b_modules: &BTreeSet<String>,
    expected_caller: Option<&str>,
    counted: u64,
    shared: u64,
) -> Result<(u64, u64, u64)> {
    ensure!(
        b_modules.len() == TARGETS as usize,
        "need all32 B module ids, got {}",
        b_modules.len()
    );
    let mut placements = BTreeSet::new();
    let mut proof_abs_sum = 0u64;
    let mut staged_sum = 0u64;
    let mut proof_modules = BTreeSet::new();
    let mut fence = BTreeSet::new();
    let mut fence_abs_sum = 0u64;
    let mut caller: Option<String> = None;
    let mut b_placements = 0u64;
    let mut per_module = BTreeMap::new();
    for row in records {
        let on_b = row["module_id"]
            .as_str()
            .is_some_and(|module| b_modules.contains(module));
        if row["kind"] == "publication" && row["decision"] == "placed" && on_b {
            b_placements += 1;
            let module = row["module_id"].as_str().unwrap_or_default().to_owned();
            *per_module.entry(module).or_insert(0u64) += 1;
            let base = row["base"].as_u64().unwrap_or(u64::MAX);
            let absolute = row["absolute"].as_u64().unwrap_or(0);
            let is_proof_shape = base == counted + shared + 1
                && absolute == counted + shared + 2
                && row["staged"] == 1;
            if !is_proof_shape && base < counted + shared + 1 && absolute > counted + shared {
                bail!("B placement overlaps the withheld fence interval: {row}");
            }
        }
        if row["kind"] == "publication"
            && row["decision"] == "placed"
            && on_b
            && row["base"] == counted + shared + 1
            && row["absolute"] == counted + shared + 2
            && row["staged"] == 1
            && row["edge_total"] == 1
            && row["observation_ref"]["status"] == "retained"
            && row["observation_ref"]["seq"].as_u64().is_some()
        {
            let (Some(baseline_post), Some(pre)) =
                (row["baseline_post"].as_u64(), row["pre"].as_u64())
            else {
                bail!("proof lacks a genuine recovery window: {row}");
            };
            ensure!(
                baseline_post < pre,
                "proof recovery is not strictly later than its fence: {row}"
            );
            let pair = row["pair"].as_str().context("placed pair")?.to_owned();
            let row_caller = row["caller"].as_str().context("placed caller")?.to_owned();
            match &caller {
                None => caller = Some(row_caller),
                Some(expected) => ensure!(
                    expected == &row_caller,
                    "terminal proofs span callers: {expected} vs {row_caller}"
                ),
            }
            if placements.insert(pair) {
                proof_abs_sum += row["absolute"].as_u64().context("proof absolute")?;
                staged_sum += row["staged"].as_u64().context("proof staged")?;
                proof_modules.insert(
                    row["module_id"]
                        .as_str()
                        .context("proof module")?
                        .to_owned(),
                );
            }
        }
        if row["kind"] == "count_decision"
            && row["decision"] == "withheld"
            && row["reason"] == "awaiting_fence"
            && row["after"] == counted + shared
            && row["through"] == counted + shared + 1
            && row["absolute"] == counted + shared + 1
            && row["observation_ref"]["status"] == "retained"
            && row["observation_ref"]["seq"].as_u64().is_some()
        {
            let pair = row["pair"].as_str().context("withheld pair")?.to_owned();
            let row_caller = row["caller"]
                .as_str()
                .context("withheld caller")?
                .to_owned();
            match &caller {
                None => caller = Some(row_caller),
                Some(expected) => ensure!(
                    expected == &row_caller,
                    "terminal fence spans callers: {expected} vs {row_caller}"
                ),
            }
            if fence.insert(pair) {
                fence_abs_sum += row["through"].as_u64().context("fence through")?;
            }
        }
    }
    ensure!(
        b_placements == 32,
        "B must carry exactly the 32 terminal proofs, found {b_placements} placements"
    );
    ensure!(
        per_module.len() == TARGETS as usize && per_module.values().all(|count| *count == 1),
        "each B module carries exactly its pair's proof: {per_module:?}"
    );
    ensure!(
        placements.len() == 32 && fence == placements,
        "all32 real pairs need recent withheld-prefix/recovery on B"
    );
    ensure!(
        proof_modules == *b_modules,
        "terminal proofs must span all32 B modules exactly once"
    );
    ensure!(
        fence_abs_sum == 32 * (counted + shared + 1)
            && proof_abs_sum == 32 * (counted + shared + 2)
            && staged_sum == 32,
        "terminal sums differ from per-pair {}/ {}/1 (counted={counted} shared={shared}): fence={fence_abs_sum} proof={proof_abs_sum} staged={staged_sum}",
        counted + shared + 1,
        counted + shared + 2,
    );
    if let Some(expected) = expected_caller {
        ensure!(
            caller.as_deref() == Some(expected),
            "terminal pairs bind caller {caller:?}, not the owned {expected}"
        );
    }
    Ok((fence_abs_sum, proof_abs_sum, staged_sum))
}

/// Full-gate terminal pairs (400 counted, 258 shared rounds).
fn check_terminal_pairs_as(
    records: &[serde_json::Value],
    b_modules: &BTreeSet<String>,
    expected_caller: Option<&str>,
) -> Result<(u64, u64, u64)> {
    check_terminal_pairs_schedule(records, b_modules, expected_caller, COUNTED, SHARED)
}

fn original_diagnostic_read(
    by_seq: &BTreeMap<u64, &serde_json::Value>,
    row: &serde_json::Value,
    caller: &str,
    require_caller: bool,
) -> Result<(u64, u64)> {
    ensure!(
        row["caller"] == caller,
        "decision has foreign caller: {row}"
    );
    ensure!(
        row["observation_ref"]["status"] == "retained",
        "original read is not retained: {row}"
    );
    let seq = row["seq"].as_u64().context("decision seq")?;
    let observation_seq = row["observation_ref"]["seq"]
        .as_u64()
        .context("observation ref seq")?;
    let observation = by_seq
        .get(&observation_seq)
        .context("referenced original read missing")?;
    let pre = row["pre"].as_u64().context("read PRE")?;
    let post = row["post"].as_u64().context("read POST")?;
    ensure!(
        observation_seq < seq
            && observation["kind"] == "count_observation"
            && observation["pair"] == row["pair"]
            && observation["absolute"] == row["absolute"]
            && observation["pre"] == pre
            && observation["post"] == post
            && pre <= post
            && (observation["caller"] == caller
                || !require_caller && observation["caller"].is_null()),
        "decision substituted its original pair/caller/read: {row}"
    );
    Ok((pre, post))
}

type ACountLineage = (String, BTreeMap<u64, (u64, u64)>);

/// Pair-bound staging establishes lineage and original reads. Ordinary Bound
/// staging commits through a null-pair direct publication; pending staging
/// commits through its actual placed/pending result. Neither shape supplies
/// the expected count: issued absolutes and committed milestones do.
fn check_a_count_lineage(
    records: &[serde_json::Value],
    by_seq: &BTreeMap<u64, &serde_json::Value>,
    caller: &str,
    module: &str,
    issued: &[u64],
    milestones: &[(u64, u64)],
) -> Result<ACountLineage> {
    let mut expected = BTreeMap::new();
    let mut base = 0u64;
    let mut total = 0u64;
    for absolute in issued.iter().copied() {
        ensure!(absolute > base, "issued A absolutes must advance");
        let committed: Vec<_> = milestones
            .iter()
            .filter(|milestone| milestone.0 == absolute)
            .collect();
        ensure!(committed.len() <= 1, "duplicate committed A milestone");
        let next_total = committed
            .first()
            .map_or(total + absolute - base, |milestone| milestone.1);
        ensure!(next_total >= total, "committed A history regressed");
        if next_total > total {
            ensure!(
                next_total - total == absolute - base,
                "A milestone contradicts issued growth"
            );
            expected.insert(absolute, (base, absolute - base, next_total));
        }
        base = absolute;
        total = next_total;
    }
    ensure!(
        milestones.contains(&(base, total)),
        "final A milestone must be independently sampled"
    );
    ensure!(
        milestones
            .iter()
            .filter(|milestone| milestone.0 > base)
            .all(|milestone| milestone.1 == total),
        "A history changed after its issued phase"
    );
    let mut pair = None;
    let mut stages = BTreeMap::new();
    for row in records.iter().filter(|row| {
        row["kind"] == "count_decision" && row["decision"] == "staged" && row["module_id"] == module
    }) {
        let absolute = row["absolute"].as_u64().context("A staged absolute")?;
        let (base, growth, _) = expected.get(&absolute).context("unissued A stage")?;
        let actual_pair = row["pair"].as_str().context("A staged pair")?;
        let known = pair.get_or_insert_with(|| actual_pair.to_owned());
        ensure!(
            known.as_str() == actual_pair,
            "one A module spans physical pairs"
        );
        ensure!(
            row["base"] == *base
                && row["staged"] == *growth
                && row["after"] == *base
                && row["through"] == absolute
                && matches!(
                    row["reason"].as_str(),
                    Some("sole_owner" | "pending_publication")
                ),
            "A stage differs from issued growth: {row}"
        );
        original_diagnostic_read(by_seq, row, caller, false)?;
        ensure!(stages.insert(absolute, row).is_none(), "duplicate A stage");
    }
    ensure!(stages.len() == expected.len(), "missing A stage");
    let pair = pair.context("initial A pair lineage missing")?;
    let mut finals = BTreeSet::new();
    let mut intervals = BTreeMap::new();
    for (absolute, (base, growth, total)) in &expected {
        let stage = stages[absolute];
        let seq = stage["seq"].as_u64().context("A stage seq")?;
        let next_stage = stages
            .range(absolute + 1..)
            .next()
            .and_then(|(_, row)| row["seq"].as_u64())
            .unwrap_or(u64::MAX);
        let direct = stage["reason"] == "sole_owner";
        let commits: Vec<_> = records
            .iter()
            .filter(|row| {
                row["kind"] == "publication"
                    && row["caller"] == caller
                    && row["module_id"] == module
                    && row["base"] == *base
                    && row["staged"] == *growth
                    && row["edge_total"] == *total
                    && row["seq"]
                        .as_u64()
                        .is_some_and(|at| seq < at && at < next_stage)
                    && if direct {
                        row["pair"].is_null()
                            && row["decision"].is_null()
                            && row["absolute"].is_null()
                            && row["observation_ref"].is_null()
                            && row["pre"].is_null()
                            && row["post"].is_null()
                            && row["reason"] == "context_unavailable"
                            && row["context_unavailable"] == true
                    } else {
                        row["decision"] == "placed"
                            && row["pair"] == pair
                            && row["absolute"] == *absolute
                            && !stage["pending"].is_null()
                            && row["pending"] == stage["pending"]
                            && row["observation_ref"] == stage["observation_ref"]
                    }
            })
            .collect();
        ensure!(
            commits.len() == 1,
            "A unit {absolute} needs exactly one genuine publication shape"
        );
        if !direct {
            original_diagnostic_read(by_seq, commits[0], caller, false)?;
        }
        finals.insert(commits[0]["seq"].as_u64().context("A publication seq")?);
        intervals.insert(
            *absolute,
            original_diagnostic_read(by_seq, stage, caller, false)?,
        );
    }
    for row in records
        .iter()
        .filter(|row| row["kind"] == "publication" && row["module_id"] == module)
    {
        ensure!(
            row["seq"].as_u64().is_some_and(|seq| finals.contains(&seq)),
            "extra A publication: {row}"
        );
    }
    Ok((pair, intervals))
}

/// Complete bounded-pilot proof, never an all-history claim after ring wrap.
/// Expected units come from the independently checked native schedule; opaque
/// diagnostic pairs acquire their indexed lineage from A, then must keep it
/// through every shared unit, their original fence and the matching B proof.
struct ACommittedMilestones {
    k: u64,
    rounds: Vec<(u64, Vec<u64>)>,
}

fn check_shared_pair_dispositions(
    records: &[serde_json::Value],
    caller: &str,
    modules_a: &[String],
    modules_b: &[String],
    counted: u64,
    shared: u64,
    committed: &ACommittedMilestones,
) -> Result<()> {
    let k = committed.k;
    ensure!(
        (3..=COUNTED).contains(&counted) && (1..=SHARED).contains(&shared),
        "invalid bounded pair schedule C={counted} S={shared}"
    );
    ensure!(k == 0 || k == TARGETS, "invalid startup disposition k={k}");
    ensure!(
        committed.rounds.len() == counted as usize
            && committed
                .rounds
                .iter()
                .enumerate()
                .all(|(index, (round, counts))| *round == index as u64 + 1
                    && counts.len() == TARGETS as usize
                    && counts.iter().all(|count| *count == expected_a(*round, k))),
        "need every independent committed A milestone for the declared native schedule"
    );
    let a_ids: BTreeSet<_> = modules_a.iter().cloned().collect();
    let b_ids: BTreeSet<_> = modules_b.iter().cloned().collect();
    ensure!(
        modules_a.len() == TARGETS as usize
            && modules_b.len() == TARGETS as usize
            && a_ids.len() == TARGETS as usize
            && b_ids.len() == TARGETS as usize
            && a_ids.is_disjoint(&b_ids),
        "need32 distinct indexed A/B module pairs"
    );
    check_terminal_pairs_schedule(records, &b_ids, Some(caller), counted, shared)?;
    let mut by_seq = BTreeMap::new();
    for row in records {
        if let Some(seq) = row["seq"].as_u64() {
            ensure!(
                by_seq.insert(seq, row).is_none(),
                "duplicate diagnostic seq {seq}"
            );
        }
    }
    let read = |row: &serde_json::Value, require_caller: bool| {
        original_diagnostic_read(&by_seq, row, caller, require_caller)
    };
    let mut pairs = BTreeMap::new();
    let mut a_units = Vec::with_capacity(TARGETS as usize);
    let issued: Vec<_> = (1..=counted).collect();
    for (index, module) in modules_a.iter().enumerate() {
        let milestones: Vec<_> = committed
            .rounds
            .iter()
            .map(|(absolute, counts)| (*absolute, counts[index]))
            .collect();
        let (pair, units) =
            check_a_count_lineage(records, &by_seq, caller, module, &issued, &milestones)?;
        ensure!(
            pairs.insert(pair, index).is_none(),
            "physical pair spans indexed A modules"
        );
        a_units.push(units);
    }
    let mut observations = vec![BTreeMap::new(); TARGETS as usize];
    let mut startup = BTreeSet::new();
    let mut shared_units = vec![BTreeMap::new(); TARGETS as usize];
    let mut fences = vec![None; TARGETS as usize];
    let mut proofs = vec![None; TARGETS as usize];
    for row in records {
        let pair = row["pair"].as_str().unwrap_or_default();
        if row["kind"] == "count_observation"
            && let Some(absolute) = row["absolute"].as_u64().filter(|absolute| *absolute > 0)
        {
            let index = *pairs.get(pair).context("read has no original A pair")?;
            ensure!(
                absolute <= counted + shared + 2
                    && row["reason"].is_null()
                    && (row["caller"] == caller || row["caller"].is_null())
                    && observations[index].insert(absolute, row).is_none(),
                "extra, foreign or invalid native unit read: {row}"
            );
        }
        if row["kind"] == "publication"
            && row["decision"] == "placed"
            && (row["caller"] == caller || pairs.contains_key(pair))
        {
            let index = *pairs
                .get(pair)
                .context("placement has no original A pair")?;
            if row["module_id"] == modules_a[index] {
                continue;
            }
            ensure!(
                row["module_id"] == modules_b[index]
                    && row["base"] == counted + shared + 1
                    && row["absolute"] == counted + shared + 2
                    && row["staged"] == 1
                    && row["edge_total"] == 1,
                "pair crossed module lineage or placed withheld growth: {row}"
            );
            let interval = read(row, true)?;
            ensure!(
                proofs[index]
                    .replace((
                        interval,
                        row["baseline_pre"].as_u64(),
                        row["baseline_post"].as_u64()
                    ))
                    .is_none(),
                "duplicate B proof for pair {pair}"
            );
        }
        if row["kind"] != "count_decision" || row["decision"] != "withheld" {
            continue;
        }
        let after = row["after"].as_u64();
        let through = row["through"].as_u64();
        let shared_interval = after
            .zip(through)
            .is_some_and(|(after, through)| after < counted + shared && through > counted);
        if row["reason"] == "shared_owner" || shared_interval {
            let index = *pairs
                .get(pair)
                .context("shared decision has no original A pair")?;
            let (after, through) = after.zip(through).context("shared interval missing")?;
            ensure!(
                row["reason"] == "shared_owner"
                    && row["module_id"].is_null()
                    && after >= counted
                    && after.checked_add(1) == Some(through)
                    && through <= counted + shared
                    && row["absolute"] == through,
                "shared pair interval differs from its issued unit: {row}"
            );
            let interval = read(row, true)?;
            ensure!(
                shared_units[index].insert(through, interval).is_none(),
                "duplicate shared unit for pair {pair}"
            );
        } else if row["reason"] == "awaiting_fence" && through == Some(2) {
            let index = *pairs
                .get(pair)
                .context("startup fence has no original A pair")?;
            ensure!(
                k == TARGETS
                    && after == Some(1)
                    && row["absolute"] == 2
                    && row["module_id"].is_null()
                    && startup.insert(index),
                "startup fence differs from the validated all-pair disposition: {row}"
            );
            read(row, false)?;
        } else if row["reason"] == "awaiting_fence"
            && through.is_some_and(|through| through > counted + shared)
        {
            let index = *pairs.get(pair).context("fence has no original A pair")?;
            ensure!(
                after == Some(counted + shared)
                    && through == Some(counted + shared + 1)
                    && row["absolute"] == counted + shared + 1
                    && row["module_id"].is_null(),
                "fence interval differs from its issued unit: {row}"
            );
            ensure!(
                fences[index].replace(read(row, true)?).is_none(),
                "duplicate fence for pair {pair}"
            );
        }
    }
    ensure!(startup.len() as u64 == k, "missing per-pair startup fence");
    for (index, units) in a_units.iter().enumerate() {
        for absolute in 1..=counted + shared + 2 {
            ensure!(
                observations[index].contains_key(&absolute),
                "pair {index} lacks issued native read {absolute}"
            );
        }
        let mut last_post = units.get(&counted).context("terminal A read missing")?.1;
        for absolute in counted + 1..=counted + shared {
            let (pre, post) = shared_units[index]
                .get(&absolute)
                .context("pair lacks an issued shared unit")?;
            ensure!(
                last_post < *pre,
                "shared original reads overlap or reverse on pair {index}"
            );
            last_post = *post;
        }
        let fence = fences[index].context("pair lacks its original fence")?;
        let (proof, baseline_pre, baseline_post) =
            proofs[index].context("pair lacks its B proof")?;
        ensure!(
            last_post < fence.0
                && fence.1 < proof.0
                && baseline_pre == Some(fence.0)
                && baseline_post == Some(fence.1),
            "pair {index} proof substituted or overlapped its original fence"
        );
    }
    Ok(())
}

/// Validate the 32 native targets against 32 genuinely distinct physical
/// objects: slot `4+i` must live in `libdemotion-common-{i:02}.so` under
/// `dir`, each file distinct by kernel maps key with the offset in range.
/// Returns the 32 per-slot file keys. Offsets within one file are one pair,
/// never 32: shared inodes are rejected.
fn native_target_files(
    targets: &[&serde_json::Value],
    dir: &Path,
) -> Result<Vec<p11scope_manifest::maps::ObjectKey>> {
    use scopekit_identity::file::probe::kernel_maps_key_for;
    use scopekit_heldfile::UnboundedProbeBudget;
    ensure!(targets.len() == 32, "need exactly32 native targets");
    let slots: BTreeSet<_> = targets
        .iter()
        .filter_map(|row| row["slot"].as_u64())
        .collect();
    ensure!(
        slots == (4..36).collect(),
        "native target slots must be4..35"
    );
    let mut keys = Vec::with_capacity(32);
    for row in targets {
        let slot = row["slot"].as_u64().context("target slot")?;
        let path = dir.join(format!("libdemotion-common-{:02}.so", slot - 4));
        let file = std::fs::File::open(&path)?;
        let key = kernel_maps_key_for(&file, &mut UnboundedProbeBudget).map(p11scope_manifest::identity::maps_object_key)
            .context("target file kernel maps key")?;
        let length = file.metadata()?.len();
        ensure!(
            row["ino"] == key.inode
                && row["dev_major"] == key.device.major
                && row["dev_minor"] == key.device.minor
                && row["offset"].as_u64().is_some_and(|offset| offset < length),
            "native target slot{slot} differs from its held object file"
        );
        keys.push(key);
    }
    ensure!(
        keys.iter().collect::<BTreeSet<_>>().len() == 32,
        "32 offsets in fewer than32 objects are not32 pairs"
    );
    Ok(keys)
}

/// Repeats of the module-bound shared-owner ambiguity gap for `module`.
fn ambiguity_repeats(gaps: &[GapEvidence], module: &str) -> u64 {
    gaps.iter()
        .filter(|gap| {
            gap.subject == "rejected demoted count"
                && gap.module.as_deref() == Some(module)
                && gap.reason.contains("after sharing appeared")
        })
        .map(|gap| gap.repeats)
        .sum()
}

/// Ordinary immutable pending-count rejection control, distinct from the
/// retirement path: at power-of-two rounds the folded
/// ambiguity gaps are mid-run exact and must read exactly `round` on each
/// of the 64 sharer modules (one pair per module, one disclosure per
/// round). Between checkpoints any value passes (power-of-two lower bounds
/// cannot gate); the pre-`ended` flush verifies the exact final 4 per
/// module retrospectively (live S=4).
fn check_shared_checkpoint(
    round: u64,
    gaps: &[GapEvidence],
    modules_a: &[String],
    modules_b: &[String],
) -> Result<()> {
    ensure!(
        modules_a.len() == TARGETS as usize && modules_b.len() == TARGETS as usize,
        "need all64 sharer module ids"
    );
    if !round.is_power_of_two() {
        return Ok(());
    }
    for module in modules_a.iter().chain(modules_b.iter()) {
        let repeats = ambiguity_repeats(gaps, module);
        ensure!(
            repeats == round,
            "shared round{round} needs exactly{round} ambiguity disclosures on {module}, found {repeats}"
        );
    }
    Ok(())
}

/// Native ledger check under an explicit schedule: the exact per-slot
/// call ledger plus phase ACKs for `counted` A rounds, `shared` shared
/// rounds, then fence and proof.
fn check_native_ledger_schedule(workload: &WrapWorkload, counted: u64, shared: u64) -> Result<()> {
    check_native_schedule(
        workload,
        &[
            ("a", counted),
            ("shared", shared),
            ("fence", 1),
            ("proof", 1),
        ],
    )
}

fn check_native_target_mapping(
    targets: &[&serde_json::Value],
    expected: p11scope_manifest::maps::ObjectKey,
    length: u64,
) -> Result<()> {
    ensure!(
        targets.iter().all(|row| {
            row["ino"] == expected.inode
                && row["dev_major"] == expected.device.major
                && row["dev_minor"] == expected.device.minor
                && row["offset"].as_u64().is_some_and(|offset| offset < length)
        }),
        "native ledger targets differ from held-FD kernel maps key {expected:?}: {targets:?}"
    );
    Ok(())
}

#[test]
fn operator_diagnostics_native_target_mapping_uses_kernel_maps_key() -> Result<()> {
    use scopekit_identity::file::probe::kernel_maps_key_for;
    use scopekit_heldfile::UnboundedProbeBudget;
    use std::os::unix::fs::MetadataExt;
    let mut file = tempfile::tempfile()?;
    file.write_all(&[0u8; 64])?;
    let metadata = file.metadata()?;
    let expected = kernel_maps_key_for(&file, &mut UnboundedProbeBudget).map(p11scope_manifest::identity::maps_object_key)
        .context("actual held-FD kernel maps key")?;
    let rows: Vec<_> = (0..32)
        .map(|offset| {
            serde_json::json!({
        "dev_major":expected.device.major,"dev_minor":expected.device.minor,
        "ino":expected.inode,"offset":offset})
        })
        .collect();
    let refs: Vec<_> = rows.iter().collect();
    check_native_target_mapping(&refs, expected, metadata.len())?;
    for field in ["dev_major", "dev_minor", "ino", "offset"] {
        let mut changed = rows.clone();
        changed[0][field] = if field == "offset" {
            metadata.len()
        } else {
            changed[0][field].as_u64().context("identity field")? + 1
        }
        .into();
        let changed_refs: Vec<_> = changed.iter().collect();
        ensure!(
            check_native_target_mapping(&changed_refs, expected, metadata.len()).is_err(),
            "foreign native target field accepted: {field}"
        );
    }
    let stat_device = p11scope_manifest::maps::Device {
        major: u64::from(libc::major(metadata.dev())),
        minor: u64::from(libc::minor(metadata.dev())),
    };
    if stat_device != expected.device {
        let wrong_domain = p11scope_manifest::maps::ObjectKey {
            device: stat_device,
            inode: expected.inode,
        };
        ensure!(check_native_target_mapping(&refs, wrong_domain, metadata.len()).is_err());
    }
    eprintln!("G21_NATIVE_TARGET_KEY maps={expected:?} stat_device={stat_device:?}");
    Ok(())
}

fn check_native_schedule(workload: &WrapWorkload, schedule: &[(&str, u64)]) -> Result<()> {
    let rows = jsonl_records(&workload.dir.path().join("calls.jsonl"))?;
    let identity = rows.first().context("native identity missing")?;
    ensure!(identity["kind"] == "identity" && identity["pid"] == workload.process.pid());
    ensure!(identity["nonce"] == "0123456789abcdef0123456789abcdef");
    let targets: Vec<_> = rows.iter().filter(|row| row["kind"] == "target").collect();
    let slots: BTreeSet<_> = targets
        .iter()
        .filter_map(|row| row["slot"].as_u64())
        .collect();
    let addresses: BTreeSet<_> = targets
        .iter()
        .map(|row| {
            (
                row["dev_major"].as_u64(),
                row["dev_minor"].as_u64(),
                row["ino"].as_u64(),
                row["offset"].as_u64(),
            )
        })
        .collect();
    ensure!(targets.len() == 32 && slots == (4..36).collect() && addresses.len() == 32);
    // The native fixture reports lexical /proc/maps device identity. A
    // map_files stat (self_mapped_identity) is the separate opened-file domain
    // and can have a different per-subvolume device on Btrfs.
    native_target_files(&targets, workload.dir.path())?;
    let calls: Vec<_> = rows.iter().filter(|row| row["kind"] == "call").collect();
    ensure!(
        calls.len() as u64
            == schedule
                .iter()
                .map(|(_, rounds)| rounds * TARGETS)
                .sum::<u64>()
    );
    let acknowledgements = jsonl_records(&workload.process.out)?;
    let mut sequence = 0usize;
    let mut previous = identity["ready_ns"]
        .as_u64()
        .context("native ready clock")?;
    for (phase, rounds) in schedule.iter().copied() {
        let event = match phase {
            "a" => "a-done",
            "shared" => "shared-done",
            "fence" => "fence-done",
            _ => "final-calls",
        };
        for round in 1..=rounds {
            for slot in 4..36 {
                let call = calls[sequence];
                sequence += 1;
                ensure!(
                    call["sequence"] == sequence as u64
                        && call["phase"] == phase
                        && call["round"] == round
                        && call["slot"] == slot
                );
                let before = call["before_call_ns"].as_u64().context("native entry")?;
                let after = call["after_return_ns"].as_u64().context("native return")?;
                ensure!(previous <= before && before < after && call["return_status"] == 0);
                previous = after;
            }
            let ack: Vec<_> = acknowledgements
                .iter()
                .filter(|row| row["event"] == event && row["round"] == round)
                .collect();
            ensure!(
                ack.len() == 1
                    && ack[0]["calls"] == sequence as u64
                    && ack[0]["t"].as_u64().is_some_and(|stamp| stamp >= previous)
            );
        }
    }
    let terminal = rows.last().context("native terminal missing")?;
    ensure!(
        terminal["kind"] == "complete"
            && terminal["complete"] == true
            && terminal["calls"] == sequence as u64
    );
    Ok(())
}

fn check_wrap_records(
    records: &[serde_json::Value],
    bytes: u64,
    b_modules: &BTreeSet<String>,
    pid: u32,
    owned_caller: &str,
) -> Result<()> {
    let header = records.first().context("diagnostic header missing")?;
    ensure!(header["scope"] == "pid" && header["mode"] == "native" && header["pid_filter"] == pid);
    check_wrap_records_core(
        records,
        bytes,
        b_modules,
        Some(owned_caller),
        COUNTED,
        SHARED,
    )
}

/// Wrap-export contract under an explicit schedule: the PID-cell scope
/// header plus the scope-free core.
fn check_wrap_records_schedule(
    records: &[serde_json::Value],
    bytes: u64,
    b_modules: &BTreeSet<String>,
    pid: u32,
    owned_caller: &str,
    counted: u64,
    shared: u64,
) -> Result<()> {
    let header = records.first().context("diagnostic header missing")?;
    ensure!(header["scope"] == "pid" && header["mode"] == "native" && header["pid_filter"] == pid);
    check_wrap_records_core(
        records,
        bytes,
        b_modules,
        Some(owned_caller),
        counted,
        shared,
    )
}
