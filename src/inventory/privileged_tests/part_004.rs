
/// The AB cell's lifecycle-loss verdict (round 3, F3-05): `Ok` when no
/// loss was detected and the cell may proceed; `Err` (the cell FAILS,
/// never passes-or-skips) when loss voids the qualification — after
/// proving the honest-loss shape on both edges first.
fn ab_lifecycle_loss_verdict(
    detected: bool,
    edge_a: &serde_json::Value,
    edge_b: &serde_json::Value,
    witnesses: &serde_json::Value,
) -> Result<()> {
    if !detected {
        return Ok(());
    }
    // R-C51-3: counted, or unknown with reason `loss` — never a
    // watch, never another unknown reason (review F6).
    for edge in [edge_a, edge_b] {
        ensure!(
            ab_edge_survives_lifecycle_loss(edge),
            "under lost lifecycle evidence the edge must read counted or unknown/loss: \
             {edge}; witnesses {witnesses}"
        );
    }
    // Round 2 (F6/S6): honest loss is checked above, but it voids
    // this qualification cell — returning success here would record
    // PASS without checking first-count, growth, finals, or stream
    // end. Pinned by `ab_lifecycle_loss_branch_fails_the_cell`.
    bail!("lifecycle loss voids the AB first-count qualification: {witnesses}");
}

/// Whether B's first count demonstrably held still across the idle
/// window (round 2, F5/S7): the first counted record published
/// strictly before gate2, plus a later counted record with the same
/// unchanged count — also before gate2 — with a pass commit between
/// the two in stream order (so a distinct idle pass carried the
/// unchanged count). A lone pre-gate2 record, or two records from the
/// same commit, proves no idle hold.
fn ab_idle_hold_across_commits(
    lines: &[serde_json::Value],
    caller_id: &str,
    module_id: &str,
    first: &EdgeRecord,
    gate2_ns: u64,
) -> bool {
    if first.at_ns >= gate2_ns {
        return false;
    }
    let mut hits = Vec::new();
    let mut commits = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        match line["kind"].as_str() {
            Some("pass_committed") => commits.push(index),
            Some("edge_observed") => {
                if line["event"]["caller"] != caller_id || line["event"]["module"] != module_id {
                    continue;
                }
                let at = line["at_ns"].as_u64();
                let count = line["event"]["entries"]
                    .get("count")
                    .and_then(|count| count.as_u64());
                let state = line["event"]["entries"]["coverage"]["state"].as_str();
                if let (Some(at), Some(count), Some(state)) = (at, count, state)
                    && at < gate2_ns
                    && state == "counted"
                    && count == first.count
                {
                    hits.push(index);
                }
            }
            _ => {}
        }
    }
    if hits.len() < 2 {
        return false;
    }
    let (lo, hi) = (hits[0], hits[hits.len() - 1]);
    commits.iter().any(|commit| *commit > lo && *commit < hi)
}

/// The observer's event log as the in-run gate witnesses read it: only
/// its `edge_observed` and `pass_committed` records, in stream order.
/// A line still being written does not parse and is skipped until the
/// next poll.
fn ab_gate_lines(events: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(events)
        .map(|text| {
            text.lines()
                .filter(|line| {
                    line.contains("\"edge_observed\"") || line.contains("\"pass_committed\"")
                })
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether an `edge_observed` record is `pid`'s edge to the module with
/// `inode`, by the record's own identity context (the run's final
/// document, which maps pids to stream ids, does not exist yet).
fn ab_is_edge_of(line: &serde_json::Value, pid: u32, inode: u64) -> bool {
    let context = &line["event"]["identity_context"];
    line["kind"] == "edge_observed"
        && context["caller"]["pid"] == pid
        && context["module"]["inode"] == inode
}

/// Gate1's readiness witness: the observer published `pid`'s edge to
/// the module as attached — `watched_no_use` (watched since its attach,
/// no use yet) or `counted`. The native lane counts only calls entered
/// after the attach; the attach lands in the pass's native half, after
/// its scan, so a fixed delay could open the gate while pass 0 was still
/// scanning and the eager call then ran before the attach, uncounted.
/// `unknown` (e.g. `not_attached`) never opens the gate.
fn ab_edge_armed(lines: &[serde_json::Value], pid: u32, inode: u64) -> bool {
    ab_edge_published_in(lines, pid, inode, &["watched_no_use", "counted"])
}

/// Whether the stream carries a record of `pid`'s edge to the module
/// with `inode` in one of `states`.
fn ab_edge_published_in(
    lines: &[serde_json::Value],
    pid: u32,
    inode: u64,
    states: &[&str],
) -> bool {
    lines.iter().any(|line| {
        ab_is_edge_of(line, pid, inode)
            && line["event"]["entries"]["coverage"]["state"]
                .as_str()
                .is_some_and(|state| states.contains(&state))
    })
}

/// B's pre-init readiness witness (the end of its quarantine): B's edge
/// is published watched but unused — attached, so its `C_Initialize`
/// will be counted — and A's first count is already published, so A
/// counts strictly before B by construction, not by a timing margin.
fn ab_pre_init_ready(lines: &[serde_json::Value], pid: u32, a_inode: u64, b_inode: u64) -> bool {
    ab_edge_published_in(lines, pid, b_inode, &["watched_no_use"])
        && ab_edge_published_in(lines, pid, a_inode, &["counted"])
}

/// Gate2's readiness witness: the stream already shows B's first count
/// held unchanged across a distinct idle commit — the same verdict the
/// cell asserts afterwards ([`ab_idle_hold_across_commits`]), here
/// without a gate bound because B cannot call again before gate2.
fn ab_first_count_held_idle(lines: &[serde_json::Value], pid: u32, inode: u64) -> bool {
    let Some((caller, module)) = lines
        .iter()
        .find(|line| ab_is_edge_of(line, pid, inode))
        .and_then(|line| {
            Some((
                line["event"]["caller"].as_str()?,
                line["event"]["module"].as_str()?,
            ))
        })
    else {
        return false;
    };
    let (series, _) = edge_series(lines, caller, module);
    series
        .iter()
        .find(|record| record.state == "counted")
        .is_some_and(|first| ab_idle_hold_across_commits(lines, caller, module, first, u64::MAX))
}

/// Canned stream lines for the gate-witness twins.
fn ab_witness_edge(seq: u64, pid: u32, inode: u64, state: &str, count: u64) -> serde_json::Value {
    serde_json::json!({
        "kind": "edge_observed",
        "seq": seq,
        "at_ns": seq * 10,
        "event": {
            "caller": format!("c{pid}"),
            "module": format!("m{inode}"),
            "entries": {"count": count, "coverage": {"state": state}},
            "identity_context": {
                "caller": {"pid": pid},
                "module": {"inode": inode},
            },
        },
    })
}

fn ab_witness_commit(seq: u64) -> serde_json::Value {
    serde_json::json!({"kind": "pass_committed", "seq": seq, "at_ns": seq * 10, "event": {}})
}

/// The gate1 twin: only an attached state of OUR caller's edge to OUR
/// module opens it. `not_attached`, another pid's watch, or our pid's
/// watch of another module hold the gate; dropping the state, pid or
/// inode match turns this red.
#[test]
fn ab_gate1_opens_only_on_our_attached_edge() {
    let (pid, a, b) = (41, 7, 8);
    assert!(!ab_edge_armed(&[], pid, a));
    let held = [
        ab_witness_edge(1, pid, a, "unknown", 0),
        ab_witness_commit(2),
        ab_witness_edge(3, pid + 1, a, "watched_no_use", 0),
        ab_witness_edge(4, pid, b, "watched_no_use", 0),
        ab_witness_commit(5),
    ];
    assert!(!ab_edge_armed(&held, pid, a));
    for state in ["watched_no_use", "counted"] {
        let mut lines = held.to_vec();
        lines.push(ab_witness_edge(6, pid, a, state, 0));
        assert!(ab_edge_armed(&lines, pid, a), "{state}");
    }
}

/// The pre-init twin: B watched but unused AND A counted, both for OUR
/// pid. Either half alone, B merely `not_attached`, B already counted,
/// or A counted under another pid holds the gate.
#[test]
fn ab_pre_init_opens_only_when_b_is_watched_and_a_counted() {
    let (pid, a, b) = (41, 7, 8);
    let b_watched = ab_witness_edge(1, pid, b, "watched_no_use", 0);
    let a_counted = ab_witness_edge(2, pid, a, "counted", 10);
    assert!(!ab_pre_init_ready(&[], pid, a, b));
    assert!(!ab_pre_init_ready(
        std::slice::from_ref(&b_watched),
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        std::slice::from_ref(&a_counted),
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        &[ab_witness_edge(1, pid, b, "unknown", 0), a_counted.clone()],
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        &[ab_witness_edge(1, pid, b, "counted", 1), a_counted.clone()],
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        &[
            b_watched.clone(),
            ab_witness_edge(2, pid + 1, a, "counted", 10)
        ],
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        &[
            b_watched.clone(),
            ab_witness_edge(2, pid, a, "watched_no_use", 0)
        ],
        pid,
        a,
        b
    ));
    assert!(ab_pre_init_ready(&[b_watched, a_counted], pid, a, b));
}

/// The file-level twin of [`ab_gate_lines`]: only `edge_observed` and
/// `pass_committed` records come back, in order; an unrelated record and
/// a torn last line (still being written) are skipped, and a missing
/// log reads empty.
#[test]
fn ab_gate_lines_keeps_only_complete_edge_and_commit_records() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let events = dir.path().join("system.jsonl");
    assert!(ab_gate_lines(&events).is_empty());
    let edge = ab_witness_edge(2, 41, 7, "watched_no_use", 0);
    let commit = ab_witness_commit(3);
    std::fs::write(
        &events,
        format!(
            "{{\"kind\": \"started\", \"seq\": 1, \"event\": {{}}}}\n{edge}\n{commit}\n\
             {{\"kind\": \"edge_observed\", \"seq\": 4, \"event\": {{\"caller\": \"c41\""
        ),
    )?;
    assert_eq!(ab_gate_lines(&events), vec![edge, commit]);
    Ok(())
}

/// The gate2 twin: B's first count must reappear unchanged after a
/// distinct commit. A lone counted record, an unchanged pair within one
/// commit, another edge's pair, or a grown count hold the gate.
#[test]
fn ab_gate2_opens_only_after_an_idle_commit_holds_the_first_count() {
    let (pid, a, b) = (41, 7, 8);
    let first = [
        ab_witness_edge(1, pid, b, "watched_no_use", 0),
        ab_witness_commit(2),
        ab_witness_edge(3, pid, b, "counted", 1),
        ab_witness_commit(4),
    ];
    assert!(!ab_first_count_held_idle(&first, pid, b));
    let mut same_commit = first[..3].to_vec();
    same_commit.push(ab_witness_edge(4, pid, b, "counted", 1));
    assert!(!ab_first_count_held_idle(&same_commit, pid, b));
    let mut other_edge = first.to_vec();
    other_edge.push(ab_witness_edge(5, pid, a, "counted", 1));
    other_edge.push(ab_witness_edge(6, pid, a, "counted", 1));
    assert!(!ab_first_count_held_idle(&other_edge, pid, b));
    let mut grown = first.to_vec();
    grown.push(ab_witness_edge(5, pid, b, "counted", 2));
    assert!(!ab_first_count_held_idle(&grown, pid, b));
    let mut held = first.to_vec();
    held.push(ab_witness_edge(5, pid, b, "counted", 1));
    assert!(ab_first_count_held_idle(&held, pid, b));
}

/// One stream position for P3's sequence check: the line's `seq`, its
/// write stamp, and its commit index (how many `pass_committed` lines
/// precede it in stream order).
struct AbOrderPoint {
    seq: u64,
    at_ns: u64,
    commit: usize,
}

/// Commit index of the line at `index`: the count of `pass_committed`
/// lines before it. Lines of one commit share the commit's stamp.
fn ab_commit_index(lines: &[serde_json::Value], index: usize) -> usize {
    lines[..index]
        .iter()
        .filter(|line| line["kind"] == "pass_committed")
        .count()
}

/// P3's sequence verdict: the caller was admitted before B was ever
/// observed. Order is judged by `seq`
/// (`docs/schema/inventory-events-v1.md`: `at_ns` is write time, one
/// `published_ns` stamps a whole commit, observations order by `seq`).
/// Equal stamps within one commit are legitimate; across commits the
/// stamps stay strict — a later commit never carries an earlier stamp.
fn ab_admission_precedes_b(admitted: &AbOrderPoint, first_b: &AbOrderPoint) -> Result<()> {
    ensure!(
        admitted.seq < first_b.seq,
        "caller admitted at seq {}, B first observed at seq {}",
        admitted.seq,
        first_b.seq
    );
    if admitted.commit == first_b.commit {
        ensure!(
            admitted.at_ns == first_b.at_ns,
            "one commit carries one stamp: admitted at {}, B first observed at {}",
            admitted.at_ns,
            first_b.at_ns
        );
    } else {
        ensure!(
            admitted.at_ns < first_b.at_ns,
            "caller admitted at {}, B first observed at {}",
            admitted.at_ns,
            first_b.at_ns
        );
    }
    Ok(())
}

/// The stream-wide commit-stamp check: commit stamps never run
/// backwards — a later commit must not carry an earlier `at_ns`.
fn ab_commit_stamps_nondecreasing(lines: &[serde_json::Value]) -> Result<()> {
    let mut previous: Option<u64> = None;
    for line in lines.iter().filter(|line| line["kind"] == "pass_committed") {
        let at_ns = line["at_ns"]
            .as_u64()
            .context("a pass_committed line without at_ns")?;
        if let Some(before) = previous {
            ensure!(
                before <= at_ns,
                "a later commit carries an earlier stamp: {before} then {at_ns}"
            );
        }
        previous = Some(at_ns);
    }
    Ok(())
}

/// The P3 sequence twin: the verdict judges order by `seq`, allows the
/// legitimate same-commit equal stamp, and keeps the stamps strict
/// across commits. Inverting the `seq` comparison (or dropping it for a
/// bare stamp check) turns the twin red.
#[test]
fn ab_admission_order_judges_by_seq_with_same_commit_equality() {
    let point = |seq: u64, at_ns: u64, commit: usize| AbOrderPoint { seq, at_ns, commit };
    // The legitimate same-commit stamp: equality allowed, seq decides.
    assert!(ab_admission_precedes_b(&point(1, 110, 0), &point(2, 110, 0)).is_ok());
    // Twin: the same stamps with broken seq order fail.
    assert!(ab_admission_precedes_b(&point(2, 110, 0), &point(1, 110, 0)).is_err());
    // One commit carries one stamp: same-commit skew fails.
    assert!(ab_admission_precedes_b(&point(1, 110, 0), &point(2, 120, 0)).is_err());
    // Across commits the stamps stay strict.
    assert!(ab_admission_precedes_b(&point(1, 110, 0), &point(9, 120, 1)).is_ok());
    assert!(ab_admission_precedes_b(&point(1, 110, 0), &point(9, 110, 1)).is_err());
    assert!(ab_admission_precedes_b(&point(1, 120, 0), &point(9, 110, 1)).is_err());
    // Seq order breaks across commits too.
    assert!(ab_admission_precedes_b(&point(9, 110, 1), &point(2, 120, 0)).is_err());
    // The stream-wide check: flat or rising commits pass, a backwards
    // commit fails.
    let commit = |at_ns: u64| serde_json::json!({"kind": "pass_committed", "at_ns": at_ns});
    assert!(ab_commit_stamps_nondecreasing(&[commit(10), commit(10), commit(20)]).is_ok());
    assert!(ab_commit_stamps_nondecreasing(&[commit(10), commit(9)]).is_err());
}

#[test]
fn ab_lifecycle_loss_predicate_accepts_only_honest_states() {
    let edge = |state: &str, reason: Option<&str>| serde_json::json!({"entries": {"coverage": {"state": state, "reason": reason}}});
    assert!(ab_edge_survives_lifecycle_loss(&edge("counted", None)));
    assert!(ab_edge_survives_lifecycle_loss(&edge(
        "unknown",
        Some("loss")
    )));
    assert!(!ab_edge_survives_lifecycle_loss(&edge(
        "watched_no_use",
        None
    )));
    assert!(!ab_edge_survives_lifecycle_loss(&edge(
        "unknown",
        Some("scan_only")
    )));
    assert!(!ab_edge_survives_lifecycle_loss(&edge("unknown", None)));
}

// F3-05 branch-forcing pin: detected loss voids the AB cell — the
// verdict is Err (the runner records FAIL: rc != 0, no
// `test result: ok. 1 passed` line), never Ok (PASS-or-skip) — even
// when both edges degrade honestly. Reverting the tail to `Ok(())`
// turns this pin red.
#[test]
fn ab_lifecycle_loss_branch_fails_the_cell() {
    let edge = |state: &str, reason: Option<&str>| serde_json::json!({"entries": {"coverage": {"state": state, "reason": reason}}});
    let honest = edge("counted", None);
    let witnesses = serde_json::json!({"unbound_reasons": {"lifecycle_loss": 1}});
    assert!(
        ab_lifecycle_loss_verdict(true, &honest, &honest, &witnesses).is_err(),
        "honest loss still voids the qualification"
    );
    assert!(
        ab_lifecycle_loss_verdict(false, &honest, &honest, &witnesses).is_ok(),
        "a clean run proceeds past the loss branch"
    );
    let watched = edge("watched_no_use", None);
    assert!(
        ab_lifecycle_loss_verdict(true, &honest, &watched, &witnesses).is_err(),
        "dishonest degradation under loss fails the shape check"
    );
}

// F3-05 (astra S4): detection covers the unbound reason, the gap, and
// a nonzero `observation.lifecycle.ring_loss` — each alone detects,
// and a clean document (or one with no lifecycle block) does not.
#[test]
fn ab_lifecycle_loss_detection_covers_ring_loss() {
    let doc = |witnesses: serde_json::Value,
               gaps: serde_json::Value,
               lifecycle: serde_json::Value| {
        serde_json::json!({"observation": {"native_witnesses": witnesses, "lifecycle": lifecycle}, "gaps": gaps})
    };
    let clean_witnesses = serde_json::json!({"unbound_reasons": {}});
    let no_gaps = serde_json::json!([]);
    let no_loss = serde_json::json!({"ring_loss": 0});
    assert!(!ab_lifecycle_loss_detected(&doc(
        clean_witnesses.clone(),
        no_gaps.clone(),
        no_loss.clone()
    )));
    assert!(ab_lifecycle_loss_detected(&doc(
        serde_json::json!({"unbound_reasons": {"lifecycle_loss": 1}}),
        no_gaps.clone(),
        no_loss.clone()
    )));
    assert!(ab_lifecycle_loss_detected(&doc(
        clean_witnesses.clone(),
        serde_json::json!([{"subject": "native capture lifecycle evidence lost"}]),
        no_loss.clone()
    )));
    assert!(ab_lifecycle_loss_detected(&doc(
        clean_witnesses.clone(),
        no_gaps.clone(),
        serde_json::json!({"ring_loss": 1})
    )));
    assert!(!ab_lifecycle_loss_detected(&serde_json::json!(
        {"observation": {"native_witnesses": clean_witnesses}, "gaps": []}
    )));
}

#[test]
fn ab_idle_hold_requires_two_unchanged_records_across_a_commit() {
    let record = |at_ns: u64, count: u64, state: &str| {
        serde_json::json!({"kind": "edge_observed", "at_ns": at_ns, "event": {
            "caller": "c0", "module": "m1",
            "entries": {"count": count, "coverage": {"state": state}}}})
    };
    let commit = serde_json::json!({"kind": "pass_committed", "event": {}});
    let first = EdgeRecord {
        seq: 1,
        at_ns: 10,
        count: 1,
        state: "counted".to_string(),
    };
    // Vacuous: a lone pre-gate2 record proves no hold.
    assert!(!ab_idle_hold_across_commits(
        &[record(10, 1, "counted")],
        "c0",
        "m1",
        &first,
        100
    ));
    // Same-commit pair: no idle pass between them.
    assert!(!ab_idle_hold_across_commits(
        &[record(10, 1, "counted"), record(20, 1, "counted")],
        "c0",
        "m1",
        &first,
        100
    ));
    // Cross-commit pair: a distinct idle pass carried the count.
    assert!(ab_idle_hold_across_commits(
        &[
            record(10, 1, "counted"),
            commit.clone(),
            record(20, 1, "counted")
        ],
        "c0",
        "m1",
        &first,
        100
    ));
    // First counted at/after gate2: not an idle hold.
    let late = EdgeRecord {
        seq: 1,
        at_ns: 100,
        count: 1,
        state: "counted".to_string(),
    };
    assert!(!ab_idle_hold_across_commits(
        &[
            record(10, 1, "counted"),
            commit.clone(),
            record(20, 1, "counted")
        ],
        "c0",
        "m1",
        &late,
        100
    ));
    // Changed count: not unchanged.
    assert!(!ab_idle_hold_across_commits(
        &[record(10, 1, "counted"), commit, record(20, 2, "counted")],
        "c0",
        "m1",
        &first,
        100
    ));
}
