
/// Drive one Running transaction to publication through the real lane
/// APIs (the future on-tick path, called directly): one begin, bounded
/// service/poll slices, exactly one published revision.
fn service_to_published(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    engine_changed: bool,
    tag: &str,
) -> Result<u64> {
    use crate::inventory_semantics::{JointServiceMode, JointWorkBudget};
    joint_drive_line(lane, coordinator, tag, "begin");
    lane.begin_joint_commit(engine_changed).map_err(|refusal| {
        let reason = match refusal {
            crate::inventory_semantics::JointCommitRefusal::NotInitialized => "not initialized",
            crate::inventory_semantics::JointCommitRefusal::OutstandingRequest => {
                "outstanding request"
            }
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired => {
                "disposition required"
            }
        };
        anyhow::anyhow!("{tag}: begin refused: {reason}")
    })?;
    let revision_before = coordinator.registry().published_revision();
    let started = Instant::now();
    let mut polls = 0u64;
    loop {
        // The drive line prints before the budget starts: the 10 ms
        // service slice covers the service work, never the logging
        // latency (a slow log, e.g. 9p in a guest, would otherwise
        // exhaust the slice and every service would no-op).
        joint_drive_line(lane, coordinator, tag, &format!("service{polls}"));
        let mut budget = JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        lane.service_joint(&mut *coordinator, JointServiceMode::Running, &mut budget)
            .map_err(|reason| {
                joint_drive_line(lane, coordinator, tag, "service-FAILED");
                anyhow::anyhow!(
                    "{tag}: service refused: {reason} waiters={:?}",
                    lane.joint_stuck_diagnostic_for_test(),
                )
            })?;
        joint_drive_line(lane, coordinator, tag, &format!("poll{polls}"));
        let mut budget = JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let commit = lane
            .poll_joint_commit(&mut *coordinator, &mut budget)
            .map_err(|reason| {
                joint_drive_line(lane, coordinator, tag, "poll-FAILED");
                anyhow::anyhow!(
                    "{tag}: commit poll refused: {reason} waiters={:?}",
                    lane.joint_stuck_diagnostic_for_test(),
                )
            })?;
        polls += 1;
        if let crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(
            receipt,
        ) = commit
        {
            // Per-transaction pin: the demand bound at `base` (sampled
            // when this original prepared, after any earlier demandless
            // publication landed) and published exactly once, at
            // base + 1. The global window count stays out: in System
            // scope an unbound demandless-drain original can publish
            // inside this window without ever binding the demand, and
            // that is not this transaction publishing twice. Services
            // and take-polls strictly alternate here, so no service
            // re-samples the base between this demand's publish and
            // its take.
            let base = lane.joint_drive_state_for_test().7;
            let revision_after = coordinator.registry().published_revision();
            eprintln!(
                "JOINT_R16 {tag} published base={base} receipt={} window={revision_before}->{revision_after}",
                receipt.registry_published,
            );
            ensure!(
                receipt.registry_published == base + 1,
                "{tag}: this transaction published exactly once: base {base} -> \
                 receipt {} (window {revision_before}->{revision_after})",
                receipt.registry_published,
            );
            return Ok(polls);
        }
        let scan_bound =
            crate::semantic_capture::TickLimits::default().pending_for + Duration::from_secs(3);
        ensure!(
            started.elapsed() < scan_bound,
            "{tag}: unpublished after {} polls ({} ms, bound {} ms); \
             stuck audit={:?} h3={:?} waiters={:?}",
            polls,
            started.elapsed().as_millis(),
            scan_bound.as_millis(),
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
        ensure!(
            started.elapsed() < Duration::from_secs(120),
            "{tag}: unpublished after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    }
}

/// The fixture's CALLS ledger: per-function entered counts, total entered,
/// total failed. The observer's exact populations are checked against
/// these, never against hardcoded counts.
fn ledger_calls(out: &Path) -> Result<(BTreeMap<String, u64>, u64, u64)> {
    let text = std::fs::read_to_string(out)?;
    let mut per_function = BTreeMap::new();
    let mut total = 0u64;
    let mut bad = 0u64;
    for line in text.lines().filter(|line| line.starts_with("CALLS ")) {
        let mut function = None;
        let mut entered = None;
        let mut failed = None;
        for token in line.split_whitespace() {
            if let Some(name) = token.strip_prefix("fn=") {
                function = Some(name.to_string());
            } else if let Some(count) = token.strip_prefix("n=") {
                entered = Some(count.parse::<u64>()?);
            } else if let Some(count) = token.strip_prefix("bad=") {
                failed = Some(count.parse::<u64>()?);
            }
        }
        let (Some(function), Some(entered), Some(failed)) = (function, entered, failed) else {
            anyhow::bail!("unparsable CALLS line: {line:?}")
        };
        *per_function.entry(function).or_insert(0) += entered;
        total += entered;
        bad += failed;
    }
    Ok((per_function, total, bad))
}

/// The first `t=` stamp on a ledger line with the given prefix.
fn ledger_stamp(out: &Path, prefix: &str) -> Result<u64> {
    let text = std::fs::read_to_string(out)?;
    for line in text.lines().filter(|line| line.starts_with(prefix)) {
        for token in line.split_whitespace() {
            if let Some(stamp) = token.strip_prefix("t=") {
                return Ok(stamp.parse::<u64>()?);
            }
        }
    }
    anyhow::bail!("no {prefix:?} stamp in {}", out.display())
}

/// One semantic edge's observable populations.
struct JointEdgeSnapshot {
    api_returns: Option<u64>,
    reduced: u64,
    joint: bool,
    /// Lossiness at this checkpoint: q3 excuses a shed edge only when it
    /// was already lossy at the q2 checkpoint that proved the equation.
    lossy: bool,
    started: Option<u64>,
    completed: Option<u64>,
    /// S1 mechanism rows as (mechanism, attributed calls, errors), by id.
    mechanisms: Vec<(u64, u64, u64)>,
}

fn joint_edge_snapshot(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
    module_substr: &str,
) -> Result<JointEdgeSnapshot> {
    let caller = caller_of(coordinator, pid)?;
    let module = module_of(coordinator, module_substr)?;
    let record = coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.caller == caller && record.module == module)
        .with_context(|| format!("no semantic edge for pid {pid} on {module_substr:?}"))?;
    let mut mechanisms: Vec<(u64, u64, u64)> = record
        .semantics
        .as_ref()
        .map(|edge| {
            edge.mechanisms()
                .iter()
                .map(|(id, row)| (*id, row.calls, row.errors))
                .collect()
        })
        .unwrap_or_default();
    mechanisms.sort();
    Ok(JointEdgeSnapshot {
        api_returns: record.api_returns,
        reduced: record.feed.reduced(),
        joint: record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
        lossy: record.lossy,
        started: record.semantics.as_ref().map(|edge| edge.started()),
        completed: record.semantics.as_ref().map(|edge| edge.completed()),
        mechanisms,
    })
}

/// Split a CALLS ledger's entered calls into the semantically admitted
/// population (`api_returns`/`reduced`) and the count-only population.
/// Conversion refuses COUNT_ONLY slots, so the observer's exact semantic
/// populations are the semantic side, never the raw ledger total. Unknown
/// names count as count-only: without a descriptor they have no slot and
/// are never observed.
fn ledger_semantic_split(per_function: &BTreeMap<String, u64>) -> (u64, u64) {
    let mut semantic = 0u64;
    let mut count_only = 0u64;
    for (function, entered) in per_function {
        let admitted = crate::kinds::descriptor(function).is_some_and(|descriptor| {
            descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        });
        if admitted {
            semantic = semantic.saturating_add(*entered);
        } else {
            count_only = count_only.saturating_add(*entered);
        }
    }
    (semantic, count_only)
}

/// Count registry gaps with an exact subject/reason/caller triple,
/// summing repeat counts: the registry publishes one gap row per run
/// and bumps repeats, so identical refusals share a row. This is the
/// disclosed side of an expected refusal (count-only slot, no-receipt
/// admission).
fn count_disclosed_gaps(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
    reason: &str,
    caller: Option<crate::discovery::caller_registry::CallerId>,
) -> u64 {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == subject && gap.reason == reason && gap.caller == caller)
        .map(|(_, repeats)| *repeats)
        .fold(0u64, |total, repeats| total.saturating_add(repeats))
}

/// Entries (not repeats) of caller-less gaps with one subject: the
/// unrouted-shed disclosure beside the lane shed counter, and the
/// capacity shed that has no counter.
fn count_callerless_gap_entries(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> usize {
    let gaps = if subject.starts_with("semantic calls unrouted") {
        coordinator.registry().settled_gaps_for_test()
    } else {
        coordinator.registry().gaps()
    };
    gaps.iter()
        .filter(|gap| gap.caller.is_none() && gap.subject == subject)
        .count()
}

/// Trusted Joint-branch selector. `journal_linked` latches from the
/// drain producers on the birth path, so it still reads the test
/// default (true) when zero births flowed (total shed). Joint
/// installs prove a real linked world; a latched false proves the
/// latch ran (births flowed, producers unlinked); linked-true with
/// zero installs is the unattributed default.
enum JointBranch {
    Linked,
    S1,
    Unattributed,
}

fn joint_branch(coordinator: &InventoryCoordinator<OsProcessSource>) -> JointBranch {
    if coordinator.registry().joint_feeds() > 0 {
        JointBranch::Linked
    } else if !coordinator.registry().journal_linked() {
        JointBranch::S1
    } else {
        JointBranch::Unattributed
    }
}

/// Uniform semantic reconciliation (release-path §4.3): every entered
/// fixture call is attributed on its edge (`api`), refused at input
/// as count-only (`slot`), refused before application for an unproven
/// or unbound instance (`inst`, counted per call), or shed in the
/// named caller-less route-loss gap whose total the lane counts
/// (`shed`). Only fixtures call into the providers, so the lane shed
/// total is all fixture calls. Per-owner api/slot never exceed their
/// ledger splits (no over-attribution, no over-refusal); the global
/// entered equation then subsumes strict per-owner exactness when
/// nothing sheds, and accepts exactly the disclosed outcome
/// otherwise. A silent drop breaks the equation. Capacity shed has
/// no counter, so any capacity gap fails; shed without a printed
/// named gap or a pending settle disclosure (or with suppressed
/// disclosure) fails too.
///
/// Owners are (name, sem, count_only, entered, api, slot, inst).
fn assert_semantic_reconciled(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane_shed: u64,
    tag: &str,
    owners: &[(&str, u64, u64, u64, u64, u64, u64)],
) -> Result<()> {
    let mut parts = Vec::new();
    let (mut entered_sum, mut api_sum, mut slot_sum, mut inst_sum) = (0u64, 0u64, 0u64, 0u64);
    for (name, sem, count_only, entered, api, slot, inst) in owners {
        ensure!(
            api <= sem,
            "{tag}: {name} never over-attributes: api {api} <= sem {sem}"
        );
        ensure!(
            slot <= count_only,
            "{tag}: {name} never over-refuses: slot {slot} <= count-only {count_only}"
        );
        parts.push(format!(
            "{name}(entered={entered} sem={sem} api={api} co={count_only} slot={slot} inst={inst})"
        ));
        entered_sum += entered;
        api_sum += api;
        slot_sum += slot;
        inst_sum += inst;
    }
    // Aggregates disclose at settle: mid-run sheds prove
    // disclosed-or-pending (retained rows plus accumulator keys
    // awaiting disclosure), never silent. Pending is read first:
    // when accumulators hold sheds, retained rows are counted raw
    // (the guarded counter would fail closed here by design, since
    // this mid-run helper must not settle).
    let pending = coordinator.registry().unrouted_pending_entries_for_test();
    let retained = if pending == 0 {
        count_callerless_gap_entries(coordinator, "semantic calls unrouted")
    } else {
        coordinator
            .registry()
            .gaps()
            .iter()
            .filter(|gap| gap.caller.is_none() && gap.subject == "semantic calls unrouted")
            .count()
    };
    let unrouted_entries = retained + pending;
    let capacity_entries =
        count_callerless_gap_entries(coordinator, "semantic call outcome capacity");
    let suppressed = coordinator.registry().gaps_suppressed();
    eprintln!(
        "JOINT_R16 {tag}-reconcile {} shed={lane_shed} \
         unrouted_entries={unrouted_entries} capacity_entries={capacity_entries} \
         suppressed={suppressed}",
        parts.join(" ")
    );
    ensure!(
        capacity_entries == 0,
        "{tag}: no capacity shed without a counter: {capacity_entries} entries"
    );
    ensure!(
        lane_shed == 0 || (unrouted_entries > 0 && suppressed == 0),
        "{tag}: shed calls are disclosed in a printed named gap: shed {lane_shed}, \
         entries {unrouted_entries}, suppressed {suppressed}"
    );
    ensure!(
        entered_sum == api_sum + lane_shed + slot_sum + inst_sum,
        "{tag}: every entered call is attributed, slot-refused, instance-refused or disclosed-shed: \
         entered {entered_sum} vs api {api_sum} + shed {lane_shed} + slot {slot_sum} + inst {inst_sum}"
    );
    Ok(())
}

/// Observed caller-less gaps with varying reasons (the unrouted shed
/// embeds per-event counts and scan refusals embed refusal kinds, so
/// no fixed reason can name them): each observed (subject, reason)
/// triple for the quiet check to excuse. The reconciliation equation
/// (not the quiet check) validates the shed counts.
fn observed_callerless_gaps(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subjects: &[&str],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for gap in coordinator.registry().settled_gaps_for_test() {
        if gap.caller.is_some() || !subjects.contains(&gap.subject.as_str()) {
            continue;
        }
        let key = (gap.subject.clone(), gap.reason.clone());
        if !out.contains(&key) {
            out.push(key);
        }
    }
    out
}

/// Sorted fingerprint of every semantic edge's observable populations.
/// The idle loop proves ambient lifecycle publishes move none of them.
fn joint_edges_fingerprint(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    let mut rows: Vec<String> = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| {
            format!(
                "{:?}/{:?} api={:?} red={} joint={} st={:?} co={:?} lossy={} reasons={:?}",
                record.caller,
                record.module,
                record.api_returns,
                record.feed.reduced(),
                record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
                record.semantics.as_ref().map(|edge| edge.started()),
                record.semantics.as_ref().map(|edge| edge.completed()),
                record.lossy,
                record.reasons,
            )
        })
        .collect();
    rows.sort();
    rows
}

/// Sorted fingerprint of every published gap row with its repeat count.
fn joint_gaps_fingerprint(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    let registry = coordinator.registry();
    let mut rows: Vec<String> = registry
        .settled_gaps_for_test()
        .iter()
        .zip(registry.gap_repeats().iter())
        .map(|(gap, repeats)| format!("{gap:?} x{repeats}"))
        .collect();
    rows.sort();
    rows.push(format!("suppressed={}", registry.gaps_suppressed()));
    rows
}

/// The single disclosed reason for a caller-less scope-gap subject:
/// exactly one published row must carry the subject, else the
/// disclosure is missing or ambiguous and no exemption can pin it.
fn disclosed_scope_reason(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> Result<String> {
    let mut reasons = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == subject)
        .map(|gap| gap.reason.clone())
        .collect::<Vec<_>>();
    reasons.sort();
    reasons.dedup();
    ensure!(
        reasons.len() == 1,
        "{subject}: expected one disclosed reason, found {reasons:?}"
    );
    Ok(reasons.pop().expect("one reason checked"))
}

/// One disclosed gap population exempted from the quiet check: an exact
/// subject/reason/caller triple with a minimum and an optional maximum.
/// The exemption asserts the population first (never vacuous), then the
/// quiet check skips exactly those gaps.
struct QuietExemption<'a> {
    subject: &'a str,
    reason: &'a str,
    caller: Option<crate::discovery::caller_registry::CallerId>,
    min: u64,
    max: Option<u64>,
}

/// One edge whose semantic lane the cell stopped on purpose before the
/// quiet check (promotion: A's lane winds down and retires before qb).
/// The lane's terminal `Stopped` invalidation marks the edge lossy with
/// exactly the stop's boundary and cause, `{SemanticLoss, CaptureStopped}`
/// (the product contract pinned by
/// `native_semantic_finalize_invalidation_covers_domain_reasons`): the
/// caller lives on unobserved, so its count is a lower bound from the stop
/// on. That is a disclosure, not a lost call. The edge is excused from the
/// loss twins only while it carries exactly that disclosure (plus
/// `NoCalls` when no call was attributed before the stop) and the
/// attributed count the cell proved before the stop, with nothing
/// historical-only and no saturation; any other reason, a changed count, a
/// missing stop disclosure or a missing edge still fails.
struct StoppedEdge {
    caller: crate::discovery::caller_registry::CallerId,
    module: crate::discovery::caller_registry::ModuleId,
    /// The edge's attributed returns read before the stop.
    api_returns: Option<u64>,
}

/// The stopped-edge verdict over one edge's published state (pure, so the
/// unprivileged twins pin it).
fn check_stopped_edge(
    stopped: &StoppedEdge,
    lossy: bool,
    reasons: &BTreeSet<crate::discovery::caller_registry::instance_input::InstanceReason>,
    api_returns: Option<u64>,
    historical_only: u64,
    saturated: bool,
) -> Result<()> {
    use crate::discovery::caller_registry::instance_input::InstanceReason;
    let mut stop = BTreeSet::from([InstanceReason::SemanticLoss, InstanceReason::CaptureStopped]);
    if stopped.api_returns.is_none() {
        stop.insert(InstanceReason::NoCalls);
    }
    ensure!(
        lossy && *reasons == stop,
        "stopped edge {:?}/{:?} must carry exactly the stop disclosure {stop:?}: \
         lossy={lossy} reasons={reasons:?}",
        stopped.caller,
        stopped.module
    );
    ensure!(
        api_returns == stopped.api_returns && historical_only == 0 && !saturated,
        "stopped edge {:?}/{:?} keeps its pre-stop count {:?}: api={api_returns:?} \
         historical_only={historical_only} saturated={saturated}",
        stopped.caller,
        stopped.module,
        stopped.api_returns
    );
    Ok(())
}

/// One edge whose calls shed through a disclosed fault-era shed the cell
/// already proved exact (the q2 equation balanced over counted shed): the
/// edge is lossy with exactly the shed disclosure, `{SemanticLoss}` (plus
/// `NoCalls` when no call attributed). That is a disclosure, not a lost
/// call: every entered call sits in a counter. The edge is excused from
/// the loss twins only while it carries exactly that disclosure and the
/// attributed count the cell proved at the checkpoint; any other reason,
/// a changed count, or a missing edge still fails.
struct ShedEdge {
    caller: crate::discovery::caller_registry::CallerId,
    module: crate::discovery::caller_registry::ModuleId,
    /// The edge's attributed returns read at the checkpoint that proved
    /// the equation. Shed never attributes, so the count is pinned.
    api_returns: Option<u64>,
}

/// The shed-edge verdict over one edge's published state (pure, so the
/// unprivileged twins pin it).
fn check_shed_edge(
    shed: &ShedEdge,
    lossy: bool,
    reasons: &BTreeSet<crate::discovery::caller_registry::instance_input::InstanceReason>,
    api_returns: Option<u64>,
    historical_only: u64,
    saturated: bool,
) -> Result<()> {
    use crate::discovery::caller_registry::instance_input::InstanceReason;
    let mut disclosed = BTreeSet::from([InstanceReason::SemanticLoss]);
    if shed.api_returns.is_none() {
        disclosed.insert(InstanceReason::NoCalls);
    }
    ensure!(
        lossy && *reasons == disclosed,
        "shed edge {:?}/{:?} must carry exactly the shed disclosure {disclosed:?}: \
         lossy={lossy} reasons={reasons:?}",
        shed.caller,
        shed.module
    );
    ensure!(
        api_returns == shed.api_returns && historical_only == 0 && !saturated,
        "shed edge {:?}/{:?} keeps its checkpoint count {:?}: api={api_returns:?} \
         historical_only={historical_only} saturated={saturated}",
        shed.caller,
        shed.module,
        shed.api_returns
    );
    Ok(())
}

/// The quiet-path loss twins with disclosed exemptions. Anything else
/// loss-ish still fails.
fn assert_quiet_twins_except(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    exempt: &[QuietExemption<'_>],
) -> Result<()> {
    assert_quiet_twins_except_stopped(coordinator, tag, exempt, &[], &[])
}

/// [`assert_quiet_twins_except`] plus edges whose lane the cell stopped on
/// purpose ([`StoppedEdge`]) and edges whose calls shed through a
/// disclosed fault-era shed the cell proved exact ([`ShedEdge`]): each
/// must exist and pass its strict verdict instead of the loss twins;
/// every other edge keeps the loss twins unchanged.
fn assert_quiet_twins_except_stopped(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    exempt: &[QuietExemption<'_>],
    stopped: &[StoppedEdge],
    shed: &[ShedEdge],
) -> Result<()> {
    for exemption in exempt {
        let count = count_disclosed_gaps(
            coordinator,
            exemption.subject,
            exemption.reason,
            exemption.caller,
        );
        let within_max = exemption.max.is_none_or(|max| count <= max);
        ensure!(
            count >= exemption.min && within_max,
            "{tag}: disclosed {:?}/{:?} gaps for {:?}: {count} (expected >={} {})",
            exemption.subject,
            exemption.reason,
            exemption.caller,
            exemption.min,
            exemption
                .max
                .map_or("".to_string(), |max| format!("and <={max}")),
        );
    }
    for (index, gap) in coordinator.registry().gaps().iter().enumerate() {
        let excused = exempt.iter().any(|exemption| {
            gap.subject == exemption.subject
                && gap.reason == exemption.reason
                && gap.caller == exemption.caller
        });
        if excused {
            continue;
        }
        let subject = gap.subject.to_lowercase();
        let reason = gap.reason.to_lowercase();
        // Gap labels judge loss; a bare file-path subject (an absolute
        // path, such as a hint gap's `.so` under TMPDIR) is not a
        // label, so a temp dir containing "loss" must not fail a
        // quiet cell. Labels with an embedded path still count, and
        // the reason check applies to every gap.
        let subject_is_path = gap.subject.starts_with('/');
        let subject_quiet = subject_is_path
            || (!subject.contains("loss")
                && !subject.contains("lost")
                && !subject.contains("refused")
                && !subject.contains("shed")
                && !subject.contains("unsettled"));
        ensure!(
            subject_quiet && !reason.contains("loss"),
            "{tag}: unexpected gap {}: {} (caller={:?} pid={:?} module={:?} repeats={:?})",
            gap.subject,
            gap.reason,
            gap.caller,
            gap.pid,
            gap.module,
            coordinator.registry().gap_repeats().get(index),
        );
    }
    for edge in stopped {
        ensure!(
            coordinator
                .registry()
                .instance_semantic_edges()
                .any(|record| record.caller == edge.caller && record.module == edge.module),
            "{tag}: the stopped edge {:?}/{:?} is missing",
            edge.caller,
            edge.module
        );
    }
    for edge in shed {
        ensure!(
            coordinator
                .registry()
                .instance_semantic_edges()
                .any(|record| record.caller == edge.caller && record.module == edge.module),
            "{tag}: the shed edge {:?}/{:?} is missing",
            edge.caller,
            edge.module
        );
    }
    for record in coordinator.registry().instance_semantic_edges() {
        if let Some(edge) = stopped
            .iter()
            .find(|edge| edge.caller == record.caller && edge.module == record.module)
        {
            check_stopped_edge(
                edge,
                record.lossy,
                &record.reasons,
                record.api_returns,
                record.historical_only_returns,
                record.saturated,
            )
            .with_context(|| format!("{tag}: stopped edge"))?;
            continue;
        }
        if let Some(edge) = shed
            .iter()
            .find(|edge| edge.caller == record.caller && edge.module == record.module)
        {
            check_shed_edge(
                edge,
                record.lossy,
                &record.reasons,
                record.api_returns,
                record.historical_only_returns,
                record.saturated,
            )
            .with_context(|| format!("{tag}: shed edge"))?;
            continue;
        }
        ensure!(
            !record.lossy,
            "{tag}: edge {:?}/{:?} is lossy: reasons={:?} api={:?} historical_only={} saturated={}",
            record.caller,
            record.module,
            record.reasons,
            record.api_returns,
            record.historical_only_returns,
            record.saturated
        );
        for reason in &record.reasons {
            let text = format!("{reason:?}");
            ensure!(
                ![
                    "SemanticLoss",
                    "OutOfOrderReturn",
                    "AuthorityExhausted",
                    "InstanceCapacity",
                    "SemanticStateCapacity",
                    "NegativeStateCapacity",
                    "SemanticResourceCapacity",
                    "BeforeSemanticBoundary",
                    "CountOnly",
                    "Unauthorized",
                    "AmbiguousDescriptor",
                    "CallerUnbound",
                    "InstanceUnproven",
                    "ProviderInstanceUnproven",
                ]
                .contains(&text.as_str()),
                "{tag}: edge {:?}/{:?} carries {text}",
                record.caller,
                record.module
            );
        }
    }
    let (takes, pending) = coordinator.reference_h3_audit_state();
    ensure!(!pending, "{tag}: H3 pending after publication");
    eprintln!("JOINT_R16 {tag} h3_takes={takes}");
    Ok(())
}

/// Failure-path diagnosis for an exactness mismatch: the caller's full
/// edge record (or its absence), the binding/mapping state, every
/// registry gap, the per-function ledger with each function's
/// semantic/count-only verdict, and the lane counters. The cell prints
/// these lines before bailing so the root log shows where missing
/// calls went.
fn exactness_diagnosis(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
    module_substr: &str,
    per_function: &BTreeMap<String, u64>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let caller = coordinator.adapter().live_id(pid);
    lines.push(format!(
        "pid={pid} caller={caller:?} module~{module_substr:?}"
    ));
    match caller {
        Some(id) => {
            lines.push(format!(
                "bound={} mapped={}",
                coordinator.semantic_bindings().get(id).is_some(),
                u8::from(has_mapped_edge(coordinator, pid)),
            ));
            let mut found = false;
            for record in coordinator.registry().instance_semantic_edges() {
                if record.caller != id {
                    continue;
                }
                let path = coordinator
                    .registry()
                    .module(record.module)
                    .map(|module| module.paths.iter().next().cloned().unwrap_or_default())
                    .unwrap_or_default();
                if !path.contains(module_substr) {
                    continue;
                }
                found = true;
                let reasons: Vec<&str> =
                    record.reasons.iter().map(|reason| reason.label()).collect();
                lines.push(format!(
                    "edge api_returns={:?} historical_only={} saturated={} lossy={} \
                     reasons={reasons:?} started={:?} completed={:?} orphans={:?} \
                     joint={} reduced={}",
                    record.api_returns,
                    record.historical_only_returns,
                    record.saturated,
                    record.lossy,
                    record.semantics.as_ref().map(|edge| edge.started()),
                    record.semantics.as_ref().map(|edge| edge.completed()),
                    record.semantics.as_ref().map(|edge| edge.orphans()),
                    record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
                    record.feed.reduced(),
                ));
            }
            if !found {
                lines.push("no semantic edge for this caller/module".to_string());
            }
        }
        None => lines.push("caller never admitted".to_string()),
    }
    let registry = coordinator.registry();
    for (gap, repeats) in registry.gaps().iter().zip(registry.gap_repeats().iter()) {
        lines.push(format!(
            "gap subject={:?} reason={:?} caller={:?} module={:?} repeats={repeats}",
            gap.subject, gap.reason, gap.caller, gap.module
        ));
    }
    let mut ledger: Vec<(&String, &u64)> = per_function.iter().collect();
    ledger.sort();
    for (function, entered) in ledger {
        let verdict = match crate::kinds::descriptor(function) {
            Some(descriptor) if descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY => {
                "semantic"
            }
            Some(_) => "count-only",
            None => "unknown",
        };
        lines.push(format!("ledger fn={function} entered={entered} {verdict}"));
    }
    let (takes, pending) = coordinator.reference_h3_audit_state();
    lines.push(format!(
        "h3 takes={takes} pending={pending} feeds={} receipts={}",
        coordinator.registry().joint_feeds(),
        coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .len(),
    ));
    lines
}

/// A ClassicDriver seating the Joint lane, for the production finish
/// path (mirrors the live joint-finish cell's driver over System scope).
fn joint_finish_driver<'a>(
    coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
) -> ClassicDriver<'a> {
    ClassicDriver {
        coordinator,
        inventory_scope: Some(InventoryScope::System),
        scope: InspectScope::System.into(),
        seal_scope: Scope::System,
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: None,
        prearm_probe_stop: None,
        joint_first_error: None,
        suspended: false,
        joint_commit_pending: false,
        joint_tick_refusal: None,
        joint_commit_retries: 0,
        #[cfg(test)]
        terminal_seq_calls: 0,
        #[cfg(test)]
        reclaim_calls: Vec::new(),
        #[cfg(test)]
        joint_begin_calls: 0,
        #[cfg(test)]
        joint_step_calls: 0,
        #[cfg(test)]
        joint_commit_polls: 0,
        #[cfg(test)]
        take_promotion_work_calls: 0,
        #[cfg(test)]
        drive_pending_install_calls: 0,
        #[cfg(test)]
        service_caller_metadata_calls: 0,
        #[cfg(test)]
        commit_calls: 0,
    }
}
