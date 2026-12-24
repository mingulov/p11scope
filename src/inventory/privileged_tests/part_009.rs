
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
    let facts_before = coordinator.registry().facts_revision();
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
            // its take. A first-ever publish on a fresh registry is
            // the one exception to the +1 shape: facts start at 1
            // with published at 0, so the single completion lands at
            // 2 (window 0->2). That birth jump is entrenched product
            // behavior (published sequences depend on it), not a
            // double publish: exactly one completion runs.
            let base = lane.joint_drive_state_for_test().7;
            let revision_after = coordinator.registry().published_revision();
            eprintln!(
                "JOINT_R16 {tag} published base={base} receipt={} window={revision_before}->{revision_after}",
                receipt.registry_published,
            );
            ensure!(
                receipt.registry_published == base + 1
                    || (revision_before == 0
                        && facts_before == 1
                        && receipt.registry_published == 2),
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

/// Writes the counts of aggregated sheds into their rows, as a stop does.
/// After skipped kernel hooks calls are shed at any time, and no retained row
/// is read before this.
fn settle_rows(coordinator: &mut InventoryCoordinator<OsProcessSource>) {
    if coordinator.registry_mut().stage_settled_aggregates() {
        coordinator.registry_mut().publish();
    }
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

/// Uniform semantic reconciliation (release-path §4.3). Every owner here
/// makes its counted calls after the hooks are in, so each semantic call
/// is attributed on its edge (`api == sem`, and there is at least one):
/// a named gap never stands in for them. The count-only rest is refused
/// at input (`slot`), refused before application for an unproven or
/// unbound instance (`inst`, counted per call), or shed in the named
/// caller-less route-loss gap whose total the lane counts (`shed`). Only
/// fixtures call into the providers, so the lane shed total is all
/// fixture calls. Per-owner slot never exceeds its ledger split; the
/// global entered equation then accounts for every entered call, so a
/// silent drop breaks it. Capacity shed has no counter, so any capacity
/// gap fails; shed without a printed named gap or a pending settle
/// disclosure (or with suppressed disclosure) fails too.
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
    for (name, sem, _, _, api, _, _) in owners {
        ensure!(
            *sem > 0 && api == sem,
            "{tag}: {name} made its calls after the hooks were in, so every semantic call \
             is attributed: api {api} vs sem {sem} (shed {lane_shed}, unrouted entries \
             {unrouted_entries})"
        );
    }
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

/// Caller-less gap subjects ambient system churn may file under load:
/// the closed-world quiet gates excuse exactly the observed rows (each
/// exemption demands its gap), so member-pinned feed checks, reconcile
/// equations and edge asserts stay strict while a busy host degrades
/// honestly. The join-refused row is scope-aggregated with per-kind
/// counts in its reason, so no fixed reason can name it.
/// The caller-less join-refused aggregate subject: the quiet gates
/// excuse it only through the fused `joint_quiet_gate::assert`,
/// which fails when a controlled member contributed.
const JOIN_REFUSED_SUBJECT: &str = "caller generation join refused";

const CALLERLESS_AMBIENT_GAP_SUBJECTS: &[&str] = &[
    "semantic calls unrouted",
    "semantic scan refused",
    JOIN_REFUSED_SUBJECT,
];

/// A controlled member keyed by process generation (I10): the pid
/// plus the start time read from the live caller record at bind time.
/// A per-incarnation `CallerId` would miss refusals filed against a
/// retired incarnation of the same process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ControlledMember {
    pid: u32,
    start_time: Option<u64>,
}

/// Binds a member from the live caller record for `pid` (I10): the
/// start time must be known or the cell fails its setup. No new
/// /proc reader: the record already carries the admission read.
fn controlled_member(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
) -> Result<ControlledMember> {
    let caller = caller_of(coordinator, pid)?;
    let record = coordinator
        .adapter()
        .record(caller)
        .with_context(|| format!("member pid {pid} has no caller record"))?;
    let start_time = record
        .start_time
        .with_context(|| format!("member pid {pid} start time unknown at bind"))?;
    Ok(ControlledMember {
        pid,
        start_time: Some(start_time),
    })
}

/// A declared member loss (I12): the member, the expected loss kind,
/// and the incarnation set: every `CallerId` whose refusal counts as
/// this member's (one live id, or pre- plus post-exec across a
/// declared exec, since a stale scan can refuse against either).
struct DeclaredLoss {
    member: ControlledMember,
    loss: crate::discovery::sweep_attribution::AttributionLoss,
    incarnations: Vec<crate::discovery::caller_registry::CallerId>,
}

/// I11: a refusal touches member m unless it is proven ambient: a
/// different pid, or both start times known and both different from
/// the member's. Unknown is never ambient.
fn join_refusal_touches_member(
    pose: &crate::discovery::engine::inventory_coordinator::JoinRefusalPose,
    member: &ControlledMember,
) -> bool {
    if pose.pid != member.pid {
        return false;
    }
    !matches!(
        (
            pose.admitted_start_time,
            pose.collected_start_time,
            member.start_time,
        ),
        (Some(admitted), Some(collected), Some(expected))
            if admitted != expected && collected != expected
    )
}

/// Typed member-check failure (I12/I13): read by downcast, never by
/// message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuietGateRefusal {
    MemberJoinRefusal {
        pid: u32,
        loss: crate::discovery::sweep_attribution::AttributionLoss,
    },
    UntypedJoinRefusal,
}

impl std::fmt::Display for QuietGateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QuietGateRefusal::MemberJoinRefusal { pid, loss } => write!(
                f,
                "controlled member pid {pid} refused to join ({}): \
                 the aggregate excuses ambient churn only",
                loss.label(),
            ),
            QuietGateRefusal::UntypedJoinRefusal => write!(
                f,
                "join-refused aggregate observed with no typed per-caller evidence"
            ),
        }
    }
}

impl std::error::Error for QuietGateRefusal {}

/// I11-I12 over recorded poses: every pose that touches a member must
/// match a declared loss exactly (same member, same kind, caller in
/// the incarnation set), else `MemberJoinRefusal`. Poses that touch no
/// member are ambient churn and pass.
fn check_join_refusals_against_members(
    poses: &[crate::discovery::engine::inventory_coordinator::JoinRefusalPose],
    members: &[ControlledMember],
    declared: &[DeclaredLoss],
) -> Result<(), QuietGateRefusal> {
    for pose in poses {
        let touched = members
            .iter()
            .find(|member| join_refusal_touches_member(pose, member));
        let Some(member) = touched else {
            continue;
        };
        let excused = declared.iter().any(|entry| {
            entry.member == *member
                && entry.loss == pose.loss
                && entry.incarnations.contains(&pose.caller)
        });
        if !excused {
            return Err(QuietGateRefusal::MemberJoinRefusal {
                pid: pose.pid,
                loss: pose.loss,
            });
        }
    }
    Ok(())
}

/// The fused joint quiet gate (I14): the member check (I11-I13),
/// the caller-less exemption build, and the quiet-twins assert run as
/// one function from one spec value, so the normal gate and its
/// adverse tail cannot rot apart. The join-refused exemption can be
/// built only in `assert`; the tail takes the token the normal gate
/// returned. Member failures are the typed `QuietGateRefusal`, read
/// by downcast, never by message text.
mod joint_quiet_gate {
    use super::{
        CALLERLESS_AMBIENT_GAP_SUBJECTS, ControlledMember, DeclaredLoss, JOIN_REFUSED_SUBJECT,
        QuietExemption, QuietGateRefusal, ShedEdge, StoppedEdge, assert_quiet_twins_except_stopped,
        check_join_refusals_against_members,
    };
    use crate::discovery::caller_registry::{CallerId, OsProcessSource, RegistryGap};
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
    use crate::discovery::sweep_attribution::AttributionLoss;
    use anyhow::{Result, bail, ensure};

    /// One gate invocation: the cell tag, the cell's pre-built base
    /// exemptions, the controlled members, the declared losses, and
    /// the stopped/shed edge verdicts. The normal gate and its tails
    /// share one spec value.
    pub(super) struct QuietGateSpec<'a> {
        pub(super) tag: &'static str,
        pub(super) base: Vec<QuietExemption<'a>>,
        pub(super) members: Vec<ControlledMember>,
        pub(super) declared: Vec<DeclaredLoss>,
        pub(super) stopped: Vec<StoppedEdge>,
        pub(super) shed: Vec<ShedEdge>,
    }

    /// Proof the gate passed, handed to the tail so the tail cannot
    /// run before (or without) the normal gate. Carries the
    /// caller-less rows the gate excused, so unit twins keep their
    /// exact row assertions.
    #[derive(Debug)]
    pub(super) struct QuietGatePassed {
        pub(super) exemptions: Vec<(String, String)>,
    }

    /// Runs the member check (I11-I13), builds the caller-less
    /// exemptions onto the spec's base, then runs the quiet twins.
    /// The member failure surfaces as the typed `QuietGateRefusal`
    /// inside the error (read it by downcast); quiet-twins failures
    /// are plain assertion errors.
    pub(super) fn assert(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        spec: &QuietGateSpec<'_>,
    ) -> Result<QuietGatePassed> {
        super::settle_rows(coordinator);
        let observed = checked_callerless_gap_exemptions(
            coordinator,
            CALLERLESS_AMBIENT_GAP_SUBJECTS,
            &spec.members,
            &spec.declared,
        )?;
        let mut exempt: Vec<QuietExemption<'_>> = spec
            .base
            .iter()
            .map(|base| QuietExemption {
                subject: base.subject,
                reason: base.reason,
                caller: base.caller,
                min: base.min,
                max: base.max,
            })
            .collect();
        for (subject, reason) in &observed {
            exempt.push(QuietExemption {
                subject: subject.as_str(),
                reason: reason.as_str(),
                caller: None,
                min: 1,
                max: None,
            });
        }
        assert_quiet_twins_except_stopped(
            coordinator,
            spec.tag,
            &exempt,
            &spec.stopped,
            &spec.shed,
        )?;
        Ok(QuietGatePassed {
            exemptions: observed,
        })
    }

    /// The adverse tail (J8): plants the aggregate row plus one typed
    /// refusal, then runs the SAME spec through `assert` and requires
    /// `MemberJoinRefusal` for the planted pid. A pass, an untyped
    /// refusal, or a quiet-twins error all fail: the tail proves the
    /// live wiring fails on member input, not just the helper in
    /// isolation.
    pub(super) fn adverse_tail(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        spec: &QuietGateSpec<'_>,
        _passed: QuietGatePassed,
        plant: CallerId,
        loss: AttributionLoss,
    ) -> Result<()> {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "adverse tail plant: a member contribution must fail the gate".into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(plant, loss);
        coordinator.registry_mut().publish();
        let planted_pid = coordinator
            .join_refusals_for_test()
            .last()
            .expect("the tail plant recorded its pose")
            .pid;
        let error = match assert(coordinator, spec) {
            Ok(_) => bail!("the gate passed a planted member refusal"),
            Err(error) => error,
        };
        let expected = QuietGateRefusal::MemberJoinRefusal {
            pid: planted_pid,
            loss,
        };
        ensure!(
            error.downcast_ref::<QuietGateRefusal>() == Some(&expected),
            "the gate must fail with {expected:?}, got {error:#}"
        );
        Ok(())
    }

    /// The declared tail (J8, q3): plants the scenario's declared
    /// loss on every declared incarnation and requires the member
    /// check to pass. Member check only (not the quiet twins): the
    /// tail proves the declared set excuses, under stop disclosures
    /// the spec's pre-stop base no longer covers.
    pub(super) fn declared_tail(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        spec: &QuietGateSpec<'_>,
        _passed: &QuietGatePassed,
    ) -> Result<()> {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "declared tail plant: the declared losses pass the gate".into(),
            budget: None,
            units: None,
        });
        for entry in &spec.declared {
            for incarnation in &entry.incarnations {
                coordinator.record_join_refusal_for_test(*incarnation, entry.loss);
            }
        }
        coordinator.registry_mut().publish();
        super::settle_rows(coordinator);
        checked_callerless_gap_exemptions(
            coordinator,
            CALLERLESS_AMBIENT_GAP_SUBJECTS,
            &spec.members,
            &spec.declared,
        )
        .map_err(|refusal| anyhow::anyhow!("the declared losses must pass: {refusal}"))?;
        Ok(())
    }

    /// Observed caller-less gaps with varying reasons (the unrouted shed
    /// embeds per-event counts and scan refusals embed refusal kinds, so
    /// no fixed reason can name them): each observed (subject, reason)
    /// triple for the quiet check to excuse. The reconciliation equation
    /// (not the quiet check) validates the shed counts.
    ///
    /// F1: the join-refused aggregate is excused only when its typed
    /// per-caller refusals touch no controlled member generation. A
    /// member refusal hiding in the aggregate fails the gate, as does a
    /// join-refused row with no typed evidence at all (fail-closed).
    /// Declared member losses (the cell's expected-loss list) are excused
    /// by exact match (same member, same kind, caller in the incarnation
    /// set); any other member refusal fails.
    fn checked_callerless_gap_exemptions(
        coordinator: &InventoryCoordinator<OsProcessSource>,
        subjects: &[&str],
        members: &[ControlledMember],
        declared: &[DeclaredLoss],
    ) -> Result<Vec<(String, String)>, QuietGateRefusal> {
        let mut out = Vec::new();
        let mut join_refused_observed = false;
        for gap in coordinator.registry().settled_gaps_for_test() {
            if gap.caller.is_some() || !subjects.contains(&gap.subject.as_str()) {
                continue;
            }
            if gap.subject == JOIN_REFUSED_SUBJECT {
                join_refused_observed = true;
            }
            let key = (gap.subject.clone(), gap.reason.clone());
            if !out.contains(&key) {
                out.push(key);
            }
        }
        if join_refused_observed {
            let refusals = coordinator.join_refusals_for_test();
            if refusals.is_empty() {
                return Err(QuietGateRefusal::UntypedJoinRefusal);
            }
            check_join_refusals_against_members(refusals, members, declared)?;
        }
        Ok(out)
    }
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
fn joint_gaps_fingerprint(coordinator: &mut InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    settle_rows(coordinator);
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
