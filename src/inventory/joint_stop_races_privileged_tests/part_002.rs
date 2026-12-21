
/// Whether a shed breakdown label names a producer route-loss reason:
/// the finite router vocabulary plus the pending-join state. Both
/// counted producers disclose only these names.
fn is_shed_label(label: &str) -> bool {
    matches!(
        label,
        "foreign_domain"
            | "authority_exhausted"
            | "invalid_image"
            | "unstamped"
            | "no_file"
            | "shared_mm"
            | "overflow"
            | "local_fault"
            | "straddle"
            | "fault_era"
            | "sticky"
            | "coverage_fault"
            | "unobserved"
            | "evicted"
            | "ip_outside"
            | "not_executable"
            | "offset_mismatch"
            | "unpartitionable"
            | "instance_capacity"
            | "range_capacity"
            | "pending_capacity"
            | "binding_capacity"
            | "retired"
            | "pending"
    )
}

/// Whether a dropped-batch word names a producer batch: the five
/// stash/drop sites that disclose through the dropped template.
fn is_drop_word(word: &str) -> bool {
    matches!(
        word,
        "ended_domain" | "backpressure" | "abandoned" | "no_lane" | "oversized"
    )
}

/// Parse one counted shed reason to its disclosed total, requiring an
/// exact producer template, a canonical binding count, and named
/// recognized breakdown entries that sum to the total. Accepts only the
/// two counted templates for `semantic calls unrouted`: the aggregated
/// `{total} calls shed without a route ({labels}) with {N} bindings`
/// and the dropped-batch `{total} calls shed from a dropped {drop}
/// batch ({labels}) with {N} bindings`. Returns None on any other
/// shape, an unparsable or non-canonical count, an empty or unknown
/// label, a duplicate label, an unknown drop word, or a breakdown
/// mismatch.
fn parse_unrouted_gap_total(reason: &str) -> Option<u64> {
    let (total_str, rest) = reason.split_once(" calls shed ")?;
    let total: u64 = total_str.parse().ok()?;
    if total == 0 || total_str != total.to_string() {
        return None;
    }
    let (labels_part, bindings_part) = if let Some(after) = rest.strip_prefix("without a route (") {
        let (labels, after_labels) = after.split_once(") with ")?;
        (labels, after_labels)
    } else {
        let after = rest.strip_prefix("from a dropped ")?;
        let (drop, after_drop) = after.split_once(" batch (")?;
        if !is_drop_word(drop) {
            return None;
        }
        let (labels, after_labels) = after_drop.split_once(") with ")?;
        (labels, after_labels)
    };
    let bindings_str = bindings_part.strip_suffix(" bindings")?;
    let bindings: usize = bindings_str.parse().ok()?;
    if bindings_str != bindings.to_string() {
        return None;
    }
    if labels_part.is_empty() || labels_part != labels_part.trim() || labels_part.contains("  ") {
        return None;
    }
    let mut sum = 0u64;
    let mut seen = std::collections::BTreeSet::new();
    for part in labels_part.split(' ') {
        let (label, count_str) = part.split_once('=')?;
        if label.is_empty() || count_str.is_empty() || count_str.contains('=') {
            return None;
        }
        if !is_shed_label(label) {
            return None;
        }
        let count: u64 = count_str.parse().ok()?;
        if count == 0 || count_str != count.to_string() {
            return None;
        }
        if !seen.insert(label) {
            return None;
        }
        sum = sum.saturating_add(count);
    }
    if seen.is_empty() || sum != total {
        return None;
    }
    Some(total)
}

/// Summed disclosed total across every caller-less `semantic calls
/// unrouted` row, multiplying each row's parsed total by its repeats.
/// Fails naming the offending reason when any row does not parse.
fn sum_unrouted_disclosed(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
) -> Result<u64> {
    let registry = coordinator.registry();
    let mut total = 0u64;
    for (gap, repeats) in registry
        .settled_gaps_for_test()
        .iter()
        .zip(registry.gap_repeats().iter())
    {
        if gap.caller.is_some() || gap.subject != "semantic calls unrouted" {
            continue;
        }
        let parsed = parse_unrouted_gap_total(&gap.reason);
        ensure!(
            parsed.is_some(),
            "{tag}: every unrouted gap carries a counted total with a matching breakdown: {:?}",
            gap.reason
        );
        total = total.saturating_add(parsed.unwrap_or(0).saturating_mul(*repeats));
    }
    Ok(total)
}

/// A parsed unrouted-shed gap: (total calls, per-cause counts, bindings).
type UnroutedShedCounts = (u64, Vec<(String, u64)>, usize);

/// Parse an aggregated unrouted reason (`{total} calls shed without a
/// route ({label}={count} ...) with {bindings} bindings`) into
/// (total, labels, bindings). Strict: any shape mismatch errors
/// loudly, so a template change updates the verdict instead of
/// slipping past it. The seal cell's shed branch pins the counts
/// exactly (total against the lane shed counter, bindings against
/// the two fixture callers, label counts summing to the total) while
/// the label names stay diagnostic (they name the load's fault mode,
/// which the test does not control).
fn parse_unrouted_reason(reason: &str) -> Result<UnroutedShedCounts> {
    let (head, bindings) = reason
        .rsplit_once(" with ")
        .context("an unrouted reason ends with ' with {N} bindings'")?;
    let bindings = bindings
        .strip_suffix(" bindings")
        .context("an unrouted reason ends with ' bindings'")?
        .parse::<usize>()
        .context("unrouted bindings parse")?;
    let (total, labels) = head
        .split_once(" calls shed without a route (")
        .context("an unrouted reason starts with '{total} calls shed without a route ('")?;
    let total = total.parse::<u64>().context("unrouted total parses")?;
    let labels = labels
        .strip_suffix(')')
        .context("an unrouted reason closes its label list")?;
    let mut parsed = Vec::new();
    for pair in labels.split_whitespace() {
        let (label, count) = pair
            .split_once('=')
            .with_context(|| format!("unrouted label pair {pair:?}"))?;
        ensure!(!label.is_empty(), "unrouted label {pair:?} names its cause");
        parsed.push((
            label.to_string(),
            count
                .parse::<u64>()
                .context("unrouted label count parses")?,
        ));
    }
    ensure!(!parsed.is_empty(), "an unrouted shed names its causes");
    Ok((total, parsed, bindings))
}

/// Trusted Joint-branch selector. `journal_linked` latches from the
/// drain producers on the birth path, so it still reads the test
/// default (true) when zero births flowed (total shed). Joint
/// installs prove a real linked world; a latched false proves the
/// latch ran (births flowed, producers unlinked); linked-true with
/// zero installs is unattributed unless a typed cause is present: feeds
/// that installed during the join and then all fell back, else a
/// starved birth receipt (the held caller's `no_receipt` deferral or a
/// caller-less `partition` refusal), else calls not proven foreign
/// that the lane shed without a route. Each is its own failing cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JointBranch {
    Linked,
    S1,
    FellBack,
    ReceiptStarved,
    CallsShed,
    Unattributed,
}

/// The branch of the session as it stands, given the join that ran
/// before it: `held` is the held caller (its own deferrals count),
/// `lane_shed` the lane's disclosed shed count (the proven-foreign
/// share never names fixture loss).
fn joint_branch(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane_shed: u64,
    held: crate::discovery::caller_registry::CallerId,
    join: &StopJoin,
) -> JointBranch {
    let starved = receipt_starvation(coordinator, held);
    joint_branch_from(
        coordinator.registry().joint_feeds(),
        coordinator.registry().journal_linked(),
        join.feeds > 0,
        starved.no_receipt + starved.partition > 0,
        lane_shed_split(coordinator, lane_shed).unproven > 0,
    )
}

/// Pure branch decision over the registry inputs: installs prove a
/// linked world, a latched-unlinked seal proves S1, zero installs on a
/// linked session names its typed cause (feeds seen at the join's end
/// that fell back first, then a starved birth receipt, then shed
/// calls), and only no typed cause is unattributed (never S1).
fn joint_branch_from(
    joint_feeds: usize,
    journal_linked: bool,
    join_fed: bool,
    receipt_starved: bool,
    calls_shed: bool,
) -> JointBranch {
    if joint_feeds > 0 {
        JointBranch::Linked
    } else if !journal_linked {
        JointBranch::S1
    } else if join_fed {
        JointBranch::FellBack
    } else if receipt_starved {
        JointBranch::ReceiptStarved
    } else if calls_shed {
        JointBranch::CallsShed
    } else {
        JointBranch::Unattributed
    }
}

/// Quanta the cell keeps servicing after q1, while the call is still
/// held, before it judges a linked session that has no Joint feed yet.
/// On a busy host the first quantum fills with ~1024 rows of system
/// traffic before the held caller's birth binds, and the feeds arrive
/// on the next quantum (~40 ms later). A deferred admission
/// (`no_receipt`) or a refused receipt (`partition`) is retried only on
/// the next discovery pass, so the join also runs passes (see
/// `STOP_JOIN_PASS_EVERY`). 32 quanta with 4 passes is a wide margin
/// over the observed need (saved runs joined after one quantum; no
/// saved run has yet shown a pass curing a deferred receipt) and still
/// ends a real starvation in bounded time. An unlinked session does
/// not wait.
const STOP_JOIN_QUANTA: u64 = 32;

/// One discovery pass before the 2nd, 10th, 18th and 26th join
/// quantum: the first extra quantum catches a birth that missed q1's
/// full quantum; each pass offers a deferred or refused receipt its
/// retry, followed by quanta to bind it.
const STOP_JOIN_PASS_EVERY: u64 = 8;

/// Pure pass schedule: a discovery pass is due before quantum
/// `quanta + 1` when `quanta % STOP_JOIN_PASS_EVERY == 1`.
fn stop_join_pass_due(quanta: u64) -> bool {
    quanta % STOP_JOIN_PASS_EVERY == 1
}

/// Passes the schedule runs over a join of `quanta` quanta.
fn stop_join_passes_for(quanta: u64) -> u64 {
    (quanta + STOP_JOIN_PASS_EVERY - 2) / STOP_JOIN_PASS_EVERY
}

/// Pure join decision: keep servicing while the session is linked,
/// has no Joint feed and the bound is not spent.
fn stop_join_continues(joint_feeds: usize, journal_linked: bool, quanta: u64) -> bool {
    joint_feeds == 0 && journal_linked && quanta < STOP_JOIN_QUANTA
}

/// One step of the join, decided before it runs: stop, service one
/// quantum, or drive a discovery pass and then service the quantum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JoinStep {
    Stop,
    Quantum,
    PassThenQuantum,
}

/// Pure step decision the drive's join loop follows verbatim.
fn stop_join_step(joint_feeds: usize, journal_linked: bool, quanta: u64) -> JoinStep {
    if !stop_join_continues(joint_feeds, journal_linked, quanta) {
        JoinStep::Stop
    } else if stop_join_pass_due(quanta) {
        JoinStep::PassThenQuantum
    } else {
        JoinStep::Quantum
    }
}

/// What the join spent and saw: quanta serviced after q1, discovery
/// passes driven, and the Joint feeds installed when it ended (a
/// nonzero count that is gone at the linkage decision fell back).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StopJoin {
    quanta: u64,
    passes: u64,
    feeds: u64,
}

/// The typed birth-receipt starvation evidence: registry gaps counted
/// with their repeats by exact (subject, reason) code and binding. The
/// codes are the product's frozen gap vocabulary:
/// `AdmissionPreparationError::NoReceipt` (a deferral recorded for its
/// caller; only the held caller's count) and
/// `CurrentReceiptRefusal::Partition` (recorded caller-less, so it
/// names the session, never a caller).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ReceiptStarvation {
    no_receipt: u64,
    partition: u64,
}

fn receipt_starvation(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    held: crate::discovery::caller_registry::CallerId,
) -> ReceiptStarvation {
    let registry = coordinator.registry();
    receipt_starvation_from(
        held,
        registry
            .gaps()
            .iter()
            .zip(registry.gap_repeats().iter())
            .map(|(gap, repeats)| {
                (
                    gap.caller,
                    gap.subject.as_str(),
                    gap.reason.as_str(),
                    *repeats,
                )
            }),
    )
}

fn receipt_starvation_from<'a, C: PartialEq>(
    held: C,
    gaps: impl Iterator<Item = (Option<C>, &'a str, &'a str, u64)>,
) -> ReceiptStarvation {
    let mut starved = ReceiptStarvation::default();
    for (caller, subject, reason, repeats) in gaps {
        match (subject, reason) {
            ("semantic admission deferred", "semantic_unavailable:no_receipt")
                if caller.as_ref() == Some(&held) =>
            {
                starved.no_receipt = starved.no_receipt.saturating_add(repeats);
            }
            ("semantic receipt refused", "partition") if caller.is_none() => {
                starved.partition = starved.partition.saturating_add(repeats);
            }
            _ => {}
        }
    }
    starved
}

/// The lane's disclosed shed split by proof: `foreign` is the share the
/// registry proved came from callers other than the bound ones; the
/// rest (`unproven`) is the bound callers' shed plus any dropped-batch
/// shed nobody was proven to own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct LaneShedSplit {
    unproven: u64,
    foreign: u64,
}

fn lane_shed_split(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane_shed: u64,
) -> LaneShedSplit {
    lane_shed_split_from(lane_shed, coordinator.registry().foreign_unrouted_calls())
}

fn lane_shed_split_from(lane_shed: u64, foreign: u64) -> LaneShedSplit {
    LaneShedSplit {
        unproven: lane_shed.saturating_sub(foreign),
        foreign,
    }
}

/// Joint feeds that ended in an ordered fallback to S1, counted with
/// repeats from their named `joint_fallback_<cause>` endings.
fn joint_fallbacks(coordinator: &InventoryCoordinator<OsProcessSource>) -> u64 {
    let registry = coordinator.registry();
    joint_fallbacks_from(
        registry
            .gaps()
            .iter()
            .zip(registry.gap_repeats().iter())
            .map(|(gap, repeats)| (gap.subject.as_str(), gap.reason.as_str(), *repeats)),
    )
}

fn joint_fallbacks_from<'a>(gaps: impl Iterator<Item = (&'a str, &'a str, u64)>) -> u64 {
    gaps.filter(|(subject, reason, _)| {
        *subject == crate::inventory_present::JOINT_RETAINED_S1_SUBJECT
            && reason.starts_with("joint_fallback_")
    })
    .fold(0u64, |total, (_, _, repeats)| total.saturating_add(repeats))
}

/// Branch tag printed for a stop case that produced no Joint feeds.
/// S1 keeps its proven environmental tag; the unattributed default
/// gets its own tag so the suite cannot mistake an unexplained
/// absence of feeds for a proven preclusion. Linked runs no tag.
fn no_feed_branch_tag(branch: &JointBranch) -> Option<&'static str> {
    match branch {
        JointBranch::Linked => None,
        JointBranch::S1 => Some("s1-precluded"),
        JointBranch::FellBack => Some("no-feeds-fell-back"),
        JointBranch::ReceiptStarved => Some("no-feeds-receipt-starved"),
        JointBranch::CallsShed => Some("no-feeds-calls-shed"),
        JointBranch::Unattributed => Some("no-feeds-unattributed"),
    }
}

/// Reason fragment for a stop case that produced no Joint feeds,
/// reporting what the cell sampled: the latched producer linkage
/// and the installed-feed count behind the branch decision.
fn no_feed_reason(branch: &JointBranch) -> Option<&'static str> {
    match branch {
        JointBranch::Linked => None,
        JointBranch::S1 => Some("no joint feeds with S1 seal (producers unlinked, zero installs)"),
        JointBranch::FellBack => Some(
            "no joint feeds from the linked session: feeds installed during the join and \
             none remained; endings in gaps (ordered fallbacks counted in fallback)",
        ),
        JointBranch::ReceiptStarved => Some(
            "no joint feeds from the linked session: the held caller's birth admission was \
             deferred (no_receipt) or a session birth receipt was refused (partition, \
             caller-less) and no later birth bound",
        ),
        JointBranch::CallsShed => Some(
            "no joint feeds from the linked session: calls not proven foreign were shed \
             without a route (counted in shed, foreign shed apart) and no birth bound",
        ),
        JointBranch::Unattributed => {
            Some("no joint feeds without S1 seal (producers linked, zero installs unexplained)")
        }
    }
}

/// Uniform semantic reconciliation (release-path §4.3): every entered
/// fixture call is attributed on its edge (`api`), refused at input
/// as count-only (`slot`), refused before application for an unproven
/// or unbound instance (`inst`, counted per call), or shed in the
/// named caller-less route-loss gap whose total the lane counts
/// (`shed`). Only fixtures call into the providers, so the lane shed
/// total is all fixture calls. Each caller's api/slot/inst never
/// exceed its ledger splits (no over-attribution, no over-refusal);
/// each caller's residual deficit is then nonnegative, so no
/// caller's surplus can hide another caller's loss. With no shed
/// every deficit is zero; with shed the deficits sum to the counted,
/// disclosed shed, and the retained unrouted rows disclose that same
/// total with a matching label breakdown. An instance refusal needs
/// its retained per-call reason (`instance_unproven`/`caller_unbound`)
/// for that caller's edge with no registration refusal on the caller
/// (the per-call counter carries the arithmetic per R-59; gap rows
/// only prove disclosure, never count calls). A silent drop breaks
/// its caller's equation. Capacity shed has no counter, so any
/// capacity gap fails; foreign shed must be absent in a fixture-only
/// run; shed without a printed counted gap, a gap without the lane
/// count, an unparsable total, or any suppression fails too.
///
/// One owner's measured populations for stop reconciliation: the ledger
/// splits (`sem`/`count_only`/`entered`), the edge attribution (`api`),
/// the disclosed slot refusals (`slot`), and the per-call instance
/// refusals (`inst`, R-59). `caller`/`module` identify the fixture edge
/// whose retained gap rows disclose the instance refusals.
struct StopOwnerLedger {
    name: &'static str,
    caller: crate::discovery::caller_registry::CallerId,
    module: crate::discovery::caller_registry::ModuleId,
    sem: u64,
    count_only: u64,
    entered: u64,
    api: u64,
    slot: u64,
    inst: u64,
}

fn assert_semantic_reconciled(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane_shed: u64,
    tag: &str,
    owners: &[StopOwnerLedger],
) -> Result<()> {
    // Terminal read: shed rows accumulate silently until the settle
    // emitter discloses them, so reconcile settles first. Every
    // caller (live matrix cells and retained-row unit twins) reaches
    // the same terminal rows; a repeat settle stages nothing.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    ensure!(
        owners.len() == 2,
        "{tag}: reconciliation covers exactly the two fixture owners, never a subset: got {}",
        owners.len()
    );
    ensure!(
        owners[0].caller != owners[1].caller,
        "{tag}: the two owners name distinct callers"
    );
    let mut parts = Vec::new();
    let (mut deficit_sum, mut slot_sum) = (0u64, 0u64);
    for owner in owners {
        let StopOwnerLedger {
            name,
            caller,
            module,
            sem,
            count_only,
            entered,
            api,
            slot,
            inst,
        } = owner;
        ensure!(
            api <= sem,
            "{tag}: {name} never over-attributes: api {api} <= sem {sem}"
        );
        ensure!(
            slot <= count_only,
            "{tag}: {name} never over-refuses: slot {slot} <= count-only {count_only}"
        );
        let sem_remaining = sem.saturating_sub(*api);
        ensure!(
            inst <= &sem_remaining,
            "{tag}: {name} never over-refuses instances: inst {inst} <= sem-api {sem_remaining} \
             (sem {sem} api {api})"
        );
        let accounted = api.saturating_add(*slot).saturating_add(*inst);
        ensure!(
            &accounted <= entered,
            "{tag}: {name} never over-accounts: api {api} + slot {slot} + inst {inst} <= entered {entered}"
        );
        ensure!(
            !coordinator.registry().registration_refused(*caller),
            "{tag}: {name} has no refused registration to hide behind a call gap: \
             caller {caller:?}"
        );
        let other_input = coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "semantic input refused"
                && gap.caller == Some(*caller)
                && gap.reason != "slot"
        });
        ensure!(
            !other_input,
            "{tag}: {name} carries only slot input refusals, never another conversion cause: \
             caller {caller:?}"
        );
        let edge_gaps: Vec<_> = coordinator
            .registry()
            .gaps()
            .iter()
            .filter(|gap| {
                gap.subject == "instance semantics refused"
                    && gap.caller == Some(*caller)
                    && gap.module == Some(*module)
            })
            .collect();
        if *inst > 0 {
            let disclosed = edge_gaps
                .iter()
                .any(|gap| gap.reason == "instance_unproven" || gap.reason == "caller_unbound");
            ensure!(
                disclosed,
                "{tag}: {name} instance refusals carry a retained per-call reason for their edge: \
                 inst {inst} caller {caller:?} module {module:?}"
            );
            let foreign = edge_gaps
                .iter()
                .any(|gap| gap.reason != "instance_unproven" && gap.reason != "caller_unbound");
            ensure!(
                !foreign,
                "{tag}: {name} carries only per-call instance reasons, never a registration cause: \
                 caller {caller:?} module {module:?}"
            );
        } else {
            ensure!(
                edge_gaps.is_empty(),
                "{tag}: {name} carries no instance gap without a refused call: \
                 caller {caller:?} module {module:?}"
            );
        }
        let deficit = entered.saturating_sub(accounted);
        parts.push(format!(
            "{name}(entered={entered} sem={sem} api={api} co={count_only} slot={slot} \
             inst={inst} deficit={deficit})"
        ));
        deficit_sum = deficit_sum.saturating_add(deficit);
        slot_sum = slot_sum.saturating_add(*slot);
    }
    let unrouted_total = sum_unrouted_disclosed(coordinator, tag)?;
    let capacity_entries =
        count_callerless_gap_entries(coordinator, "semantic call outcome capacity");
    let foreign_entries =
        count_callerless_gap_entries(coordinator, "semantic calls unrouted from other callers");
    let foreign_calls = coordinator.registry().foreign_unrouted_calls();
    let suppressed = coordinator.registry().gaps_suppressed();
    eprintln!(
        "JOINT_R16 {tag}-reconcile {} shed={lane_shed} deficits={deficit_sum} \
         unrouted_total={unrouted_total} capacity_entries={capacity_entries} \
         foreign_entries={foreign_entries} foreign_calls={foreign_calls} \
         suppressed={suppressed}",
        parts.join(" ")
    );
    ensure!(
        capacity_entries == 0,
        "{tag}: no capacity shed without a counter: {capacity_entries} entries"
    );
    ensure!(
        foreign_entries == 0 && foreign_calls == 0,
        "{tag}: no foreign shed in a fixture-only run: entries {foreign_entries}, \
         calls {foreign_calls}"
    );
    ensure!(
        suppressed == 0,
        "{tag}: no suppressed disclosure while reconciling: suppressed {suppressed}, \
         slot {slot_sum}, deficits {deficit_sum}, shed {lane_shed}"
    );
    ensure!(
        unrouted_total == lane_shed,
        "{tag}: the retained unrouted total equals the lane shed count: \
         disclosed {unrouted_total} vs shed {lane_shed}"
    );
    if lane_shed == 0 {
        ensure!(
            deficit_sum == 0,
            "{tag}: every entered call is attributed or refused on its own caller with no shed: \
             caller deficits sum {deficit_sum}"
        );
    } else {
        ensure!(
            deficit_sum == lane_shed,
            "{tag}: nonnegative caller deficits sum to the disclosed shed: \
             deficits {deficit_sum} vs shed {lane_shed}"
        );
    }
    Ok(())
}

// --- spans 4969-5019: joint finish driver ---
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
        scan_seal_settle: ScanSealSettle::default(),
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

// ---------------------------------------------------------------------------
// --- spans 195-203: ReadStamp ---
/// One witness read as the probe saw it. The field readers live in the
/// original file's C5.1 cells; here the seam only records.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct ReadStamp {
    before_ns: u64,
    after_ns: u64,
    health_read_ns: u64,
    rows_read_ns: u64,
    max_recorded_ns: Option<u64>,
}

// --- spans 205-341: Probe recording seam ---
/// The production capture behind a recording seam: the activation instant,
/// the exec-coverage stamp, every read's stamps and every row's tgid. It can
/// raise SIGINT inside the activating extend.
struct Probe<L> {
    inner: L,
    raise_sigint_on_activation: bool,
    activation_began_ns: Option<u64>,
    exec_coverage_ns: Option<u64>,
    reads: Vec<ReadStamp>,
    row_tgids: Vec<u32>,
    stop_began: Option<Instant>,
    /// Begin-stop to retired: the measured kernel detach time.
    retired_after: Option<Duration>,
    /// Endpoints attached so far, shared with the pass callback.
    attached: Rc<Cell<usize>>,
    /// Summed attach wall time over every extend.
    attach_ns: u64,
    /// The longest single attach (one link: an entry or a group).
    attach_ns_max: u64,
    /// The longest one extend spent attaching.
    extend_attach_ns_max: u64,
    /// The kernel links the capture held when the stop began.
    links_at_stop: Option<usize>,
}

impl<L> Probe<L> {
    fn new(inner: L) -> Self {
        Self {
            inner,
            raise_sigint_on_activation: false,
            activation_began_ns: None,
            exec_coverage_ns: None,
            reads: Vec::new(),
            row_tgids: Vec::new(),
            stop_began: None,
            retired_after: None,
            attached: Rc::default(),
            attach_ns: 0,
            attach_ns_max: 0,
            extend_attach_ns_max: 0,
            links_at_stop: None,
        }
    }
}

impl<L: CaptureLane<PidPin>> NativeIdentity<PidPin> for Probe<L> {
    fn owner_image(&mut self, pid: u32) -> Option<crate::discovery::native_binding::BoundImage> {
        self.inner.owner_image(pid)
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        self.inner.query_cookie(domain, pin)
    }
}

impl<L: CaptureLane<PidPin>> CaptureLane<PidPin> for Probe<L> {
    fn domain(&self) -> NativeDomainId {
        self.inner.domain()
    }

    fn backend(&self) -> crate::inventory_capture::LaneBackend {
        self.inner.backend()
    }

    fn live_links(&self) -> Option<usize> {
        self.inner.live_links()
    }

    fn scope_coverage(&self) -> CaptureScopeCoverage {
        self.inner.scope_coverage()
    }

    fn extend(
        &mut self,
        delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt {
        if self.activation_began_ns.is_none() {
            self.activation_began_ns = Some(now_ns());
            if self.raise_sigint_on_activation {
                // SAFETY: raising a signal whose handler is installed.
                unsafe {
                    libc::raise(libc::SIGINT);
                }
            }
        }
        let receipt = self.inner.extend(delta, targets, window);
        self.attached
            .set(self.attached.get() + receipt.attached.len());
        self.attach_ns += receipt.attach_ns_total;
        self.attach_ns_max = self.attach_ns_max.max(receipt.attach_ns_max);
        self.extend_attach_ns_max = self.extend_attach_ns_max.max(receipt.attach_ns_total);
        if let Some(coverage) = receipt.exec_coverage {
            self.exec_coverage_ns = Some(coverage.start_ns());
        }
        receipt
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        self.inner.service_discovery(window)
    }

    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        let before_ns = now_ns();
        let batch = self.inner.read_witnesses(window);
        let after_ns = now_ns();
        self.row_tgids
            .extend(batch.rows.iter().map(|row| row.host_tgid));
        self.reads.push(ReadStamp {
            before_ns,
            after_ns,
            health_read_ns: batch.health_read_ns,
            rows_read_ns: batch.rows_read_ns,
            max_recorded_ns: batch.rows.iter().map(|row| row.recorded_at_ns).max(),
        });
        batch
    }

    fn begin_stop(&mut self) {
        self.links_at_stop = self.inner.live_links();
        self.stop_began = Some(Instant::now());
        self.inner.begin_stop();
    }

    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool> {
        let retired = self.inner.poll_retirement(deadline);
        if matches!(retired, Ok(true)) && self.retired_after.is_none() {
            self.retired_after = self.stop_began.map(|began| began.elapsed());
        }
        retired
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        self.inner.cleanup()
    }
}
