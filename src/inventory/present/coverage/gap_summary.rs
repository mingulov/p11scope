//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present/coverage.rs

use super::*;

/// The kernel-thread absence note's plural tail, mirroring the
/// `inspect_system` producer template (`{n} processes examined are
/// kernel threads with no user memory to scan`).
pub(in crate::inventory_present) const KTHREAD_ABSENCE_PLURAL_TAIL: &str =
    "processes examined are kernel threads with no user memory to scan";

/// The singular producer template's tail (`1 process examined is a
/// kernel thread with no user memory to scan`).
pub(in crate::inventory_present) const KTHREAD_ABSENCE_SINGULAR_TAIL: &str =
    "process examined is a kernel thread with no user memory to scan";

/// The leading examination count of a kernel-thread absence reason,
/// when it matches the producer's singular or plural template
/// exactly. `None` for anything else, so an unknown wording never
/// folds into the summed line.
pub(in crate::inventory_present) fn kernel_thread_absence_count(reason: &str) -> Option<u64> {
    let (head, tail) = reason.split_once(' ')?;
    let count = head.parse::<u64>().ok()?;
    (tail == KTHREAD_ABSENCE_PLURAL_TAIL || tail == KTHREAD_ABSENCE_SINGULAR_TAIL).then_some(count)
}

/// One folded kernel-thread absence reason carrying the summed
/// examination total across the folded rows. A single window keeps
/// the producer's own per-window wording (those processes were
/// examined once); a multi-window sum counts repeat examinations
/// across passes, never distinct processes.
pub(in crate::inventory_present) fn kernel_thread_fold_reason(
    total: u64,
    single_window: bool,
) -> String {
    if single_window {
        if total == 1 {
            return format!("1 {KTHREAD_ABSENCE_SINGULAR_TAIL}");
        }
        return format!("{total} {KTHREAD_ABSENCE_PLURAL_TAIL}");
    }
    if total == 1 {
        "1 process examination found a kernel thread with no user memory to scan".to_string()
    } else {
        format!("{total} process examinations found kernel threads with no user memory to scan")
    }
}

/// Concise gap groups listed before the block folds: per-PID
/// subjects (one group per unreadable `/proc/{pid}/mem`) could
/// otherwise print hundreds of lines on a `--system` scan. The
/// header count stays exact; `--json` carries every item.
pub(in crate::inventory_present) const GAP_GROUPS_SHOWN: usize = 20;

/// Fixed rank of the gap subjects that explain missing counts: they
/// read before every other group (scope or per-object), in this
/// order, so the run-wide reason never folds out under pid-less
/// per-object groups. `None` for every other subject.
pub(in crate::inventory_present) fn count_explaining_rank(subject: &str) -> Option<u8> {
    const NATIVE_FEED_UNAVAILABLE: &str = "native usage feed unavailable";
    const CAPTURE_FAILED: &str = "inventory capture failed";
    if subject == crate::inventory_capture::STOPPED_BEFORE_ATTACH_SUBJECT {
        Some(0)
    } else if subject == crate::inventory_capture::ZERO_PASS_GAP_SUBJECT {
        Some(1)
    } else if subject == NATIVE_FEED_UNAVAILABLE {
        Some(2)
    } else if subject == CAPTURE_FAILED {
        Some(3)
    } else {
        None
    }
}

/// Scope key for the deferred-attach render fold: the (caller,
/// module, pid) a per-receipt row shares with its summary.
pub(in crate::inventory_present) type DeferralFoldScope =
    (Option<CallerId>, Option<ModuleId>, Option<u32>);

/// One ranked ordinary gap group: (count, scope-only, first folded
/// index).
pub(in crate::inventory_present) type OrdinaryGapGroup = (usize, bool, usize);

/// First folded index over indexed rows (`usize::MAX` when empty; no
/// emitted group is ever empty, so this only types the fold).
pub(in crate::inventory_present) fn first_folded_index(rows: &[(usize, &GapView)]) -> usize {
    rows.iter()
        .map(|(index, _)| *index)
        .min()
        .unwrap_or(usize::MAX)
}

/// One folded ceiling row's concise line: bare for a lone trip, counted
/// with the exact summed repeats otherwise.
pub(in crate::inventory_present) fn ceiling_fold_line(row: &GapView) -> String {
    let subject = escape_controls(gap_plain_subject(&row.subject, &row.reason)).into_owned();
    let reason = escape_controls(gap_plain_reason(&row.subject, &row.reason)).into_owned();
    if row.repeats == 1 {
        gap_single_line(&subject, &reason)
    } else {
        gap_group_line(
            usize::try_from(row.repeats).unwrap_or(usize::MAX),
            &subject,
            &reason,
        )
    }
}

/// One ranked ordinary group: its (subject, reason) key and tally.
pub(in crate::inventory_present) type RankedGapGroup = ((String, String), OrdinaryGapGroup);

/// One concise line unit: a folded ceiling row or a ranked ordinary
/// group.
pub(in crate::inventory_present) enum ConciseUnit<'a> {
    Ceiling(&'a GapView),
    Group(&'a RankedGapGroup),
}

/// Whether a concise group is protected from the shared cap: the
/// run-wide count-explaining subjects (the capture failure among them)
/// and the terminal scan rows (the live in-progress row and the resume
/// history capacity refusal). One owner for the protected set.
pub(in crate::inventory_present) fn is_protected_concise_subject(subject: &str) -> bool {
    count_explaining_rank(subject).is_some()
        || subject == crate::discovery::scan_pass::SCAN_IN_PROGRESS_SUBJECT
        || subject == crate::discovery::scan_pass::SCAN_RESUME_HISTORY_FULL_SUBJECT
}

/// The single concise ordering owner. Protected groups (see
/// [`is_protected_concise_subject`]) read first, in rank order: the
/// first tier, so a run-wide or terminal reason never falls under the
/// cap. Then the folded ceiling rows, in first-encounter order, are
/// interval boundaries for every other group: each belongs to the
/// interval holding its first folded row (so a group with rows on both
/// sides of a ceiling reads once, where it first appeared) and keeps the
/// existing rank only within that interval. The merged sequence is the
/// protected tier, interval 0's groups, ceiling 0, interval 1's groups,
/// ceiling 1, …; the caller caps it as one list (never below the
/// protected tier). `ranked` is already in rank order and every sort
/// here is stable.
pub(in crate::inventory_present) fn concise_interval_order<'a>(
    ceiling: &[(usize, &'a GapView)],
    ranked: &'a [RankedGapGroup],
) -> (usize, Vec<ConciseUnit<'a>>) {
    let interval = |first: usize| ceiling.partition_point(|(index, _)| *index < first);
    let (protected, ordinary): (Vec<&'a RankedGapGroup>, Vec<&'a RankedGapGroup>) = ranked
        .iter()
        .partition(|group| is_protected_concise_subject(&group.0.0));
    let mut groups: Vec<(usize, &'a RankedGapGroup)> = ordinary
        .into_iter()
        .map(|group| (interval(group.1.2), group))
        .collect();
    groups.sort_by_key(|(interval, _)| *interval);
    let reserved = protected.len();
    let mut merged = Vec::with_capacity(
        reserved
            .saturating_add(ceiling.len())
            .saturating_add(groups.len()),
    );
    merged.extend(protected.into_iter().map(ConciseUnit::Group));
    let mut groups = groups.into_iter().peekable();
    for (boundary, (_, row)) in ceiling.iter().enumerate() {
        while let Some((_, group)) = groups.next_if(|(interval, _)| *interval <= boundary) {
            merged.push(ConciseUnit::Group(group));
        }
        merged.push(ConciseUnit::Ceiling(row));
    }
    merged.extend(groups.map(|(_, group)| ConciseUnit::Group(group)));
    (reserved, merged)
}

/// The concise gap summary (F1): a `gaps: N` header plus one indented
/// line per plain subject/reason group, up to [`GAP_GROUPS_SHOWN`]
/// groups; beyond that one fold line names the remainder. Plain words
/// only (reusing `gap_plain_*`); per-gap `gap [` lines stay
/// verbose-only. Counts distinct loss rows like the coverage line, not
/// `repeats` (JSON carries `repeats`). Empty when no loss gaps are
/// retained;
/// suppressed-but-unretained gaps stay in the coverage line.
/// Per-pass kernel-thread absence notes fold into one counted line
/// carrying the summed examination total (each row's count times its
/// repeats) — a sum, never a max; only exact producer wordings on
/// scope rows fold, and the deferred-attach subject folds with its
/// own lane, never here. The unlinked-journal per-key-off row reads
/// on the key-operations line instead of here, so concise states it
/// once. The header still counts every retained row either way.
/// Count-explaining subjects read first, in fixed order; then scope
/// groups (no caller, module or pid) read before per-object groups,
/// so a single scope row is never buried under frequent object rows;
/// within each tier the most frequent group still reads first.
/// Deferred-attach per-receipt rows covered by a stop-time summary
/// group under it, so concise shows one line per module while JSON
/// keeps every row.
/// ESRCH opens under a foreign root fold across roots into one
/// unreachable-process family line (exact object and process
/// counts); replaced-file floods and maps-attribution rows fold
/// the same way (exact row counts with file/process counts; maps
/// mappings are summed over passes, never distinct objects).
/// A replaced row naming an admitted (or was-admitted) provider file
/// never folds: it keeps its own named row. Verbose and JSON keep
/// every row.
/// Scan-budget ceiling trips fold before grouping: one line per
/// subject with the exact summed repeats, each anchored at its first
/// encounter; ordinary groups rank within the interval between two
/// anchors (see [`concise_interval_order`]); a lone trip renders bare.
pub(in crate::inventory_present) fn concise_gap_summary_block(
    gaps: &[GapView],
    modules: &[ModuleView],
) -> Vec<String> {
    // The scan-budget ceiling family folds before grouping: one line per
    // subject with the summed repeats. Ordinary rows group and rank
    // under the existing policy; `concise_interval_order` then places
    // each group in the interval of its first folded row between the
    // ceiling anchors, under the same shared cap. Everything below
    // groups the ordinary rows only, keeping each group's first folded
    // index for the placement.
    let folded = fold_ceiling_for_text(gaps);
    let mut ceiling: Vec<(usize, &GapView)> = Vec::new();
    let mut ordinary: Vec<(usize, &GapView)> = Vec::new();
    for (index, gap) in folded.iter().enumerate() {
        if gap.budget.is_none() && gap.reason == SCAN_BUDGET_EXHAUSTED_REASON {
            ceiling.push((index, gap));
        } else {
            ordinary.push((index, gap));
        }
    }
    // Each ordinary group keeps its count, scope flag and first
    // folded index for the ceiling insertion.
    let mut groups: std::collections::BTreeMap<(String, String), OrdinaryGapGroup> =
        std::collections::BTreeMap::new();
    // Deferred-attach fold: the stop-time summaries append while the
    // per-receipt rows stay, so concise groups each covered
    // per-receipt row under its scope's summary reason — one line per
    // module. A per-receipt row with no covering summary (mid-run, or
    // the summary suppressed) still reads on its own, never hidden.
    let folded_by_scope: std::collections::BTreeMap<DeferralFoldScope, &str> = {
        let mut map = std::collections::BTreeMap::new();
        for (_, gap) in ordinary.iter().copied() {
            if gap.subject
                == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
                && crate::discovery::engine::inventory_coordinator::is_deferral_folded_reason(
                    &gap.reason,
                )
            {
                map.entry((gap.caller, gap.module, gap.pid))
                    .or_insert(gap.reason.as_str());
            }
        }
        map
    };
    // Foreign-root ESRCH opens (an ended process or an unusable
    // foreign root — see `is_unreachable_process_reason`) fold across
    // roots into one counted family line below, while other
    // foreign-root open failures (retained-root prefix plus the
    // target-root suffix) fold by stored reason — one counted line per
    // distinct reason naming its root — and size-cap and precondition
    // refusals keep their per-object subject/reason rows below.
    let mut unreachable: Vec<(usize, &GapView)> = Vec::new();
    let mut foreign: std::collections::BTreeMap<&str, Vec<(usize, &GapView)>> =
        std::collections::BTreeMap::new();
    // Same-kind scope folds: per-pass kernel-thread absence notes
    // (one row per pass, each carrying its pass examination count)
    // fold into one counted line with the summed total below. Only
    // exact producer wordings fold; anything else groups verbatim.
    let mut kthreads: Vec<(usize, &GapView)> = Vec::new();
    let mut replaced: Vec<(usize, &GapView)> = Vec::new();
    let mut maps: Vec<(usize, &GapView)> = Vec::new();
    let mut rest: Vec<(usize, &GapView)> = Vec::new();
    for (index, gap) in ordinary.iter().copied() {
        if is_concise_redundant_per_key_off_gap(gap) {
            continue;
        }
        if gap.caller.is_none()
            && gap.module.is_none()
            && gap.pid.is_none()
            && gap_plain_subject(&gap.subject, &gap.reason) == "kernel threads"
            && kernel_thread_absence_count(gap_plain_reason(&gap.subject, &gap.reason)).is_some()
        {
            kthreads.push((index, gap));
        } else if is_unreachable_process_reason(&gap.reason) {
            unreachable.push((index, gap));
        } else if is_foreign_root_reason(&gap.reason) {
            foreign
                .entry(gap.reason.as_str())
                .or_default()
                .push((index, gap));
        } else if is_replaced_file_gap(&gap.reason) {
            replaced.push((index, gap));
        } else if maps_attribution_object_count(&gap.subject, &gap.reason).is_some() {
            maps.push((index, gap));
        } else {
            rest.push((index, gap));
        }
    }
    // A replaced provider file never folds into the family's count:
    // rows matching an admitted (or was-admitted) provider file name
    // keep their named rows however large the flood; the rest fold
    // past the threshold as before. Small families keep their named
    // rows: the replaced fold serves floods (more distinct files
    // than the threshold), and a lone maps row keeps its own reason.
    let providers = admitted_provider_file_names(modules);
    let mut folded: Vec<(usize, &GapView)> = Vec::with_capacity(replaced.len());
    for (index, gap) in replaced {
        if providers.contains(replaced_subject_file_name(gap.subject.as_str())) {
            rest.push((index, gap));
        } else {
            folded.push((index, gap));
        }
    }
    let mut replaced = folded;
    let replaced_files: std::collections::BTreeSet<&str> = replaced
        .iter()
        .map(|(_, gap)| gap.subject.as_str())
        .collect();
    if replaced_files.len() <= REPLACED_FAMILY_FOLD_FILES {
        rest.append(&mut replaced);
    }
    if maps.len() <= 1 {
        rest.append(&mut maps);
    }
    for (index, gap) in rest {
        let mut reason_text = gap.reason.as_str();
        if gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
            && crate::discovery::engine::inventory_coordinator::is_deferral_receipt_reason(
                &gap.reason,
            )
            && let Some(folded) = folded_by_scope.get(&(gap.caller, gap.module, gap.pid))
        {
            reason_text = folded;
        }
        let subject = escape_controls(gap_plain_subject(&gap.subject, reason_text)).into_owned();
        let reason = escape_controls(gap_plain_reason(&gap.subject, reason_text)).into_owned();
        let scope = gap.caller.is_none() && gap.module.is_none() && gap.pid.is_none();
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, true, usize::MAX));
        entry.0 += 1;
        entry.1 = entry.1 && scope;
        entry.2 = entry.2.min(index);
    }
    for (stored, group) in &foreign {
        let rows: Vec<&GapView> = group.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = foreign_fold_display(stored, &rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Foreign-root rows always name an object, so the group is never
        // a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += group.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(group));
    }
    if !kthreads.is_empty() {
        // The examination total sums every folded row's count times
        // its repeats (an identical row recorded twice examined
        // twice its count). The group count is the folded row
        // count, like every other group; all members are scope
        // rows, so a fresh key reads as a scope group.
        let mut total = 0u64;
        for (_, gap) in &kthreads {
            if let Some(count) =
                kernel_thread_absence_count(gap_plain_reason(&gap.subject, &gap.reason))
            {
                total = total.saturating_add(count.saturating_mul(gap.repeats));
            }
        }
        let single_window = kthreads.len() == 1 && kthreads[0].1.repeats == 1;
        let subject = escape_controls("kernel threads").into_owned();
        let reason = escape_controls(&kernel_thread_fold_reason(total, single_window)).into_owned();
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, true, usize::MAX));
        entry.0 += kthreads.len();
        entry.2 = entry.2.min(first_folded_index(&kthreads));
    }
    if !unreachable.is_empty() {
        let rows: Vec<&GapView> = unreachable.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = unreachable_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Unreachable-process rows always name an object, so the family
        // is never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += unreachable.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&unreachable));
    }
    if !replaced.is_empty() {
        let rows: Vec<&GapView> = replaced.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = replaced_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Replaced-file rows always name an object, so the family is
        // never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += replaced.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&replaced));
    }
    if !maps.is_empty() {
        let rows: Vec<&GapView> = maps.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = maps_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Maps-attribution rows always name a process, so the family
        // is never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += maps.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&maps));
    }
    if groups.is_empty() && ceiling.is_empty() {
        return Vec::new();
    }
    let mut ranked: Vec<((String, String), OrdinaryGapGroup)> = groups.into_iter().collect();
    ranked.sort_by(|left, right| {
        // `Option` orders `None` below every `Some`, so a missing
        // rank maps to last place explicitly.
        count_explaining_rank(&left.0.0)
            .unwrap_or(u8::MAX)
            .cmp(&count_explaining_rank(&right.0.0).unwrap_or(u8::MAX))
            .then_with(|| right.1.1.cmp(&left.1.1))
            .then_with(|| right.1.0.cmp(&left.1.0))
            .then_with(|| left.0.cmp(&right.0))
    });
    let mut lines = vec![format!("gaps: {}", loss_gap_count(gaps))];
    let (reserved, merged) = concise_interval_order(&ceiling, &ranked);
    let units = merged.len();
    let shown = units.min(GAP_GROUPS_SHOWN.max(reserved));
    for unit in &merged[..shown] {
        lines.push(match unit {
            ConciseUnit::Ceiling(row) => ceiling_fold_line(row),
            ConciseUnit::Group(((subject, reason), (count, _, _))) => {
                gap_group_line(*count, subject, reason)
            }
        });
    }
    let rest = units.saturating_sub(shown);
    if rest == 1 {
        lines.push("  and 1 more group (--json has every item)".to_string());
    } else if rest > 1 {
        lines.push(format!("  and {rest} more groups (--json has every item)"));
    }
    lines
}

/// Concise pointer for missed short-lived processes: the gap group may
/// fold beyond [`GAP_GROUPS_SHOWN`], but a one-shot workload's owner
/// still needs the why and the right mode at first sight. The count
/// parses from the pinned reason's leading number; an unparsable
/// reason still names the mode. Verbose and JSON keep the full gap.
pub(in crate::inventory_present) fn concise_short_lived_pointer(
    gaps: &[GapView],
) -> Option<String> {
    let gap = gaps.iter().find(|gap| {
        gap.subject
            == crate::discovery::engine::inventory_coordinator::SHORT_LIVED_NEVER_SCANNED_SUBJECT
    })?;
    let tail = "one-shot commands are best observed with `p11scope run`";
    let count = gap
        .reason
        .split_whitespace()
        .next()
        .and_then(|head| head.parse::<u64>().ok());
    match count {
        Some(n) => Some(format!(
            "note: {n} short-lived process(es) exited before any scan; {tail}."
        )),
        None => Some(format!(
            "note: short-lived processes exited before any scan; {tail}."
        )),
    }
}

/// One sentence for each library with hooks that were not set when the
/// capture ended: from the stop summary of its waiting endpoints, or, when the
/// capture ended before any of them was tried, from the state of its rows.
/// Endpoints that belong to no listed library are one sum.
pub(in crate::inventory_present) fn concise_unset_hook_lines(
    presentation: &Presentation,
) -> Vec<String> {
    let mut of_library: std::collections::BTreeMap<ModuleId, u64> =
        std::collections::BTreeMap::new();
    let mut other = 0u64;
    for gap in &presentation.gaps {
        let Some(waiting) = still_deferred(gap) else {
            continue;
        };
        match gap.module {
            Some(module) => *of_library.entry(module).or_default() += waiting,
            None => other = other.saturating_add(waiting),
        }
    }
    for module in &presentation.modules {
        let hooks = module.admission_endpoints.unwrap_or(0) as u64;
        let mut rows = presentation
            .edges
            .iter()
            .filter(|edge| edge.module == module.id)
            .peekable();
        let none_set = module.admission == AdmissionState::Admitted
            && module.admission_reasons.is_empty()
            && hooks > 0
            && rows.peek().is_some()
            && rows.all(|edge| {
                edge.entry_count == 0
                    && edge.coverage == UseCoverage::Unknown(UnknownReason::NotAttached)
            });
        if none_set {
            of_library.entry(module.id).or_insert(hooks);
        }
    }
    let mut lines: Vec<String> = of_library
        .into_iter()
        .map(|(module, waiting)| {
            let name = module_display_name(presentation, module);
            let all = presentation
                .modules
                .iter()
                .find(|view| view.id == module)
                .and_then(|view| view.admission_endpoints)
                .map(|all| all as u64);
            match all {
                Some(all) if waiting < all => format!(
                    "calls of {name} were counted only in part: {waiting} of its {all} hooks were not set before the capture ended"
                ),
                _ => format!(
                    "calls of {name} were not counted: its hooks were not set before the capture ended"
                ),
            }
        })
        .collect();
    lines.sort();
    if other > 0 {
        let noun = if other == 1 { "endpoint" } else { "endpoints" };
        lines.push(format!(
            "note: {other} {noun} still deferred at stop; counted uses are lower bounds."
        ));
    }
    lines
}

/// The endpoints a stop summary names as still waiting: "({still} still ..."
/// or "; {still} still ...". A level at the stop, so `repeats` does not count.
fn still_deferred(gap: &GapView) -> Option<u64> {
    if gap.subject != crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT {
        return None;
    }
    let (head, _) = gap.reason.split_once(" still deferred at stop")?;
    let count = head.split_whitespace().next_back()?;
    count.trim_start_matches('(').parse().ok()
}

/// One gap subject in plain words (text only; JSON keeps the stored
/// subject). The Joint subjects map — the disclosed refusal, the
/// silent-bootstrap one, and the unlinked-journal disclosure;
/// everything else passes through verbatim. The void and deferral
/// rows share the Joint-unavailable stored subject with per-process
/// seal gaps, so the reason disambiguates them: scope-wide void rows
/// never claim a per-process non-start, and deferral rows read
/// paused, never unstarted.
pub(in crate::inventory_present) fn gap_plain_subject<'a>(
    subject: &'a str,
    reason: &'a str,
) -> &'a str {
    if subject == JOINT_RETAINED_S1_SUBJECT {
        if reason.ends_with("_claim_history_loss") {
            return "Per-key tracking lost history for this process; function counts above are unaffected";
        }
        if reason.strip_prefix("joint_void_").is_some() {
            return "Per-key tracking lost history for tracked processes; function counts above are unaffected";
        }
        if reason == "joint_resume_deferred_below_fence" {
            return "Per-key tracking paused for this process; function counts above are unaffected";
        }
    }
    match subject {
        JOINT_RETAINED_S1_SUBJECT | JOINT_BIRTH_UNAVAILABLE_SUBJECT => {
            "Per-key tracking did not start for this process; function counts above are unaffected"
        }
        JOINT_BIRTH_DEFERRED_SUBJECT => {
            "Per-key tracking started late for this process; earlier calls keep plain counts"
        }
        "per-key tracking is off; this capture keeps S1 mechanisms and API results" => {
            "per-key tracking is off; function and mechanism counts are unaffected"
        }
        "exact image authority unavailable" => {
            "process identity checked from /proc (PID and start time), not by the kernel"
        }
        other => other,
    }
}
