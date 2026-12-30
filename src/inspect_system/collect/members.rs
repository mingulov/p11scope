//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system/collect.rs

use super::*;
use crate::discovery::scan_pass::Libraries;

/// The part of the pass's I/O allowance the comparison listing may use, as
/// one in this many. It is an allowance of its own, on top of the pass's.
const MAPS_COMPARISON_SHARE: u64 = 8;

/// The maps of `pids` under the cap, only to compare them with the next
/// pass's. They are read on an allowance of their own, so that large or many
/// maps never leave the deep scans less than they had. A process the listing
/// did not read has no entry, so it has no digest and is scanned. The flag
/// is true when the listing used up its allowance or ran into the deadline.
/// Of the pass's budget it takes the deadline and the progress sink and
/// spends nothing.
pub(in crate::inspect_system) fn comparison_listing(
    pids: &[u32],
    budget: &mut CaptureWorkBudget,
    allowance: u64,
) -> (Vec<(u32, Vec<MapEntry>)>, bool) {
    let mut own = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
        per_object_bytes: allowance,
        total_bytes: allowance,
    });
    own.set_deadline(budget.effective_deadline_ns());
    if let Some(progress) = budget.progress_handle() {
        own.set_progress(progress);
    }
    let (mut listed, unavailable, _) =
        sweep_process_maps(pids, &mut own).into_selection_with_unavailable();
    listed.retain(|(pid, _)| !unavailable.contains(pid));
    let cut = own.attempted_io_bytes() >= allowance || own.check_deadline_now().is_some();
    (listed, cut)
}

/// Enumerate the machine, sweep over the cap, deep-scan every selected
/// member fail-open, pin every view. Progress goes to stderr; stdout stays
/// empty until the final render, so `--json` stays parseable.
#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn collect_members(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    timings: &mut StageTimings,
    budget: CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    priors: &ScanPriors,
    table: &mut HandleTable,
    one_shot: bool,
) -> Collection {
    collect_members_identity(
        hints,
        hooks,
        max_scan_pids,
        timings,
        false,
        budget,
        false,
        tiers,
        priors,
        table,
        one_shot,
    )
    .0
}

/// Explicit userspace never attempts the kernel pass (`decide_pass_attempt`
/// returns `Userspace` without consulting proof), so its identity scan takes
/// no anchor custody: held anchors would only cost censuses, CPU and
/// descriptors while shrinking the confirm allowance, and nothing under
/// explicit userspace consumes them. Auto and kernel keep full custody.
pub(crate) fn identity_takes_anchors(selection: crate::cli::IdentityBackendSelection) -> bool {
    !matches!(selection, crate::cli::IdentityBackendSelection::Userspace)
}

/// Build the identity scan's custody: full anchor capacity when the pass may
/// attempt the kernel, zero capacity (offers refuse before any census and
/// their files close on refusal) under explicit userspace. A failed strict
/// census still starts a closed custody phase in both cases: the normal
/// userspace scan still runs, but no partial anchor population forms.
pub(crate) fn build_identity_custody(
    callers: BTreeMap<ObjectKey, usize>,
    take_anchors: bool,
) -> ExaminedCustody {
    let cap = if take_anchors { EXAMINED_ANCHOR_CAP } else { 0 };
    match SegmentPolicy::try_snapshot(0, 0) {
        Ok(policy) => ExaminedCustody::new(ReservationOwner::for_examined(policy, cap), callers),
        Err(reason) => {
            let mut failed = ExaminedCustody::new(
                ReservationOwner::for_examined(SegmentPolicy::from_headroom(0, 0, 0), 0),
                callers,
            );
            let _ = failed.reconcile_census(Err(reason));
            failed
        }
    }
}

/// The one census cap rule every collector applies (capture discovery
/// filters the same way through `user_process_pids` /
/// `cached_user_process_pids` before its own comparison): a scope is over
/// the deep-scan cap when its user processes outnumber the cap. Kernel
/// threads never count, they have no user address space and cannot call a
/// provider; they stay in the enumerated scope (the "N processes in scope"
/// total) and in the under-cap selection, so only the verdict changes.
/// Fail-closed like `user_process_pids`: an unreadable stat counts.
/// `proc_root` is `/proc` live, a fixture tree in tests.
pub(crate) fn census_over_cap(pids: &[u32], proc_root: &Path, cap: usize) -> bool {
    // Under the cap on the raw count, no stat read can change the verdict.
    pids.len() > cap && user_process_pids(pids, proc_root).len() > cap
}

#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn collect_members_identity(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    timings: &mut StageTimings,
    identity: bool,
    mut budget: CaptureWorkBudget,
    take_anchors: bool,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    priors: &ScanPriors,
    table: &mut HandleTable,
    one_shot: bool,
) -> (Collection, Option<ExaminedCustody>) {
    debug_assert!(!take_anchors || identity);
    progress!("p11scope: enumerating processes...");
    let scope = Scope::System;
    let (pids, unlisted) = scope_pids(&scope);
    // A confined observer (an AppArmor label without the observer profile)
    // reads almost nothing past here: sample once, warn once, and let the
    // named gap below carry the counts. Unconfined hosts skip the sampling.
    let access_block = crate::process_access::detect(&pids);
    if let Some(block) = &access_block {
        crate::process_access::warn_once(block);
    }
    let proc_list_failed = unlisted
        .iter()
        .any(|skip| skip.reason.contains("no process was discovered"));
    let mut scope_gaps: Vec<PidGap> = unlisted.into_iter().map(PidGap::scope).collect();
    let cap = max_scan_pids.unwrap_or(MAX_SCAN_PIDS);
    let mut noise = DiscoveryNoiseAggregator::default();

    // Phase 1+2, exactly like capture discovery: the rarity selection
    // runs only over the cap; under it selection orders by the pass
    // cursor tiers. Recorded tiers order never-scanned
    // groups first so multi-pass scans cannot starve a newcomer; single
    // passes pass empty tiers. Past the cap
    // the sweep is kept: C1b attributes the unselected pids from it
    // after the deep scans, and the capped-or-complete record is decided
    // then, from its counts.
    let mut sweep = Vec::new();
    let mut sweep_unavailable = BTreeSet::new();
    // Under the cap a multi-pass run reads the same maps, only to compare
    // them with the next pass's: nothing is attributed from them.
    let mut compared = Vec::new();
    let cap_hit = census_over_cap(&pids, Path::new("/proc"), cap);
    let mut selected: Vec<u32> = if cap_hit {
        progress!(
            "p11scope: sweeping {} process maps (cap {cap})...",
            pids.len()
        );
        let sweep_start = monotonic_ns();
        let (swept, unavailable, skip) =
            sweep_process_maps(&pids, &mut budget).into_selection_with_unavailable();
        timings.span(StageKind::Scan, "sweep", sweep_start, monotonic_ns());
        if let Some(skip) = skip {
            scope_gaps.push(PidGap::scope(skip));
        }
        let select_start = monotonic_ns();
        // The stored sweep keeps every pid for maps attribution; only the
        // selection input drops the threads with no user memory.
        let selected = select_excluding_kernel_threads(
            &swept,
            hints,
            &unavailable,
            Path::new("/proc"),
            cap,
            &mut budget,
            tiers,
        );
        timings.span(StageKind::Scan, "select", select_start, monotonic_ns());
        sweep = swept;
        sweep_unavailable = unavailable;
        selected
    } else {
        if one_shot {
            progress!(
                "p11scope: sweep skipped ({} processes fit the {cap} cap)",
                pids.len()
            );
        } else {
            let sweep_start = monotonic_ns();
            let allowance = budget.limits().total_bytes / MAPS_COMPARISON_SHARE;
            let (listed, cut_short) = comparison_listing(&pids, &mut budget, allowance);
            // Not a loss, so no gap: what was not listed is scanned.
            let stage = if cut_short {
                progress!(
                    "p11scope: maps comparison cut short after {} of {} processes; the rest are scanned",
                    listed.len(),
                    pids.len()
                );
                "sweep cut short"
            } else {
                "sweep"
            };
            compared = listed;
            timings.span(StageKind::Scan, stage, sweep_start, monotonic_ns());
        }
        budget.charge(tiers.identity_checks);
        tiers.order_under_cap(&pids)
    };

    // Cross-pass deep-scan skip, one rule under and over the cap: a
    // selected member whose maps digest and live generation both match
    // the prior pass, and whose prior scan finished (the priors hold only
    // those), leaves the deep-scan selection. Over the cap it flows
    // through the confirm path as an unselected member. Under the cap
    // there is no confirm path, so a member holding a provider stays
    // selected: its mappings are proven only by scanning it. An empty
    // listing (kernel thread, unreadable maps) compares equal to any
    // other empty one and never skips. Selection order is untouched.
    // An unread listing is not a listing: it has no digest and no prior.
    let maps = if cap_hit { &sweep } else { &compared };
    let digests: BTreeMap<u32, u64> = maps
        .iter()
        .filter(|(pid, _)| !sweep_unavailable.contains(pid))
        .map(|(pid, entries)| (*pid, digest_maps_snapshot(entries)))
        .collect();
    // Generation for every swept pid, read beside the digest: priors
    // cover members no deep scan or maps match reached, not only read
    // members. One stat read per pid; unreadable pids pair with `None`
    // and never skip.
    let generations: BTreeMap<u32, u64> = maps
        .iter()
        .filter(|(pid, _)| !sweep_unavailable.contains(pid))
        .filter_map(|(pid, _)| {
            crate::process::process_start_time(*pid)
                .ok()
                .map(|start| (*pid, start))
        })
        .collect();
    let mut selected_set: BTreeSet<_> = selected.iter().copied().collect();
    let mut unchanged = BTreeSet::new();
    if !priors.digests.is_empty() && !maps.is_empty() {
        let candidates: Vec<(u32, Vec<MapEntry>)> = maps
            .iter()
            .filter(|(pid, entries)| {
                selected_set.contains(pid)
                    && !entries.is_empty()
                    && (cap_hit || !priors.holders.contains(pid))
            })
            .cloned()
            .collect();
        let scanned = tiers.scanned_equivalent();
        unchanged = unchanged_skip_set(
            &candidates,
            priors,
            |pid| crate::process::process_start_time(pid).ok(),
            &scanned,
        );
        if !unchanged.is_empty() {
            progress!(
                "p11scope: skipping {} unchanged members (maps identical since the prior pass)...",
                unchanged.len()
            );
            selected.retain(|pid| !unchanged.contains(pid));
            selected_set.retain(|pid| !unchanged.contains(pid));
        }
    }

    let mut custody = identity.then(|| {
        let mut callers = BTreeMap::new();
        for (pid, entries) in &sweep {
            if selected_set.contains(pid) {
                continue;
            }
            let keys: BTreeSet<_> = entries
                .iter()
                .filter(|entry| is_caller_range(entry))
                .map(ObjectKey::of)
                .collect();
            for key in keys {
                *callers.entry(key).or_default() += 1;
            }
        }
        build_identity_custody(callers, take_anchors)
    });

    let mut members = Vec::with_capacity(selected.len());
    let deep_start = monotonic_ns();
    // The pass's standard allowance for this deep-scan loop: each member's
    // turn compares its entry consumption against this baseline, so only a
    // stop tripped with nothing preceding it counts as the member's own
    // exhaustion.
    let allowance_baseline = budget.consumption_snapshot();
    let mut stopped = false;
    for (index, pid) in selected.iter().enumerate() {
        if budget.user_stopped() {
            stopped = true;
            scope_gaps.push(PidGap::scope(Skipped {
                subject: "scan stopped".into(),
                reason: format!(
                    "the recording was stopped during the scan: {} of {} processes were not looked at",
                    selected.len() - index,
                    selected.len()
                ),
            }));
            break;
        }
        if deep_scan_progress_visible(index, selected.len()) {
            progress!(
                "p11scope: deep-scanning {}/{} (pid {pid})...",
                index + 1,
                selected.len()
            );
        }
        // Monotonic view ids in scan order, like capture discovery: one id
        // owns every result of its member.
        let Ok(view_index) = u32::try_from(index) else {
            break;
        };
        #[allow(clippy::disallowed_methods)] // An inspection holds no view table.
        members.push(scan_member_identity(
            *pid,
            ProcessViewId::at_index(view_index),
            hints,
            hooks,
            &mut budget,
            &mut noise,
            custody.as_mut(),
            &mut *table,
            one_shot,
            allowance_baseline,
        ));
        // A scanned member is a completed bounded step for stall detection
        // (no-op unless an inventory collector installed the sink).
        budget.progress_bump();
    }
    if let Some(summary) = deep_scan_progress_summary(selected.len()) {
        progress!("{summary}");
    }
    timings.span(StageKind::Scan, "deep_scan", deep_start, monotonic_ns());
    if crate::discovery::scan::substage::enabled() {
        let [maps, open, guard, facts, snapshots, tables] =
            crate::discovery::scan::substage::take();
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: deep-scan sub-stages: maps {:.1}ms, open+key {:.1}ms, held+range {:.1}ms, facts {:.1}ms, snapshots {:.1}ms, tables {:.1}ms",
            maps as f64 / 1e6,
            open as f64 / 1e6,
            guard as f64 / 1e6,
            facts as f64 / 1e6,
            snapshots as f64 / 1e6,
            tables as f64 / 1e6,
        ));
    }
    noise.report();
    // The confinement gap carries the sample counts plus the exact
    // unreadable-selected count, so the denied processes are counted as
    // denied instead of reading as capped or sweep-unavailable.
    if let Some(block) = &access_block {
        let unreadable = members
            .iter()
            .filter(|member| matches!(member.status, MemberStatus::Unreadable { .. }))
            .count();
        scope_gaps.push(PidGap::scope(Skipped {
            subject: crate::process_access::CHECK_NAME.into(),
            reason: crate::process_access::gap_reason(block, Some(unreadable)),
        }));
    }
    (
        Collection {
            enumerated: pids,
            selected,
            cap,
            cap_hit,
            members,
            scope_gaps,
            proc_list_failed,
            sweep,
            sweep_unavailable,
            budget,
            digests,
            generations,
            unchanged,
            stopped,
        },
        custody,
    )
}

/// Deep-scan one member and pin what it named, fail-open: an unreadable
/// member records its status and its gap, never fails the machine.
#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn scan_member(
    pid: u32,
    view: ProcessViewId,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    table: &mut HandleTable,
    one_shot: bool,
    allowance_baseline: BudgetConsumption,
) -> MemberResult {
    scan_member_identity(
        pid,
        view,
        hints,
        hooks,
        budget,
        noise,
        None,
        table,
        one_shot,
        allowance_baseline,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn scan_member_identity(
    pid: u32,
    view: ProcessViewId,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    custody: Option<&mut ExaminedCustody>,
    table: &mut HandleTable,
    one_shot: bool,
    allowance_baseline: BudgetConsumption,
) -> MemberResult {
    let started_ns = monotonic_ns();
    let budget_before = (budget.stopped_reason(), budget.refusal_counts());
    let consumption_before = budget.consumption_snapshot();
    // Whether this turn began with the pass's standard allowance: entry
    // consumption equal to the deep-scan loop-start baseline. Read before
    // the view opens; the disposition below compares it once.
    let full_allowance = consumption_before == allowance_baseline;
    let opened = ProcessView::open_with_budget(view, pid, budget);
    let view_handle = match opened {
        Ok(view_handle) => view_handle,
        Err(error) => {
            let mut member = member_not_scanned(
                pid,
                view,
                &format!("the process generation could not be pinned: {error}"),
                noise,
                Vec::new(),
            );
            member.work_disposition = derive_member_work_disposition(
                budget_before.0,
                false,
                budget.stopped_reason(),
                full_allowance,
            );
            let consumption_after = budget.consumption_snapshot();
            member.own_work = consumption_after
                .work_units
                .saturating_sub(consumption_before.work_units);
            return member;
        }
    };
    let mut reader = ProcessViewImageReader::new(&view_handle);
    let mut member = scan_member_application_with(&mut reader, |reader| {
        scan_pinned_member_identity(
            reader.view(),
            hints,
            hooks,
            budget,
            noise,
            started_ns,
            budget_before,
            custody,
            &mut *table,
            one_shot,
        )
    });
    member.work_disposition = derive_member_work_disposition(
        budget_before.0,
        true,
        budget.stopped_reason(),
        full_allowance,
    );
    let consumption_after = budget.consumption_snapshot();
    member.own_work = consumption_after
        .work_units
        .saturating_sub(consumption_before.work_units);
    member
}

/// The existing physical scan/absence authority remains independent of naming.
#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn scan_pinned_member(
    view_handle: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    started_ns: Option<u64>,
    budget_before: (Option<&'static str>, (u64, u64)),
    table: &mut HandleTable,
    one_shot: bool,
) -> MemberResult {
    scan_pinned_member_identity(
        view_handle,
        hints,
        hooks,
        budget,
        noise,
        started_ns,
        budget_before,
        None,
        table,
        one_shot,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn scan_pinned_member_identity(
    view_handle: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    started_ns: Option<u64>,
    budget_before: (Option<&'static str>, (u64, u64)),
    mut custody: Option<&mut ExaminedCustody>,
    table: &mut HandleTable,
    one_shot: bool,
) -> MemberResult {
    let scan = custody.as_mut().map(|held| held.begin_scan());
    let result = scan_pinned_member_inner(
        view_handle,
        hints,
        hooks,
        budget,
        noise,
        started_ns,
        budget_before,
        custody.as_deref_mut().zip(scan),
        table,
        one_shot,
    );
    if (!result.mapping_scan_completed
        || !result.status.inventoried()
        || result.complete_scan.is_none())
        && let Some((custody, scan)) = custody.zip(scan)
    {
        custody.discard_scan(scan);
    }
    result
}

/// The member-pin filing reason for this lane: one-shot runs never
/// retry, so their stops name the terminal wait instead of a next tick.
pub(in crate::inspect_system) fn member_pin_reason(one_shot: bool) -> DeferredReason {
    if one_shot {
        DeferredReason::Inspect
    } else {
        DeferredReason::Live
    }
}

/// The count-manifest filing reason for this lane: one-shot runs never
/// retry, so their stops name the terminal wait instead of a next pass.
pub(in crate::inspect_system) fn count_manifest_reason(one_shot: bool) -> DeferredReason {
    if one_shot {
        DeferredReason::CountManifestOneShot
    } else {
        DeferredReason::CountManifest
    }
}

/// Drop a member's raw pass-budget stops while it holds unfinished
/// decode cursors (pinning and post-scan phases republish the sticky
/// stop against a spent budget): the scan's in-progress gap names the
/// continuation. Members without unfinished cursors keep every gap
/// verbatim, so a stall stays loud. Stops match through the one
/// provenance owner ([`scan_stop_kind`], bound to this member's pid) the
/// scanner filter uses: the bare, scan-refusal and pin-time mount-table
/// shapes drop, while a diagnosis whose module path contains the stop
/// sentence keeps its row, command and attribution.
pub(crate) fn retain_member_gaps_while_unfinished(
    gaps: &mut Vec<PidGap>,
    budget: &CaptureWorkBudget,
    pid: u32,
    start_time: Option<u64>,
) {
    if budget.view_scan_progress(pid, start_time).is_some() {
        gaps.retain(|gap| scan_stop_kind(&gap.reason, Some(pid)).is_none());
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn scan_pinned_member_inner(
    view_handle: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    started_ns: Option<u64>,
    budget_before: (Option<&'static str>, (u64, u64)),
    custody: Option<(&mut ExaminedCustody, u64)>,
    table: &mut HandleTable,
    one_shot: bool,
) -> MemberResult {
    // Before the scan: what comes during it is not known to be scanned.
    let libraries = Libraries::now(view_handle.pid());
    let pid = view_handle.pid();
    let view = view_handle.id();
    let mut gaps = Vec::new();
    // The generation this member's mappings belong to: the pin's start
    // time and the exe identity, read while the pin holds. The
    // coordinator joins both against the caller incarnation it admits.
    let generation = MemberGeneration {
        start_time: view_handle.start_time(),
        exe: read_exe_identity(pid),
    };
    // One generation from the first check to the last pin read, mirroring
    // pid-inspect: a member that changes mid-scan is re-read as whatever
    // it is now (usually gone), never half of each generation.
    let life = view_handle.life();
    if !matches!(life, Life::Runs) {
        return member_not_scanned(
            pid,
            view,
            &crate::process::not_same_words(&life, "before inspect"),
            noise,
            gaps,
        );
    }
    let request = ScanRequest { pid, hints, hooks };
    let scanned = match custody {
        Some((custody, scan)) => crate::discovery::scan::scan_process_view_held(
            &request,
            view_handle,
            budget,
            custody,
            scan,
        ),
        None => scan_process_view_examined(&request, view_handle, budget),
    };
    let (outcome, examined, hints_examined, _) = match scanned {
        Ok(scanned) => scanned,
        Err(error) => {
            return member_not_scanned(
                pid,
                view,
                &format!("the process could not be scanned: {error}"),
                noise,
                gaps,
            );
        }
    };
    let life = view_handle.life();
    if !matches!(life, Life::Runs) {
        return member_not_scanned(
            pid,
            view,
            &crate::process::not_same_words(&life, "while inspect was scanning it"),
            noise,
            gaps,
        );
    }
    // The run's table bounds this member's pins like every other
    // member's: a full table stops the pin with the shared
    // budget-stop gap, which files below as this member's named gap.
    // One-shot runs file the one-shot reason: they never retry, so
    // the stop names the terminal wait instead of a next tick.
    let (pins, pin_skips) = match pin_scanned_view_objects_with_table(
        view_handle,
        outcome.modules(),
        budget,
        None,
        table.filer(),
        member_pin_reason(one_shot),
    ) {
        Ok(pinned) => pinned,
        Err(error) => {
            return member_not_scanned(
                pid,
                view,
                &format!("the process objects could not be pinned: {error}"),
                noise,
                gaps,
            );
        }
    };
    let life = view_handle.life();
    if !matches!(life, Life::Runs) {
        return member_not_scanned(
            pid,
            view,
            &crate::process::not_same_words(&life, "while inspect was opening its libraries"),
            noise,
            gaps,
        );
    }
    let generation_current = generation.start_time.is_some()
        && generation.exe.is_some()
        && generation.exe == read_exe_identity(pid)
        && generation.start_time == view_handle.start_time()
        && view_handle.still_the_same();
    let finished_ns = monotonic_ns();
    let complete_scan = if generation_current
        && retirement_scan_allows_absence(
            hints,
            &outcome,
            &pin_skips,
            budget_before,
            (budget.stopped_reason(), budget.refusal_counts()),
        ) {
        started_ns
            .zip(finished_ns)
            .filter(|(pre, post)| *pre > 0 && post > pre)
            .map(|(started_ns, finished_ns)| CompleteMemberScan {
                generation: generation.clone(),
                started_ns,
                finished_ns,
            })
    } else {
        None
    };
    let scan_ms = match &outcome {
        ScanOutcome::Scanned { scan_ms, .. } => *scan_ms,
        ScanOutcome::Unavailable { .. } => 0,
    };
    for skip in outcome.skipped() {
        gaps.push(PidGap::member(pid, skip.clone()));
    }
    for skip in pin_skips {
        gaps.push(PidGap::member(pid, skip));
    }
    // Resume member state: while this member holds unfinished cursors,
    // drop its raw pass-budget stops (pinning and post-scan phases
    // republish the sticky stop against a spent budget): the scan's
    // in-progress gap names the continuation. Members without unfinished
    // cursors keep every gap verbatim, so a stall stays loud.
    retain_member_gaps_while_unfinished(&mut gaps, budget, pid, generation.start_time);
    let mapping_scan_completed = outcome.mapping_scan_completed();
    let (modules, status) = match outcome {
        ScanOutcome::Scanned { modules, .. } => (modules, MemberStatus::Scanned),
        ScanOutcome::Unavailable {
            reason, modules, ..
        } => (modules, MemberStatus::MemoryUnavailable { reason }),
    };
    MemberResult {
        read_ns: started_ns,
        libraries,
        mapping_scan_completed,
        application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
        complete_scan,
        hints_examined,
        pid,
        view,
        status,
        work_disposition: MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        generation: Some(generation),
        modules,
        examined,
        pins,
        gaps,
        scan_ms,
    }
}

/// Strict private omission vocabulary. Display completeness has a separate contract.
pub(in crate::inspect_system) fn retirement_scan_allows_absence(
    hints: &[PathBuf],
    outcome: &ScanOutcome,
    pin_skips: &[Skipped],
    before: (Option<&'static str>, (u64, u64)),
    after: (Option<&'static str>, (u64, u64)),
) -> bool {
    hints.is_empty()
        && matches!(outcome, ScanOutcome::Scanned { .. })
        && pin_skips.is_empty()
        && before.0.is_none()
        && after.0.is_none()
        && before.1 == after.1
        && outcome.skipped().iter().all(|skip| {
            // With no hints the scan emits the unhinted no-table reason for
            // the skipped path, action suffix included; anything else is a
            // real gap, never an allowed absence.
            skip.reason == crate::discovery::scan::no_table_found_reason(&skip.subject, false)
        })
}

/// A member no scan inventoried: provably-gone is the silent `exited`
/// status, anything else is `unreadable` with the shared deduped gap
/// record plus the per-pid detail in the process table.
pub(in crate::inspect_system) fn member_not_scanned(
    pid: u32,
    view: ProcessViewId,
    detail: &str,
    noise: &mut DiscoveryNoiseAggregator,
    mut gaps: Vec<PidGap>,
) -> MemberResult {
    // A zombie is an exited generation: silent like a reaped exit
    // instead of an unreadable-member gap.
    let gone = crate::process::runs_no_more(pid);
    let status = match unreadable_member_skip(pid, gone, detail, noise) {
        Some(skip) => {
            gaps.push(PidGap::generic_member(pid, skip));
            MemberStatus::Unreadable {
                reason: detail.to_string(),
            }
        }
        None => MemberStatus::Exited,
    };
    MemberResult {
        read_ns: None,
        libraries: None,
        mapping_scan_completed: false,
        application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
        complete_scan: None,
        hints_examined: false,
        pid,
        view,
        status,
        work_disposition: MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        generation: None,
        modules: Vec::new(),
        examined: Vec::new(),
        pins: PinnedObjects::empty(),
        gaps,
        scan_ms: 0,
    }
}
