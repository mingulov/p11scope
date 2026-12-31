//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system/inventory_cgroup.rs

use super::*;
use crate::discovery::overlay_witness::KernelSweepWitness;
use crate::discovery::sweep_attribution::WitnessedProbe;

pub(crate) fn collect(
    request: CgroupCollectRequest,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    policy: AdmissionPolicy,
) -> CgroupCollection {
    collect_with(request, hints, hooks, policy, &mut |_| {})
}
pub(crate) fn collect_with(
    mut request: CgroupCollectRequest,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    policy: AdmissionPolicy,
    checkpoint: &mut dyn FnMut(CollectionStage),
) -> CgroupCollection {
    let started = monotonic_ns();
    let observer = request.observer.as_ref().map(|observer| observer.launch());
    let work = SharedCollectionWork::new(request.limits.clone(), request.control);
    work.budget.lock().unwrap().set_progress(request.progress);
    // One that has left since the last pass is not a failure of this one.
    let mut held = request.round.parts.held();
    let sample = work.sample(&request.root, &held);
    held.retain(|pid, _| sample.answer(*pid) == MembershipOutcome::Present);
    let quota = CandidateQuota {
        candidates: PROCESS_PIN_LIMIT - held.len(),
        work_units: request.limits.work_units.min(1 << 16),
    };
    let traversal_started = work.charge(1);
    let mut candidates = if traversal_started {
        next_candidates(
            &request.root,
            &mut request.state,
            &mut work.budget.lock().unwrap(),
            &work.control,
            quota,
        )
    } else {
        CandidateBatch {
            candidates: BTreeMap::new(),
            outcome: work.stopped().unwrap(),
            removed: 0,
            work: Default::default(),
        }
    };
    let cut = CollectionOutcome::Incomplete(CgroupIncomplete::DiscoverySlice);
    let slice_full = candidates.candidates.len() >= quota.candidates && candidates.outcome == cut;
    let whole_scope = candidates.outcome == CollectionOutcome::Complete;
    let resumed_to_end =
        candidates.outcome == CollectionOutcome::Incomplete(CgroupIncomplete::Continuation);
    let part = candidates.outcome == cut || resumed_to_end;
    if part {
        for (pid, locator) in held {
            candidates.candidates.entry(pid).or_insert(locator);
        }
    }
    let mut outcome = if part {
        ScopedCollectionOutcome::Complete
    } else {
        candidates.outcome.into()
    };
    checkpoint(CollectionStage::Traversed);
    if traversal_started && let Some(observer) = &observer {
        observer.traversed(&work.control);
    }
    // Pin preparation uses the same scan/window and collection allowance as
    // later reads; a cold constructor must not renew metadata work per PID.
    let mut budget = request.scan_budget;
    budget.set_collection_work(work.hook());
    let scan_window = if matches!(
        budget.policy(),
        crate::discovery::scan::DiscoveryPolicy::Inventory(_)
    ) {
        let token = budget
            .begin_window(crate::discovery::scan::WindowId::new(1), u64::MAX)
            .expect("collector owns a fresh Inventory budget");
        let scan = budget
            .checkpoint(token.clone())
            .expect("fresh collection window has no scan");
        Some((token, scan))
    } else {
        None
    };
    let mut pinned = BTreeMap::new();
    let mut requests = BTreeMap::new();
    let mut left = left::Left::of(request.execs);
    left.groups(candidates.removed);
    for (index, (pid, locator)) in candidates.candidates.into_iter().enumerate() {
        if !work.charge(7) {
            break;
        }
        // Without a clock every exec counts as a later one.
        let pinned_ns = monotonic_ns().unwrap_or(0);
        #[allow(clippy::disallowed_methods)] // An inspection holds no view table.
        match ProcessView::open_with_budget(ProcessViewId::at_index(index as u32), pid, &mut budget)
        {
            Ok(view) => {
                let generation = MemberGeneration {
                    start_time: view.start_time(),
                    exe: read_exe_identity(pid),
                };
                let member = MemberTransaction {
                    original: Arc::new(view),
                    generation,
                    places: left::program_places(pid),
                    pinned_ns,
                };
                if member.generation.start_time.is_some()
                    && member.generation.exe.is_some()
                    && member.original.still_the_same()
                {
                    requests.insert(pid, locator);
                    pinned.insert(pid, member);
                } else if !left.is_out(&member) && outcome == ScopedCollectionOutcome::Complete {
                    outcome = ScopedCollectionOutcome::Incomplete(
                        ScopedCollectionGap::ProcessUnavailable,
                    );
                }
            }
            Err(_) => {
                if !left.is_out_unpinned(pid) && outcome == ScopedCollectionOutcome::Complete {
                    outcome = ScopedCollectionOutcome::Incomplete(
                        ScopedCollectionGap::ProcessUnavailable,
                    );
                }
            }
        }
    }
    checkpoint(CollectionStage::Begin);
    let begin = work.sample(&request.root, &requests);
    pinned.retain(|_, member| match left.listed(&begin, member) {
        Ok(here) => here,
        Err(unknown) => {
            if outcome == ScopedCollectionOutcome::Complete {
                outcome = unknown;
            }
            false
        }
    });
    requests.retain(|pid, _| pinned.contains_key(pid));
    if !work.charge(pinned.len().saturating_mul(6).saturating_add(1)) {
        pinned.clear();
        requests.clear();
    }
    let pids: Vec<_> = pinned.keys().copied().collect();
    let (cap, clamped) = cgroup_deep_scan_cap(request.max_scan_pids, slice_full);
    let cap_hit = charged_census_over_cap(
        &pids,
        cap,
        &mut |pid| crate::discovery::engine::pid_is_user_process(Path::new("/proc"), pid),
        &mut || work.charge(1),
    ) || pids.iter().any(|pid| request.round.too_large.contains(pid));
    let mut timings = StageTimings::new();
    let mut sweep = Vec::new();
    let mut sweep_unavailable = BTreeSet::new();
    let mut unread = BTreeSet::new();
    let mut moving = BTreeMap::new();
    let mut selected = pids.clone();
    if cap_hit {
        checkpoint(CollectionStage::Sweep);
        let too_large = &request.round.too_large;
        let turned = &request.round.tiers.turned;
        // Whoever waits for its turn is read first.
        let mut order = pids.clone();
        order.sort_by_key(|pid| (too_large.contains(pid), turned.contains(pid)));
        let share = work.limit / MAPS_SHARE;
        let limits = MapsReadLimits {
            max_bytes: MapsReadLimits::LIVE.max_bytes.min(share as u64 * 32),
            ..MapsReadLimits::LIVE
        };
        let before = work.used();
        for &pid in &order {
            if work.used() - before >= share || !work.charge(2) {
                unread.insert(pid);
                continue;
            }
            let (mut swept, unavailable, skip) = sweep_process_maps_with(
                &[pid],
                &mut budget,
                1,
                limits,
                &crate::discovery::retained_member::open_maps,
                &monotonic_ns,
            )
            .into_selection_with_unavailable();
            sweep_unavailable.extend(unavailable);
            // Every program maps something: this was read through a main
            // thread that has ended.
            if swept.iter().any(|(_, maps)| maps.is_empty()) {
                sweep_unavailable.insert(pid);
            }
            sweep.append(&mut swept);
            if skip.is_some()
                && outcome == ScopedCollectionOutcome::Complete
                && !left.is_out(&pinned[&pid])
            {
                outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
            }
        }
        let waits = |pid: &&u32| !turned.contains(*pid);
        let alone = (pids.iter().filter(waits))
            .all(|pid| too_large.contains(pid))
            .then(|| pids.iter().find(waits))
            .flatten();
        let (large, mut others): (Vec<_>, Vec<_>) =
            (sweep.into_iter()).partition(|(pid, _)| too_large.contains(pid));
        selected = capped_member_selection(
            &others,
            hints,
            &sweep_unavailable,
            cap,
            &mut budget,
            &request.round.tiers,
            &mut |pid| scopekit_procfs::stat::read_stat_path(format!("/proc/{pid}/stat")),
            &mut || work.charge(1),
        );
        if let Some(pid) = alone {
            selected = vec![*pid];
        }
        others.extend(large);
        others.sort_unstable_by_key(|(pid, _)| *pid);
        sweep = others;
    }
    // Oldest-unfinished-first: members holding unfinished decode
    // cursors scan before new members (stable otherwise), so a busy
    // pass cannot starve them. Without unfinished cursors a no-op.
    budget.order_pids_for_resume(&mut selected);
    let mut noise = DiscoveryNoiseAggregator::default();
    // The cgroup run owns its table across members, like the
    // system/pid runs own theirs.
    let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
    // Hold the count manifests' rows before the member scans below
    // can take them: without the reservation a full table would
    // starve the Trusted manifest pins.
    reserve_count_manifest_rows(&mut handles, &request.count_manifests, &budget);
    let mut members = Vec::new();
    for pid in &selected {
        checkpoint(CollectionStage::DeepScan);
        if !work.charge(6) {
            break;
        }
        let original = &pinned[pid];
        let before = (budget.stopped_reason(), budget.refusal_counts());
        let started = monotonic_ns();
        let mut reader = ProcessViewImageReader::new(&original.original);
        let member = scan_member_application_with(&mut reader, |reader| {
            scan_pinned_member(
                reader.view(),
                hints,
                hooks,
                &mut budget,
                &mut noise,
                started,
                before,
                &mut handles,
                false,
            )
        });
        #[cfg(test)]
        let member = if request
            .scripted_member_gaps_only
            .is_none_or(|only| only == *pid)
        {
            with_scripted_gaps(member, &request.scripted_member_gaps)
        } else {
            member
        };
        // The pass has not looked at it: it keeps what it had, and a later
        // pass scans it again.
        if let Some(library) = still_loading(&member, original)
            && !left.is_out(original)
        {
            unread.insert(*pid);
            moving.insert(*pid, library.to_owned());
            continue;
        }
        members.push(member);
    }
    selected.retain(|pid| !unread.contains(pid));
    sweep.retain(|(pid, _)| !unread.contains(pid));
    noise.report();
    // For what the pass remembers of each map ([`maps_seen`]).
    work.charge(sweep.iter().map(|(_, maps)| maps.len()).sum());
    let generations = pinned
        .iter()
        .filter_map(|(pid, member)| Some((*pid, member.generation.start_time?)))
        .collect();
    let mut collection = Collection {
        enumerated: pids.clone(),
        selected,
        cap,
        cap_hit,
        members,
        scope_gaps: Vec::new(),
        proc_list_failed: false,
        sweep,
        sweep_unavailable,
        budget,
        digests: Default::default(),
        generations,
        unchanged: Default::default(),
        stopped: false,
    };
    let mut bound = if work.charge(
        collection
            .members
            .iter()
            .map(|member| member.modules.len().saturating_add(member.examined.len()))
            .sum::<usize>()
            .saturating_add(1),
    ) {
        bind_collection(&mut collection)
    } else {
        empty_bound()
    };
    checkpoint(CollectionStage::Confirm);
    // Cgroup work stays serial: shard shadows do not spend this transaction's
    // allowance at the real read boundary. Each confirmation uses its hook.
    let attributed = if work.charge(1) {
        // The pass's share of questions to the kernel is in its budget.
        let mut witness = KernelSweepWitness::with_budget(u32::MAX);
        let keys = bound.aggregate.sweep_match_keys();
        let files_of = |key| {
            let object = keys.get(&key).copied();
            let below = object.and_then(|object| bound.aggregate.file_below(object));
            [object, below].map(|object| bound.aggregate.overlay_file(object?))
        };
        attribute_sweep(
            &mut collection,
            &bound,
            &mut WitnessedProbe {
                inner: &mut OsMemberProbe { pool: None },
                witness: &mut witness,
                files_of: &files_of,
            },
            &ControlledObjectChecks {
                checks: &bound.aggregate,
                work: &work,
            },
        )
    } else {
        None
    };
    prepare_count_manifests(
        &mut collection,
        &mut bound,
        &request.count_manifests,
        request.prearm_prior.0,
        request.prearm_prior.1,
        &mut handles,
        false,
    );
    if collection.budget.stopped_reason().is_some() && outcome == ScopedCollectionOutcome::Complete
    {
        outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
    }
    if let Some((token, scan)) = scan_window {
        collection
            .budget
            .finish_scan(scan)
            .expect("collector finishes its own scan");
        collection
            .budget
            .finish_window(token)
            .expect("collector finishes its own window");
    }
    checkpoint(CollectionStage::Prepared);
    // Materialization after a stop is limited to already bounded custody and
    // cleanup. The final membership sample and authorization run at commit.
    timings.span(StageKind::Scan, "cgroup_collect", started, monotonic_ns());
    let mut eligible = BTreeSet::new();
    for member in &collection.members {
        if !work.charge(member.gaps.len().saturating_add(3)) {
            break;
        }
        let original = &pinned[&member.pid];
        let cut = !matches!(member.status, MemberStatus::Scanned)
            || (member.gaps.iter()).any(|gap| member_gap_truncates_transaction(&gap.reason));
        let same = member.status.attributable()
            && member.generation.as_ref() == Some(&original.generation);
        if (cut || !same) && left.is_out(original) {
            continue;
        }
        if cut && outcome == ScopedCollectionOutcome::Complete {
            outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
        }
        if same {
            eligible.insert(member.pid);
        } else if outcome == ScopedCollectionOutcome::Complete {
            outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
        }
    }
    if let Some(attributed) = &attributed {
        let unread =
            (collection.sweep_unavailable.iter()).filter(|pid| !collection.selected.contains(pid));
        let mut lost = unread.chain(
            (attributed.attribution.member_losses.iter())
                .filter(|(_, (loss, _))| loss.fails_the_pass())
                .map(|(pid, _)| pid),
        );
        if outcome == ScopedCollectionOutcome::Complete
            && (lost.any(|pid| !left.is_out(&pinned[pid]))
                || !attributed.changed.is_empty()
                || !attributed.refused.is_empty())
        {
            outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
        }
        for member in &attributed.attribution.members {
            if !work.charge(3) {
                break;
            }
            if pinned.get(&member.pid).is_some_and(|original| {
                original.generation.start_time == Some(member.start_time)
                    && original.generation.exe.as_ref() == Some(&member.exe)
            }) {
                eligible.insert(member.pid);
            }
        }
    }
    // Last, so that whatever failed above is what the pass is named by.
    if outcome == ScopedCollectionOutcome::Complete && part {
        outcome = ScopedCollectionOutcome::Incomplete(if clamped {
            ScopedCollectionGap::DeepScanLimit
        } else {
            ScopedCollectionGap::PartOfScope
        });
    }
    if outcome == ScopedCollectionOutcome::Complete
        && (!unread.is_empty()
            || (attributed.as_ref())
                .is_some_and(|attributed| !attributed.attribution.unexamined.is_empty()))
    {
        outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::NotAllLookedAt);
    }
    if outcome == ScopedCollectionOutcome::Complete && !left.is_empty() {
        outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::MembersLeft);
    }
    progress!("p11scope: collector {}", handles.diagnostic_line());
    #[expect(
        clippy::disallowed_fields,
        reason = "the numbers only choose who is scanned first"
    )]
    let libraries = (collection.members.iter())
        .flat_map(|member| {
            let decoded = member
                .modules
                .iter()
                .filter(|module| !module.tables.is_empty());
            decoded.map(|module| (module.key, member.pid))
        })
        .collect();
    CgroupCollection {
        turn: parts::Turn {
            part,
            round_ends: whole_scope || resumed_to_end,
            known: request.round.parts,
            listed: requests.clone(),
            scanned: collection.selected.iter().copied().collect(),
            libraries,
            ..Default::default()
        },
        root: request.root,
        state: request.state,
        originals: pinned,
        locators: requests,
        collection: Some(collection),
        bound: Some(bound),
        attributed,
        policy,
        admission_scope: collector_admission_scope(hints, false),
        work,
        outcome,
        end: None,
        ready: BTreeSet::new(),
        left,
        eligible,
        looked_earlier: request.round.looked,
        unread,
        moving,
        whole_scope,
        timings,
        observer,
    }
}

/// Whether more than `cap` of `pids` are user processes, with each
/// stat read charged one credit first (`is_user` reads one member's
/// stat). Under the cap on the raw count it reads nothing; it stops
/// reading as soon as the verdict is known (more than `cap` users seen).
/// When the shared work refuses a credit mid-census it reads no further
/// stat and answers over-cap, the bounded capped path (the refusal
/// latched on the shared work keeps the transaction incomplete).
pub(crate) fn charged_census_over_cap(
    pids: &[u32],
    cap: usize,
    is_user: &mut dyn FnMut(u32) -> bool,
    charge: &mut dyn FnMut() -> bool,
) -> bool {
    if pids.len() <= cap {
        return false;
    }
    let mut users = 0usize;
    for &pid in pids {
        if users > cap {
            return true;
        }
        if !charge() {
            return true;
        }
        if is_user(pid) {
            users += 1;
        }
    }
    users > cap
}

/// The capped member selection, ordered by what earlier passes scanned
/// (`tiers`, from the pass cursor, as `--system` does): kernel threads (empty available maps
/// plus `PF_KTHREAD`) excluded, the rest by provider rarity, then the
/// capped reservation for unfinished members the rarity selection left
/// out (eligible = swept, available, non-kernel-thread, like the
/// selection itself), so a capped pass cannot starve resumed work
/// behind selection order. `read_stat` reads one member's stat;
/// `charge` takes one credit of the transaction's shared work.
#[allow(clippy::too_many_arguments)]
pub(crate) fn capped_member_selection(
    sweep: &crate::discovery::engine::SweepSnapshots,
    named: &[PathBuf],
    unavailable: &BTreeSet<u32>,
    cap: usize,
    budget: &mut CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    read_stat: &mut dyn FnMut(u32) -> std::io::Result<String>,
    charge: &mut dyn FnMut() -> bool,
) -> Vec<u32> {
    // One classification, shared by selection and reservation: each
    // stat read takes one credit first; once the shared work refuses,
    // no further stat is read and the unread candidates stay eligible
    // (fail-closed, like an unreadable stat). The refusal latched on the
    // shared work keeps the transaction incomplete.
    let mut spent = false;
    let excluded =
        crate::discovery::engine::kernel_thread_exclusions_with(sweep, unavailable, &mut |pid| {
            if spent || !charge() {
                spent = true;
                return Err(std::io::Error::other("collection work spent"));
            }
            read_stat(pid)
        });
    let mut selected = crate::discovery::engine::select_excluding_given(
        sweep, named, &excluded, cap, budget, tiers,
    );
    let eligible: BTreeSet<u32> = sweep
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| !excluded.contains(pid) && !unavailable.contains(pid))
        .collect();
    budget.reserve_unfinished_selection(&mut selected, &eligible, cap);
    selected
}
