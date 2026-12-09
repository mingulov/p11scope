//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) fn discover_plan(
    a: &CaptureArgs,
    scope: &Scope,
    mut named_view: Option<ProcessView>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Engine> {
    let mut discovered = Engine::empty();
    // Metrics has no exit tally: its startup scans hold no exit-rescan
    // record either (the v0.7.2 `gone` rule, as `disable_exit_taps`).
    if a.metrics {
        discovered.budget.exit_rescans_mut().switch_off();
    }
    discovered.broad_admit = broad_admit_from_env();
    discovered.counter_hint = a.metrics && a.counter_mode.is_none();
    discovered.scope = scope.clone();
    discovered.hooks = a.hooks.clone();
    discovered.module_hints = a.modules.clone();
    discovered.budget.set_excludes(a.exclude_modules.clone());
    discovered
        .budget
        .set_forwarding(a.forwarding_modules.clone());
    discovered
        .budget
        .set_getter_objects(getter_manifest_objects(&a.manifests));
    // P-C phase 2 (§6.2): start the pre-arm witness BEFORE the scope-start
    // stamp, so its hooks precede every observation. No pre-arm modules
    // or an unavailable startup leaves no witness: today's output.
    let mut prearm_witness_live = if a.prearm_modules.is_empty() {
        None
    } else {
        match crate::attach::prearm_witness::start(
            &a.prearm_modules,
            scope,
            matches!(
                crate::pidns::observer(),
                crate::pidns::ObserverPidNs::Initial
            ),
            &mut discovered.budget,
        ) {
            Ok(witness) => Some(witness),
            Err(reason) => {
                eprintln!("p11scope: pre-arm witness unavailable: {}", reason.class());
                None
            }
        }
    };
    // The capture's scope start, before any observation: the outer bound of
    // every unobserved window. (The `run` path overrides with its pre-spawn
    // instant once it knows it.)
    discovered
        .prearm
        .set_scope_start_ns(crate::attach::monotonic_ns());
    // The witness records the stamp it precedes (condition 3).
    if let Some(witness) = prearm_witness_live.as_mut() {
        witness.scope_start_ns = discovered.prearm.scope_start_ns();
    }
    discovered.prearm_witness_live = prearm_witness_live;
    discovered.max_scan_pids = a
        .max_scan_pids
        .filter(|cap| *cap > 0)
        .unwrap_or(MAX_SCAN_PIDS);
    let (pids, unlisted) = scope_pids(scope);
    attribution::note_all(&unlisted);
    discovered.base_counters.object_skips.extend(unlisted);
    // A confined observer reads almost nothing past here: sample once, warn
    // once, and record the named gap first so the capture-startup line names
    // the confinement instead of only the sweep that followed it.
    // Unconfined hosts skip the sampling; a named pid never fills a sample.
    if let Some(block) = crate::process_access::detect(&pids) {
        crate::process_access::warn_once(&block);
        let skipped = Skipped {
            subject: crate::process_access::CHECK_NAME.into(),
            reason: crate::process_access::gap_reason(&block, None),
        };
        attribution::note(&skipped);
        discovered.base_counters.object_skips.push(skipped);
    }
    // The first tick's newcomer baseline: everything enumerated here was
    // observed at discovery, so only truly later arrivals read as newcomers.
    discovered
        .scheduler
        .note_enumeration(&pids.iter().copied().collect());
    // Prove the enumerated kernel threads up front: without this, an exit
    // before the first live-tick walk gaps as unproved although the capture
    // listed the thread from the start.
    discovered.seed_initial_kernel_threads(&pids);
    // The pid the operator named is the capture; a cgroup's processes are many,
    // however few happen to be in it right now.
    let named = matches!(scope, Scope::Pid(_));
    let max_scan_pids = discovered.max_scan_pids;
    // The cap counts user processes only: kernel threads can never call a
    // provider, so counting them toward the cap collapses selection on a
    // busy host. The newcomer baseline above keeps the full set, so live
    // ticks do not re-churn threads as newcomers; everything from here
    // (comparison, sweep, selection, record, views) is user-only. A named
    // --pid is never filtered.
    let pids = if named {
        pids
    } else {
        user_process_pids(&pids, Path::new("/proc"))
    };
    // Two-phase scan: phase 1 sweeps every in-scope pid's maps, phase 2
    // deep-scans the selected candidates only. Under the cap selection
    // orders by the pass cursor (never-attempted first, then cut-short
    // retries), so the sweep (and its budget charge) is skipped there.
    // Over the cap the sweep is kept for the counted gap below: user
    // processes only (kernel threads excluded), with same-shape sharing
    // counted from the retained views after the scans.
    let tiers = discovered
        .budget
        .pass_owner_ref()
        .cursor()
        .tiers_for_selection(|pid| crate::process::process_start_time(pid).ok());
    let (selected, over_cap_sweep): (Vec<u32>, Option<(SweepSnapshots, BTreeSet<u32>)>) =
        if pids.len() > max_scan_pids {
            let sweep_start = crate::attach::monotonic_ns();
            let (sweep, sweep_unavailable, unavailable) =
                sweep_process_maps(&pids, &mut discovered.budget).into_selection_with_unavailable();
            discovered.stage_timings.span(
                crate::timing::StageKind::Scan,
                "sweep_process_maps",
                sweep_start,
                crate::attach::monotonic_ns(),
            );
            if let Some(skipped) = unavailable {
                attribution::note(&skipped);
                discovered.base_counters.object_skips.push(skipped);
            }
            let select_start = crate::attach::monotonic_ns();
            let selected = select_excluding_kernel_threads(
                &sweep,
                &sweep_unavailable,
                Path::new("/proc"),
                max_scan_pids,
                &mut discovered.budget,
                &tiers,
            );
            discovered.stage_timings.span(
                crate::timing::StageKind::Scan,
                "select_deep_scan_candidates",
                select_start,
                crate::attach::monotonic_ns(),
            );
            // Recomputed for counts only (no double budget note): the
            // selection above already counted these on the budget.
            let excluded = kernel_thread_exclusions(&sweep, &sweep_unavailable, Path::new("/proc"));
            let context = Some((sweep, excluded));
            (selected, context)
        } else {
            discovered.budget.charge(tiers.identity_checks);
            (tiers.order_under_cap(&pids), None)
        };
    if let Some((sweep, excluded)) = &over_cap_sweep {
        // User processes only: kernel threads never consume slots and
        // never call providers, so a kthread-only overage (total past
        // the cap, eligible within it) files no gap — every user
        // process was selected.
        let eligible = sweep.len().saturating_sub(excluded.len());
        if eligible > max_scan_pids {
            // Published, not just noted: a provider mapped only by a process past the
            // cap is undiscovered, unprobed, and has nothing else to show for it.
            // Formed after selection so the counts describe the actual set.
            let skipped = Skipped {
                subject: scope_label(scope),
                reason: scan_cap_reason(eligible, selected.len(), max_scan_pids, false),
            };
            attribution::note(&skipped);
            discovered.base_counters.object_skips.push(skipped);
        }
    }
    // View-collapse fix1c, hardened by fix4: credited shapes of
    // complete retained scans, for the counted gap below. Only the
    // over-cap path fills this; under the cap it stays empty and
    // unused.
    let mut examined_shapes: BTreeSet<BTreeSet<ObjectKey>> = BTreeSet::new();
    // FD reserve (scan-1k guard), sampled once for the whole pass: one
    // pidfd plus the retained scan pins per view cross a small soft limit
    // fast; when fewer than the reserve remains, the rest wait for the
    // next tick instead of dying on EMFILE. The reconciliation sweep
    // admits never-scanned pids first, so a deferred pid is still
    // reached. Fail open: an unreadable snapshot proceeds and reports
    // once under its fixed name, never defers.
    let mut reserve_tick = crate::fd_budget::FdReserveTick::sample();
    if reserve_tick.is_none() && crate::fd_budget::note_unreadable_reported() {
        let skipped = Skipped {
            subject: crate::fd_budget::UNREADABLE_SUBJECT.into(),
            reason: crate::fd_budget::UNREADABLE_REASON.into(),
        };
        attribution::note(&skipped);
        discovered.base_counters.object_skips.push(skipped);
    }
    // Trusted reservation: before the scan loop, count every trusted
    // object (manifests parsed without views, pre-arm paths counted —
    // no opens) and hold that many rows aside, so scans admit into
    // `cap - R` and trusted pinning in today's position fits up to the
    // cap. Released after the C1/C2 loop below.
    let trusted_reserved = count_trusted_reservation_rows(&a.manifests, &a.prearm_modules)
        .min(discovered.handle_table.cap());
    discovered.handle_table.reserve_rows(trusted_reserved);
    // Library-handle cap, read live from the capture-owned table: at
    // most 1000 distinct library files held at once. One prune per pass
    // keeps the O(1) `len()` pre-check below honest; the in-loop
    // `acquire()` is exact, so a stale count only ever defers a pass
    // that the next pass admits.
    let library_cap = discovered.library_handle_cap();
    discovered.handle_table.prune(usize::MAX);
    // One shared teardown-deferral budget for this pass: at most 1 s of
    // teardown waiting in total, however many processes tear down at once.
    discovered.teardown_deferral = TeardownDeferralBudget::new();
    let mut member_outcomes = Vec::new();
    for (index, pid) in selected.iter().enumerate() {
        // The pass counts its own opens against the snapshot (conservative
        // within the pass: drops are not subtracted; the fresh snapshot
        // bounds the drift every pass).
        if crate::fd_budget::reserve_defers(reserve_tick.as_ref()) {
            // Fix7: this pid and the unprocessed rest owe
            // a handles-first retry in the next round.
            for deferred_pid in &selected[index..] {
                discovered.note_handles_deferred(*deferred_pid);
            }
            let skipped = Skipped {
                subject: "process view".into(),
                reason: "capture file-descriptor reserve exhausted; remaining processes deferred to the next tick"
                    .into(),
            };
            attribution::note(&skipped);
            discovered.base_counters.object_skips.push(skipped);
            // Fix8 F3: a named capture's original generation pends for
            // a retry tick instead of terminating startup.
            retain_named_view_pending(&mut discovered, &mut named_view);
            break;
        }
        // Past the handle cap the rest wait for the next tick with their
        // counted named gap, never dropped; a later pass with freed
        // handles serves them instead of losing the work.
        if crate::fd_budget::library_handle_budget_exhausted(
            discovered.handle_table.len(),
            library_cap,
        ) {
            // Fix7: this pid and the unprocessed rest owe
            // a handles-first retry in the next round.
            for deferred_pid in &selected[index..] {
                discovered.note_handles_deferred(*deferred_pid);
            }
            let skipped = Skipped {
                subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(),
                reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into(),
            };
            attribution::note(&skipped);
            discovered.base_counters.object_skips.push(skipped);
            // Fix8 F3: a named capture's original generation pends for
            // a retry tick instead of terminating startup.
            retain_named_view_pending(&mut discovered, &mut named_view);
            break;
        }
        let opened = if named {
            named_view
                .take()
                .filter(|view| view.pid() == *pid)
                .ok_or_else(|| "named process view was not retained from scope resolution".into())
        } else {
            let id = match discovered.allocate_view_id() {
                Ok(id) => id,
                Err(_) => {
                    let skipped = Skipped {
                        subject: "process view".into(),
                        reason: format!(
                            "capture process-view capacity {max_scan_pids} was exhausted; remaining generations were not scanned"
                        ),
                    };
                    attribution::note(&skipped);
                    discovered.base_counters.object_skips.push(skipped);
                    break;
                }
            };
            // Allocated but never admitted: a member that ended before
            // discovery reached it fails open below, and its ID returns
            // to the pool instead of burning for the capture lifetime.
            ProcessView::open_with_budget(id, *pid, &mut discovered.budget)
                .inspect_err(|_| discovered.release_view_id(id))
        };
        let view = match opened {
            Ok(view) => view,
            Err(error) if named => {
                // Never-stop: a named pid that exits between scope
                // resolution and discovery gaps like a cgroup member and
                // reports an empty PARTIAL plan. A missing view for a live
                // pid stays a programmer error (fatal). A zombie named pid
                // stays fatal too (deferred): generation_gone is false for
                // zombies, only reaped exits take the gap path above.
                if process::generation_gone(*pid) {
                    if let Some(skipped) = unreadable_member_skip(
                        *pid,
                        true,
                        &format!("the named process exited before discovery: {error}"),
                        &mut discovered.base_counters.noise,
                    ) {
                        attribution::note(&skipped);
                        discovered.base_counters.object_skips.push(skipped);
                    }
                    continue;
                }
                return Err(anyhow!(error));
            }
            Err(error) => {
                // A zombie is an exited generation: silent like a reaped
                // exit instead of an unreadable-member skip.
                let gone = process::generation_dead(*pid);
                if let Some(skipped) = unreadable_member_skip(
                    *pid,
                    gone,
                    &format!("the process generation could not be pinned: {error}"),
                    &mut discovered.base_counters.noise,
                ) {
                    attribution::note(&skipped);
                    discovered.base_counters.object_skips.push(skipped);
                }
                continue;
            }
        };
        // The pass holds this view's pidfd from here (conservative: a
        // named-view reuse double-counts one fd against the snapshot; the
        // reserve slack absorbs it).
        if let Some(tick) = reserve_tick.as_mut() {
            tick.note_opened();
        }
        if discovered.retain_view_id(view.id()).is_err() {
            let skipped = Skipped {
                subject: "process view".into(),
                reason: format!(
                    "capture process-view capacity {max_scan_pids} was exhausted; remaining generations were not scanned"
                ),
            };
            attribution::note(&skipped);
            discovered.base_counters.object_skips.push(skipped);
            break;
        }
        let mut counters = DiscoveryCounters::default();
        let broad_admit = discovered.broad_admit;
        // View-collapse fix4: the shape proof comes from the scan
        // itself (its own initial maps plus its examined evidence),
        // never from a caller-side maps pre-read outside the scan's
        // validation bracket. Same scan work as `scan_process_view`;
        // only already-computed values are surfaced. The pin loop files
        // through the single `acquire()`, so one scan can no longer
        // retain past the cap; shares file no new row.
        let admits_before = discovered.handle_table.stats().admits;
        let stop_before = discovered.budget.stopped_reason();
        // The scan takes this mark on entry: a held view's empty decode
        // proves no absence (pre-relocation bytes under the freeze).
        discovered
            .budget
            .set_scan_view_held(discovered.member_stops.held.contains_key(&view.pid()));
        let scan_result = scan_and_pin_with_proof(
            &view,
            &a.modules,
            &a.hooks,
            &mut discovered.budget,
            &mut counters,
            broad_admit,
            &mut discovered.stage_timings,
            &mut discovered.teardown_deferral,
            cancel,
            |request, view, budget| {
                scan_process_view_examined(request, view, budget)
                    .map(|(outcome, examined, _, own_shape)| (outcome, examined, own_shape))
            },
            // Fix7 F1: the pass's reserve budgets the pin loop itself
            // and takes the scan's mount-table park debit.
            reserve_tick.as_mut(),
            Filing::Acquire(&mut discovered.handle_table, DeferredReason::Initial),
        );
        // 6.14 Option B: the scan observed this generation alive; learn
        // its executable path whether or not the scan completed.
        elf_needed::learn_view_exe(&mut discovered.extensive, &view);
        discovered.deep_scans = discovered.deep_scans.saturating_add(1);
        match scan_result {
            Ok((found, pins, complete, scan_examined, scan_shape)) => {
                // Fix6 A3: handle exhaustion waits, never
                // skips. A scan with waited pins defers whole — the view
                // drops, its ID returns to the pool, and the next tick
                // retries the scan — with this scan's evidence (including
                // the wait gaps) merged like a failed scan's. The fd
                // table just proved itself full, so the rest of the pass
                // waits behind the same break as the reserve path.
                // Fix8 F3: a named capture's view never drops here —
                // the original generation stays retained with its scan
                // pending (its ID too), so startup reaches a session
                // and the retry tick rescans the same generation.
                if scan_pins_waited(&counters.object_skips) {
                    // N1: a scan cut short by a capture-budget stop
                    // still owes the pass cursor its member outcome —
                    // the break below used to skip the record.
                    let task = (*pid, view.start_time());
                    if let Some(outcome) =
                        waited_member_outcome(stop_before, &counters.pin_wait_causes)
                    {
                        member_outcomes.push((task, outcome, 0));
                    }
                    if named {
                        let pid = view.pid();
                        discovered.views.push(view);
                        discovered.request_refresh(pid, crate::attach::monotonic_ns());
                    } else {
                        discovered.release_view_id(view.id());
                    }
                    // Fix7 F1: a scan that stopped BEFORE the reserve
                    // tripped files the reserve tail — nothing filled, the
                    // guard tripped first. Fix8 F2: a scan that stopped
                    // BEFORE the handle cap files the budget tail. Any
                    // real open-exhaustion wait keeps the
                    // fd-table-exhausted tail.
                    let reserve_stop = scan_pins_waited_only_for_reserve(&counters.object_skips);
                    let budget_stop = scan_pins_waited_only_for_budget(&counters.object_skips);
                    // Fix7: this pid's view deferred whole,
                    // and the break defers the unprocessed rest: all owe a
                    // handles-first retry in the next round.
                    for deferred_pid in &selected[index..] {
                        discovered.note_handles_deferred(*deferred_pid);
                    }
                    discovered.base_counters.scan_unavailable = discovered
                        .base_counters
                        .scan_unavailable
                        .or(counters.scan_unavailable);
                    discovered.base_counters.scan_ms = discovered
                        .base_counters
                        .scan_ms
                        .saturating_add(counters.scan_ms);
                    discovered
                        .base_counters
                        .object_skips
                        .extend(counters.object_skips);
                    discovered.base_counters.noise.merge(&counters.noise);
                    // N1: the typed wait causes name the tail; the
                    // text classifiers below stay for scans that
                    // recorded no typed causes.
                    let reason: String = if !counters.pin_wait_causes.is_empty() {
                        match defer_whole_tail(&counters.pin_wait_causes) {
                            DeferWholeTail::Reserve => {
                                "capture file-descriptor reserve exhausted; remaining processes deferred to the next tick"
                                    .into()
                            }
                            DeferWholeTail::Budget => {
                                crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into()
                            }
                            DeferWholeTail::Handles => {
                                "fd table exhausted while opening a library; remaining processes deferred to the next tick"
                                    .into()
                            }
                            DeferWholeTail::Cause(cause) => format!(
                                "{}; remaining processes deferred to the next tick",
                                defer_whole_cause_head(cause)
                            ),
                        }
                    } else if reserve_stop {
                        "capture file-descriptor reserve exhausted; remaining processes deferred to the next tick"
                            .into()
                    } else if budget_stop {
                        crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_INITIAL.into()
                    } else {
                        "fd table exhausted while opening a library; remaining processes deferred to the next tick"
                            .into()
                    };
                    let skipped = Skipped {
                        subject: "process view".into(),
                        reason,
                    };
                    attribution::note(&skipped);
                    discovered.base_counters.object_skips.push(skipped);
                    break;
                }
                // Report this view's scan to the pass cursor: a scan
                // that ran under an already-stopped budget never got a
                // working turn; a budget stop the scan newly latched
                // keeps it fresh for a first retry (accruing toward
                // demotion); a completed scan joins examined memory.
                {
                    use crate::discovery::scan::is_capture_budget_stop_reason;
                    use crate::discovery::scan_pass::MemberOutcome;
                    let task = (*pid, view.start_time());
                    let stop_after = discovered.budget.stopped_reason();
                    let outcome = if stop_before.is_some() {
                        MemberOutcome::Unattempted
                    } else if stop_after.is_some_and(is_capture_budget_stop_reason) {
                        MemberOutcome::CutShortBudgetStop
                    } else {
                        MemberOutcome::Examined
                    };
                    member_outcomes.push((task, outcome, 0));
                }
                // Only a complete scan that proved every member of its
                // own shape examined covers it: incomplete scans,
                // skipped members, and unopened data-only `.so` files
                // leave their sweep shape in the remainder. Over-cap
                // only; under the cap no shape coverage is reported.
                if over_cap_sweep.is_some()
                    && let Some(shape) =
                        credited_scan_shape(complete, &scan_shape, &found, &scan_examined)
                {
                    examined_shapes.insert(shape);
                }
                // The pass retains this scan's pins from here (beside
                // the view's pidfd, counted at open): debit the rows the
                // scan newly filed before the next admission decision,
                // or a small hard `RLIMIT_NOFILE` reaches `EMFILE`
                // mid-pass. Shares filed no row and hold no new fd.
                if let Some(tick) = reserve_tick.as_mut() {
                    tick.note_opened_n(discovered.handle_table.stats().admits - admits_before);
                }
                discovered.note_scan_observed(view.id(), view.view_admission(), &found);
                discovered.scan_inputs.insert(
                    view.id(),
                    ScanInput {
                        modules: found,
                        pins,
                        counters,
                    },
                );
                discovered.views.push(view);
            }
            // Never-stop: a named pid that exits between listing and
            // scanning gaps exactly like a cgroup member and reports an
            // empty PARTIAL plan — never an abort with no report.
            Err(error) => {
                // Allocated but never admitted: the failed scan drops
                // this view, so its ID returns to the pool.
                discovered.release_view_id(view.id());
                discovered.base_counters.scan_unavailable = discovered
                    .base_counters
                    .scan_unavailable
                    .or(counters.scan_unavailable);
                discovered.base_counters.scan_ms = discovered
                    .base_counters
                    .scan_ms
                    .saturating_add(counters.scan_ms);
                discovered
                    .base_counters
                    .object_skips
                    .extend(counters.object_skips);
                discovered.base_counters.noise.merge(&counters.noise);
                // A zombie is an exited generation even when the pin fell
                // back to /proc identity: silent like a reaped exit
                // instead of an unreadable-member skip.
                let gone = process::scan_failure_gone(view.original_exited() == Ok(true), *pid);
                if let Some(skipped) = unreadable_member_skip(
                    *pid,
                    gone,
                    &format!("the process could not be scanned: {error:#}"),
                    &mut discovered.base_counters.noise,
                ) {
                    attribution::note(&skipped);
                    discovered.base_counters.object_skips.push(skipped);
                }
                // A failed scan of a live view stays fresh for a retry
                // without accruing; an exited view reports nothing (it
                // reads never-attempted until pruning drops it).
                if !gone {
                    member_outcomes.push((
                        (*pid, view.start_time()),
                        crate::discovery::scan_pass::MemberOutcome::CutShortOther,
                        0,
                    ));
                }
            }
        }
    }
    // Feed the pass cursor this pass's member outcomes and prune
    // departed pids, so the next pass orders never-attempted members
    // first and cut-short retries ahead of examined ones. Newly
    // demoted members file one bounded named gap each.
    {
        use crate::discovery::scan_pass::BUDGET_STOP_DEMOTE_AFTER;
        let live_pids: BTreeSet<u32> = pids.iter().copied().collect();
        let newly_demoted = discovered
            .budget
            .pass_owner()
            .cursor_mut()
            .note_member_outcomes(&member_outcomes);
        discovered
            .budget
            .pass_owner()
            .cursor_mut()
            .prune_to_live(&live_pids);
        for (pid, _) in newly_demoted {
            discovered.base_counters.object_skips.push(Skipped {
                subject: crate::discovery::scan_pass::demotion_gap_subject(),
                reason: format!(
                    "pid {pid} had its scan stopped by a capture budget stop on \
                     {BUDGET_STOP_DEMOTE_AFTER} passes without an intervening completed scan; it \
                     now scans after never-scanned members until one of its scans completes, so \
                     it cannot stall later newcomers"
                ),
            });
        }
    }

    // View-collapse fix1c, hardened by fix4: the counted gap
    // snapshot. User processes only; deep-scanned counts retained
    // views (failed scans file their own gaps beside this one), and
    // shape sharing counts unselected processes whose exact `.so`-set
    // matches a shape a retained scan actually examined (the scan's
    // own validated maps plus per-member proof and completeness,
    // never the advisory sweep alone). `None` under the cap, so
    // under-cap documents are unchanged.
    if let Some((sweep, excluded)) = over_cap_sweep {
        let eligible = sweep.len().saturating_sub(excluded.len());
        if eligible > max_scan_pids {
            let views_pids: Vec<u32> = discovered.views.iter().map(|view| view.pid()).collect();
            let deep_scanned = discovered.views.len();
            let shape_covered =
                deep_scan_shape_covered(&sweep, &views_pids, &excluded, &examined_shapes);
            discovered.deep_scan_selection = Some(render::DeepScanSelection {
                processes: eligible as u64,
                deep_scanned: deep_scanned as u64,
                shape_covered: shape_covered as u64,
                scan_cap: max_scan_pids as u64,
            });
        }
    }

    discovered.seed_initial_cgroup_views();
    for path in &a.manifests {
        let manifest =
            read_manifest_file(path).inspect_err(|_| discovered.base_counters.report_notes())?;
        let pin_start = crate::attach::monotonic_ns();
        let pinning_result = pin_manifest_objects_deferred_in_views_with_budget_and_filing(
            &manifest,
            &discovered.views,
            &mut discovered.budget,
            Filing::Acquire(&mut discovered.handle_table, DeferredReason::Trusted),
        );
        discovered.stage_timings.span(
            crate::timing::StageKind::Pin,
            "pin_manifest_objects",
            pin_start,
            crate::attach::monotonic_ns(),
        );
        let pinning = pinning_result.map_err(|error| {
            discovered.base_counters.report_notes();
            for problem in error.problems() {
                eprintln!("p11scope: {problem}");
            }
            anyhow!(
                "manifest {} is not a usable trusted input; refusing to attach",
                path.display()
            )
        })?;
        // Never-stop: per-object pin failures become gaps, good pins continue.
        // Structurally invalid and whole-budget refusals still bail above.
        for skip in &pinning.skipped {
            eprintln!(
                "p11scope: discovery skipped {} - {}",
                crate::render::escape_controls(&skip.subject),
                crate::render::escape_controls(&skip.reason)
            );
            attribution::note(skip);
        }
        discovered
            .base_counters
            .object_skips
            .extend(pinning.skipped.clone());
        discovered.manifest_inputs.push(ManifestInput {
            path: path.clone(),
            manifest,
            pins: pinning.pins,
            stale: pinning.stale,
        });
    }

    // Pre-arm inputs pin once at startup, after the manifests, through the
    // shared worker and budget (R2-D1-1/2/3). One bad path fails the whole
    // startup; nothing pins partially, and no pre-arm input populates
    // `module_hints` or manufactures manifest claims.
    if !a.prearm_modules.is_empty() {
        let named_pid = match scope {
            Scope::Pid(pid) => Some(*pid),
            Scope::Cgroup { .. } | Scope::System => None,
        };
        let prior_objects: usize = discovered
            .manifest_inputs
            .iter()
            .map(|input| input.pins.pinned().count())
            .sum();
        let prior_bytes: u64 = discovered
            .manifest_inputs
            .iter()
            .map(|input| input.pins.pinned_object_bytes())
            .fold(0u64, |total, bytes| total.saturating_add(bytes));
        let pinning = pin_prearm_objects_in_views_with_budget_and_filing(
            &a.prearm_modules,
            &discovered.views,
            named_pid,
            prior_objects,
            prior_bytes,
            &mut discovered.budget,
            Filing::Acquire(&mut discovered.handle_table, DeferredReason::Trusted),
        )
        .map_err(|error| {
            for problem in error.problems() {
                eprintln!("p11scope: {problem}");
            }
            anyhow!("--prearm-module inputs are not usable trusted inputs; refusing to attach")
        })?;
        // Never-stop: per-path failures become gaps naming the bad path;
        // good pins continue and the capture reads PARTIAL.
        for skip in &pinning.skipped {
            eprintln!(
                "p11scope: discovery skipped {} - {}",
                crate::render::escape_controls(&skip.subject),
                crate::render::escape_controls(&skip.reason)
            );
            attribution::note(skip);
        }
        discovered
            .base_counters
            .object_skips
            .extend(pinning.skipped.clone());
        eprintln!(
            "p11scope: pre-armed {} provider file(s) before any mapping",
            pinning.inputs.len()
        );
        discovered.prearm_input = Some(PrearmInput {
            pins: pinning.pins,
            inputs: pinning.inputs,
        });
    }
    discovered.handle_table.release_rows(trusted_reserved);

    rebuild_discovered(&mut discovered)?;
    // The initial build's module set: assembly reads late discovery off it.
    // Recorded once here (not in the rebuild: stale-view re-runs must not
    // re-mark the set).
    discovered
        .prearm
        .record_initial_modules(discovered.plan.modules.iter().map(|module| module.object));
    discovered.counters.report_notes();
    // Task 3.2 (S1): one categorical summary per noise class instead of one
    // line per skipped view. Cleared here so live accumulation starts fresh
    // and a later rebuild cannot re-merge initial noise. The rebuild above
    // already folded base and scan-input noise into the aggregate, so one
    // merge retains the whole initial breakdown for the report.
    if crate::run::capture_diagnostics_on() {
        discovered.counters.noise.report();
    }
    flush_rebuilt_noise_to_totals(&mut discovered);
    // The concise report already names refused providers with the
    // `--module` remedy; the per-module repeats are diagnostics.
    if crate::run::capture_diagnostics_on() {
        for refused in &discovered.plan.modules_skipped {
            eprintln!(
                "{}",
                format_module_refusal(&refused.subject, &refused.reason)
            );
        }
    }
    // Default verbosity still names whole capacity refusals once,
    // aggregated by merge-time kind (never by wording).
    {
        let refused: Vec<&str> = discovered
            .plan
            .refused_modules_typed()
            .filter(|(_, _, kind)| matches!(kind, plan::RefusalKind::CapacityWhole))
            .map(|(_, skipped, _)| skipped.subject.as_str())
            .collect();
        if let Some(line) = format_capacity_refusal_summary(&refused) {
            eprintln!("{line}");
        }
    }
    // A host-sized ceiling says so once, in one plain line; an unchanged
    // ceiling stays silent.
    if let Some(sizing) = discovered.slot_sizing.as_ref()
        && let Some(line) = format_slot_sizing_summary(sizing)
    {
        eprintln!("{line}");
    }
    discovered.counters.report(&discovered.plan);
    Ok(discovered)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_current_plan(
    modules: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[plan::PrearmPlanPiece],
    pinned: &PinnedObjects,
    counters: &mut DiscoveryCounters,
    tombstones: &mut BTreeSet<(String, String)>,
    corroborated: &BTreeSet<PinnedObjectId>,
    identity_mismatches: usize,
    manifest_fallbacks: usize,
    broad_admit: bool,
    admission_scope: plan::AdmissionScope,
    counter_hint: bool,
    detailed_slots: u32,
) -> Result<plan::AttachPlan> {
    // Every plan reference is a capture-local pinned ID. Raw mapping keys remain
    // evidence only and cannot select an attach fd.
    let mut plan = plan::build_from_sources_for_policy_scoped_with_prearm_and_flags(
        modules,
        manifests,
        prearm,
        pinned,
        broad_admit,
        plan::AdmissionPolicy::detailed_sized(detailed_slots),
        admission_scope,
        counter_hint,
    );
    record_object_skips(&mut plan, &counters.object_skips, tombstones);
    for object in corroborated {
        if let Some(summary) = plan
            .modules
            .iter_mut()
            .find(|module| module.object == *object)
        {
            summary.corroborated = true;
            if summary.source == "scan" {
                summary.source = "scan+manifest";
            }
        }
    }
    counters.uncorroborated = uncorroborated_count(&plan, identity_mismatches, manifest_fallbacks);
    // Never-stop: an empty plan with stale inputs is a PARTIAL report with
    // gaps (uncorroborated above, plus object_skips), not an abort. The
    // capture still runs and reports what the scan proved (possibly nothing).
    // A named capture that a capacity refusal left with nothing to attach
    // has nothing to observe (an unpublished closure alone is not one, see
    // `refusal_error`). A shared-scope capture still starts: its refusals are published and
    // printed, and a provider that loads, or is corroborated, later in the
    // capture can still be admitted into the reserve.
    if plan.admission_scope() == plan::AdmissionScope::Named
        && let Some(error) = refusal_error(&plan)
    {
        bail!(error);
    }
    plan::ensure_capacity(&plan).map_err(|error| anyhow!(error))?;
    Ok(plan)
}

pub(super) fn rebuild_discovered(discovered: &mut Engine) -> Result<()> {
    discovered.loader_plan_cache = None;
    let aggregate_start = crate::attach::monotonic_ns();
    let mut counters = discovered.base_counters.clone();
    let mut scan_modules = Vec::new();
    for input in discovered.scan_inputs.values() {
        counters.scan_unavailable = counters
            .scan_unavailable
            .or(input.counters.scan_unavailable);
        counters.scan_ms = counters.scan_ms.saturating_add(input.counters.scan_ms);
        counters
            .object_skips
            .extend(input.counters.object_skips.clone());
        counters.noise.merge(&input.counters.noise);
        scan_modules.extend(input.modules.clone());
    }
    let (mut pinned, aggregation_skips) =
        PinnedObjects::aggregate_views(discovered.scan_inputs.values().map(|input| &input.pins));
    attribution::note_all(&aggregation_skips);
    counters.object_skips.extend(aggregation_skips);
    let (collapsed, overlay_skips) = canonicalize_scanned_overlays(&mut pinned);
    if collapsed > 0 {
        eprintln!(
            "p11scope: discovery: {collapsed} matching overlay mapping(s) were collapsed \
             onto one attach target; physical identity is not provable, so published \
             uncertainty makes this capture PARTIAL"
        );
    }
    attribution::note_all(&overlay_skips);
    counters.object_skips.extend(overlay_skips);
    let mut accepted = Vec::new();
    let mut accepted_ordinals = Vec::new();
    let mut pending_fallbacks = Vec::new();
    let mut pending_outcomes = Vec::new();
    let mut identity_mismatches = 0usize;
    for (manifest_index, input) in discovered.manifest_inputs.iter().enumerate() {
        let mut manifest = input.manifest.clone();
        let manifest_pins = &input.pins;
        let mut stale_ids = BTreeSet::new();
        let mut stale_replacements = BTreeSet::new();
        let mut stale_candidates = Vec::new();
        let manifest_number = u32::try_from(manifest_index)
            .map_err(|_| anyhow!("too many --manifest inputs to identify fallback evidence"))?;
        let mut manifest_skipped_without_replacement = false;
        for stale in &input.stale {
            let Some(candidate) =
                scanned_replacement(&manifest, stale, &scan_modules, &pinned, manifest_pins)
            else {
                // Never-stop: a stale object with no scanned replacement
                // becomes a gap, not an abort. Siblings continue.
                let skip = Skipped {
                    subject: stale.path.clone(),
                    reason: format!(
                        "manifest object unavailable: stale manifest object {} ({}) has no scanned replacement",
                        stale.object,
                        stale.reason.label(),
                    ),
                };
                eprintln!(
                    "p11scope: discovery skipped {} - {}",
                    crate::render::escape_controls(&skip.subject),
                    crate::render::escape_controls(&skip.reason)
                );
                attribution::note(&skip);
                counters.object_skips.push(skip);
                stale_ids.insert(stale.object);
                manifest_skipped_without_replacement = true;
                continue;
            };
            if pending_fallbacks.len() >= crate::manifest_input::MAX_OBJECTS {
                bail!(
                    "more than {} stale manifest objects require fallback",
                    crate::manifest_input::MAX_OBJECTS
                );
            }
            stale_ids.insert(stale.object);
            if !stale_replacements.insert(candidate.replacement) {
                bail!(
                    "manifest {} maps more than one stale object to the same scanned replacement",
                    input.path.display()
                );
            }
            stale_candidates.push(candidate.clone());
            pending_fallbacks.push(PendingManifestFallback {
                manifest: manifest_number,
                object: stale.object,
                reason: stale.reason,
                candidate,
            });
            counters.notes.push(format!(
                "ignoring stale object {} from manifest {} ({}) because the memory scan pinned an exact replacement and covered every dropped function claim",
                stale.object,
                input.path.display(),
                stale.reason.label(),
            ));
        }
        let stale_module = manifest
            .objects
            .iter()
            .find(|object| object.path == manifest.module_path)
            .is_some_and(|object| stale_ids.contains(&object.id));
        if stale_module {
            let matched: Vec<_> = scan_modules
                .iter()
                .filter(|module| {
                    stale_candidates.iter().any(|candidate| {
                        module.view == candidate.module_view
                            && module.key == candidate.module_key
                            && module.path == candidate.module_path
                    })
                })
                .collect();
            let owners: Vec<_> = matched
                .iter()
                .map(|module| OutcomeOwner::Scan(ScanOutcomeLocator::module(module)))
                .collect();
            if owners.is_empty() {
                // Never-stop: a stale module with no bindable replacement
                // becomes a gap (already recorded when the replacement was
                // missing, or recorded here when reconciliation lost it).
                if !manifest_skipped_without_replacement {
                    let skip = Skipped {
                        subject: input.path.display().to_string(),
                        reason: "manifest object unavailable: stale manifest module has no bindable scanned replacement"
                            .into(),
                    };
                    eprintln!(
                        "p11scope: discovery skipped {} - {}",
                        crate::render::escape_controls(&skip.subject),
                        crate::render::escape_controls(&skip.reason)
                    );
                    attribution::note(&skip);
                    counters.object_skips.push(skip);
                }
                continue;
            }
            pending_outcomes.push(PendingCorroboration {
                owners,
                label: "object_fallback",
            });
            continue;
        }
        if !stale_ids.is_empty()
            && let Err(error) = filter_manifest_fallbacks(&mut manifest, &stale_ids)
        {
            // Never-stop: filtering that would invalidate the manifest
            // (e.g. every object stale without a replacement) skips this
            // manifest with a gap instead of aborting siblings.
            let skip = Skipped {
                subject: input.path.display().to_string(),
                reason: format!("manifest object unavailable: {error}"),
            };
            eprintln!(
                "p11scope: discovery skipped {} - {}",
                crate::render::escape_controls(&skip.subject),
                crate::render::escape_controls(&skip.reason)
            );
            attribution::note(&skip);
            counters.object_skips.push(skip);
            continue;
        }
        let view = scan_view(&manifest, &scan_modules, &pinned, manifest_pins);
        let scan_targets = view
            .as_ref()
            .and_then(|view| scanned_targets_without(&view.modules, &pinned, &stale_replacements));
        let own_targets = manifest_targets(&manifest, manifest_pins);
        let scan_empty = view.as_ref().is_some_and(|view| {
            view.modules
                .iter()
                .flat_map(|module| &module.tables)
                .all(|table| table.entries.is_empty())
        });
        let outcome = corroborate_manifest(
            crate::manifest_input::is_getter_only(&manifest),
            counters.scan_unavailable.is_some(),
            view.as_ref().map(|view| view.agrees),
            |getter_only| {
                scan_targets
                    .as_ref()
                    .zip(own_targets.as_ref())
                    .is_some_and(|(scan, own)| {
                        if getter_only {
                            pinned.shares_targets(scan, manifest_pins, own)
                        } else {
                            pinned.exactly_same_targets(scan, manifest_pins, own)
                        }
                    })
            },
            scan_empty,
        );
        if outcome != Corroboration::IdentityMismatch {
            pending_outcomes.push(pending_corroboration(
                view.as_ref(),
                &manifest,
                manifest_pins,
                corroboration_label(outcome),
            )?);
        }
        match outcome {
            Corroboration::Agreed => {
                retarget_to_pins(
                    &mut manifest,
                    view.as_ref().map_or(&[], |view| view.modules.as_slice()),
                    &pinned,
                    manifest_pins,
                );
                accepted.push(manifest);
                accepted_ordinals.push(manifest_number);
                let absorbed = pinned.absorb(manifest_pins.clone());
                attribution::note_all(&absorbed);
                counters.object_skips.extend(absorbed);
            }
            Corroboration::ScanEmpty => {
                counters.notes.push(format!(
                    "the memory scan decoded no function table in {}; attaching the \
                     offsets manifest {} records, uncorroborated",
                    manifest.module_path,
                    input.path.display(),
                ));
                retarget_to_pins(
                    &mut manifest,
                    view.as_ref().map_or(&[], |view| view.modules.as_slice()),
                    &pinned,
                    manifest_pins,
                );
                accepted.push(manifest);
                accepted_ordinals.push(manifest_number);
                let absorbed = pinned.absorb(manifest_pins.clone());
                attribution::note_all(&absorbed);
                counters.object_skips.extend(absorbed);
            }
            Corroboration::Conflict => {
                counters.conflicts += 1;
                counters.notes.push(format!(
                    "manifest {} and the memory scan decoded different targets in {}; \
                     attaching the union of both",
                    input.path.display(),
                    manifest.module_path
                ));
                retarget_to_pins(
                    &mut manifest,
                    view.as_ref().map_or(&[], |view| view.modules.as_slice()),
                    &pinned,
                    manifest_pins,
                );
                accepted.push(manifest);
                accepted_ordinals.push(manifest_number);
                let absorbed = pinned.absorb(manifest_pins.clone());
                attribution::note_all(&absorbed);
                counters.object_skips.extend(absorbed);
            }
            Corroboration::Uncorroborated => {
                retarget_to_pins(&mut manifest, &[], &pinned, manifest_pins);
                accepted.push(manifest);
                accepted_ordinals.push(manifest_number);
                let absorbed = pinned.absorb(manifest_pins.clone());
                attribution::note_all(&absorbed);
                counters.object_skips.extend(absorbed);
            }
            Corroboration::IdentityMismatch => {
                identity_mismatches += 1;
                counters.notes.push(format!(
                    "ignoring manifest {}: the {} mapped in the target does not hash to \
                     the sha256 it records",
                    input.path.display(),
                    manifest.module_path
                ));
            }
        }
    }

    // Pre-arm pins join the capture set like manifest pins: one pinned
    // object however many of pre-arm/manifest/scan name it, sources
    // gaining the `"prearm"` label on merge.
    if let Some(prearm) = discovered.prearm_input.as_ref() {
        let absorbed = pinned.absorb(prearm.pins.clone());
        attribution::note_all(&absorbed);
        counters.object_skips.extend(absorbed);
    }

    // Pre-6.8 overlayfs splits the pre-arm join the same way it splits
    // the manifest join: the scan files the maps/backing key while the
    // pre-arm pin files the opened fd's overlay key, so the absorb keeps two
    // objects for one file and the candidate bails on the same exact
    // provider twice. Re-file every split alias onto its scan pin — proved
    // by the pin-time self-mapping proof the pre-arm pin carries — so plan
    // lowering and every later exact join resolve one provider. Pre-arm
    // first: a manifest alias may share the fd-keyed entry, and moving the
    // pre-arm alias first leaves the manifest alias owning alone for its own
    // re-filing below. Exact captures never move an alias.
    if let Some(prearm) = discovered.prearm_input.as_ref() {
        for input in &prearm.inputs {
            pinned.refile_split_prearm_alias(&input.path);
        }
    }
    // Pre-6.8 overlayfs splits the manifest join: the helper recorded the
    // maps/backing key while each manifest pin files the opened fd's overlay
    // key. Re-file every split alias onto its scan pin — proved by the shared
    // self-mapping probe — so plan lowering and every later exact join
    // resolve one provider. Exact captures never consult the probe.
    for manifest in &accepted {
        for object in &manifest.objects {
            let Some((key, path)) = capture_manifest_object_key(manifest, object.id) else {
                continue;
            };
            pinned.refile_split_manifest_alias(
                key,
                path,
                &mut discovered.budget,
                &KernelSelfMappingProbe,
            );
        }
    }

    discovered.stage_timings.span(
        crate::timing::StageKind::Merge,
        "rebuild_aggregate",
        aggregate_start,
        crate::attach::monotonic_ns(),
    );
    let bind_start = crate::attach::monotonic_ns();
    // Every scope binds strictly: an uncorroborated decode of a
    // table-mimicking provider must prove every entry is a function
    // entry (see `bind_scanned_modules_strict`) instead of planting
    // uprobes at garbage offsets. Target safety is absolute — owned
    // run, pid, system, inventory and frame scopes alike.
    let (mut modules, differed) = bind_scanned_modules_strict(&scan_modules, &mut pinned);
    discovered.stage_timings.span(
        crate::timing::StageKind::Bind,
        "bind_rebuild",
        bind_start,
        crate::attach::monotonic_ns(),
    );
    attribution::note_all(&differed);
    counters.object_skips.extend(differed);
    let proofs_start = crate::attach::monotonic_ns();
    let mut corroborated =
        bind_pending_corroboration(pending_outcomes, &modules, &pinned, &mut counters)?;
    // Pre-arm/scan agreement (R2-D1-1): a pre-armed object the scan also
    // bound is corroborated — two independent sources describing one
    // object — with no manifest needed. Recorded only when no manifest
    // named the object, so outcome labels stay one-per-manifest plus at
    // most one pre-arm agreement (two operator inputs never manufacture
    // independent scan corroboration on their own).
    if let Some(prearm) = discovered.prearm_input.as_ref() {
        let manifest_objects: BTreeSet<PinnedObjectId> = accepted
            .iter()
            .filter_map(|manifest| manifest_module_object(manifest, &pinned))
            .collect();
        let scan_objects: BTreeSet<PinnedObjectId> =
            modules.iter().map(|module| module.object).collect();
        for input in &prearm.inputs {
            let Some(id) = pinned.id_for_prearm(input.key, &input.path) else {
                continue;
            };
            if scan_objects.contains(&id) && !manifest_objects.contains(&id) {
                corroborated.insert(id);
                counters
                    .corroboration
                    .push((BTreeSet::from([id]), "agreed"));
            }
        }
    }

    let mut replacements = BTreeSet::new();
    for pending in pending_fallbacks {
        let Some((replacement, proof)) = bind_fallback_proof(&pending.candidate, &modules) else {
            bail!(
                "manifest {} object {} lost its exact scanned fallback proof during identity reconciliation",
                pending.manifest,
                pending.object
            );
        };
        // The manifest structurally agreed with these scan tables — the proof
        // verified version, name claims, and exact targets — so they inherit
        // the manifest's name authority ("or-manifest" authorization). Without
        // this, the mislabel guard would present the replacement's ordinal
        // labels as `unknown` and the proof could never complete in the plan.
        for module in modules.iter_mut().filter(|module| {
            module.scanned.view == pending.candidate.module_view
                && module.scanned.key == pending.candidate.module_key
                && module.scanned.path == pending.candidate.module_path
        }) {
            for table in module.scanned.tables.iter_mut() {
                if proof
                    .tables
                    .iter()
                    .any(|bound| bound.address == table.address)
                {
                    table.manifest_supported = true;
                }
            }
        }
        if !replacements.insert(replacement) {
            bail!(
                "more than one stale manifest object maps to the same canonical scanned replacement"
            );
        }
        counters.manifest_fallbacks.push(ManifestFallback {
            manifest: pending.manifest,
            object: pending.object,
            reason: pending.reason,
            replacement,
            proof,
        });
    }
    discovered.stage_timings.span(
        crate::timing::StageKind::Merge,
        "rebuild_bind_proofs",
        proofs_start,
        crate::attach::monotonic_ns(),
    );
    let plan_start = crate::attach::monotonic_ns();
    let manifest_fallbacks = counters.manifest_fallbacks.len();
    let broad_admit = discovered.broad_admit;
    let counter_hint = discovered.counter_hint;
    let admission_scope = discovered.admission_scope();
    // Host-sized Detailed ceiling, once per capture: the first rebuild
    // computes it and later rebuilds reuse it, so the plan, the loaded
    // STATS map and the disclosure cannot disagree mid-capture.
    if discovered.slot_sizing.is_none() {
        discovered.slot_sizing =
            Some(crate::capacity::sizing_for_host().map_err(|error| anyhow!("{error}"))?);
    }
    let detailed_slots = discovered
        .slot_sizing
        .map(|sizing| sizing.effective_slots)
        .expect("sized above");
    let prearm_pieces = resolve_prearm_pieces(discovered.prearm_input.as_ref(), &pinned);
    let mut plan = build_current_plan(
        &modules,
        &accepted,
        &prearm_pieces,
        &pinned,
        &mut counters,
        &mut discovered
            .capture_facts
            .visible_history_mut()
            .scan_gap_tombstones,
        &corroborated,
        identity_mismatches,
        manifest_fallbacks,
        broad_admit,
        admission_scope,
        counter_hint,
        detailed_slots,
    )
    .inspect_err(|_| counters.report_notes())?;
    let binding_losses = discovered
        .capture_facts
        .bind_plan_module_ids(&mut plan, &modules, &accepted, &pinned)?;
    for loss in &binding_losses {
        let skip = slot_binding_loss_skip(loss);
        attribution::note(&skip);
        if !counters.object_skips.contains(&skip) {
            counters.object_skips.push(skip);
        }
    }
    let allocated = plan.clone();
    let (_, selection_refusals) = lower_manifest_selection_tables(
        &mut plan,
        &allocated,
        &accepted,
        &accepted_ordinals,
        &pinned,
    );
    for reason in selection_refusals {
        counters.object_skips.push(Skipped {
            subject: "offline interface selection".into(),
            reason,
        });
    }
    record_object_skips(
        &mut plan,
        &counters.object_skips,
        &mut discovered
            .capture_facts
            .visible_history_mut()
            .scan_gap_tombstones,
    );
    if let Some(fallback) = counters
        .manifest_fallbacks
        .iter()
        .find(|fallback| !fallback_proof_in_plan(&fallback.proof, &plan))
    {
        bail!(
            "manifest {} object {} has no complete scanned fallback proof in the final attach plan",
            fallback.manifest,
            fallback.object
        );
    }
    if pinned.has_overlay_uncertainty() {
        discovered.invalidate_causal_timing();
    }
    // Freeze each pre-arm watch's declared endpoint set from the
    // operator-declared keys. Existing watches are never reset.
    let declared = plan::operator_target_keys(&accepted, &prearm_pieces, &pinned);
    discovered
        .prearm
        .create_watches(&plan.modules, &declared, &pinned);
    discovered.stage_timings.span(
        crate::timing::StageKind::Plan,
        "build_initial_plan",
        plan_start,
        crate::attach::monotonic_ns(),
    );
    let evidence_start = crate::attach::monotonic_ns();
    // The initial build predates any learning: no module carries a note.
    let (discovery, pin_gaps) = discovery_evidence(
        &plan,
        &pinned,
        &counters,
        &discovered.prearm,
        &BTreeMap::new(),
    );
    for gap in pin_gaps {
        if let Some(provenance) = gap.provenance {
            discovered.capture_facts.record_pin_omission(
                &plan,
                provenance,
                &gap.skip,
                gap.slot_baseline,
                gap.dropped_slot,
            );
        }
        discovered
            .capture_facts
            .visible_history_mut()
            .losses
            .entry((gap.skip.subject.clone(), gap.skip.reason.clone()))
            .or_insert(gap.skip);
    }
    discovered.stage_timings.span(
        crate::timing::StageKind::Projection,
        "build_initial_evidence",
        evidence_start,
        crate::attach::monotonic_ns(),
    );
    discovered.plan = plan;
    discovered.pinned = pinned;
    discovered.discovery = discovery;
    discovered.modules = modules;
    discovered.manifests = accepted;
    discovered.manifest_ordinals = accepted_ordinals;
    discovered.counters = counters;
    discovered.identity_mismatches = identity_mismatches;
    // Initial discovery bypasses the rebuild: the first tick's full build
    // re-establishes stability when it commits.
    discovered.plan_rebuild_stable = false;
    Ok(())
}

impl Engine {
    /// Starts one dispatch entry's shared teardown-deferral window.
    ///
    /// The single owner of the per-window budget: every dispatch pass
    /// that can scan calls this exactly once at its entry, before any
    /// scan — a discovery batch (`apply_discovery_batch_inner`, covering
    /// its record, pending-loader, arm-catch-up and terminal phases), a
    /// backlog quantum (`service_backlog_quantum_inner`), a
    /// collected-finish pass (`service_collected_finish_records_inner`,
    /// covering its record and terminal-batch drains), an inventory tick
    /// (`refresh_inventory`, which reseeds its own window even nested in
    /// a batch), an owned-tree watch run (`owned_tree_watch`), a
    /// coordinator staging pass (the `Lifecycle` arm of
    /// `InventoryCoordinator::stage_native`), a coordinator
    /// physical-publication pass
    /// (`InventoryCoordinator::prepare_physical_publication`, covering
    /// its owner and refresh scans), and a coordinator catalog pass
    /// (`InventoryCoordinator::apply_catalog`, covering `scan_pass`
    /// too). The initial discover pass (`discover_plan`) keeps its
    /// equivalent inline reset: source-needle tests pin its exact text.
    /// Scans share the window budget through the field; the next
    /// entry's call discards the leftover, so no pass inherits a spent
    /// budget and files false loud gaps. Each entry opens its own
    /// window, so the cap is per window, not per outermost batch.
    pub(crate) fn begin_teardown_pass(&mut self) {
        self.teardown_deferral = TeardownDeferralBudget::new();
    }

    /// Places one loader batch's count-only seeds, folding the cycle's
    /// required-complete: terminal and placed seeds keep it, a partial
    /// seed clears it and marks its named gap. The pause-completeness
    /// twin pins both arms: an unpublished closure alone never poisons
    /// the cycle, and a solver-selected loss always does.
    pub(super) fn place_count_only_seeds(
        &mut self,
        candidate: &mut LiveCandidate,
        seeds: &[CountOnlySeedWork],
        mut required_complete: bool,
    ) -> bool {
        for seed in seeds {
            match place_count_only_seed(candidate, seed) {
                SeedPlacement::Terminal | SeedPlacement::Placed => {}
                SeedPlacement::Partial(why) => {
                    required_complete = false;
                    self.mark_partial("live export hook", why);
                }
            }
        }
        required_complete
    }

    pub(super) fn empty() -> Self {
        Self {
            return_probe_admission: None,
            plan: plan::build_from_reconciled_modules(&[]),
            pinned: PinnedObjects::empty(),
            discovery: render::DiscoveryEvidence::default(),
            slot_sizing: None,
            capture_facts: CaptureFacts::default(),
            views: Vec::new(),
            trace_seeds: BTreeMap::new(),
            trace_by_view: BTreeMap::new(),
            trace_owner: None,
            trace_active: None,
            trace_frame_deadline_ns: None,
            trace_terminal: None,
            trace_phase: TracePhase::Arming,
            trace_phase_visits: 0,
            trace_arm_cursor: None,
            trace_settle_cursor: None,
            trace_view_cursor: 0,
            trace_provider_views: BTreeMap::new(),
            trace_provider_cursor: None,
            trace_provider_turn: true,
            trace_needs_health: false,
            trace_health_seed: None,
            modules: Vec::new(),
            manifests: Vec::new(),
            manifest_ordinals: Vec::new(),
            counters: DiscoveryCounters::default(),
            identity_mismatches: 0,
            scan_inputs: BTreeMap::new(),
            manifest_inputs: Vec::new(),
            prearm_input: None,
            handle_table: HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES),
            file_learner: None,
            learned_rx: None,
            learned_notes: BTreeMap::new(),
            learned_load_tally: BTreeMap::new(),
            learned_settled: BTreeSet::new(),
            learned_waited: BTreeMap::new(),
            learned_pin_retries: BTreeMap::new(),
            learned_finalize: false,
            pending_learned: Vec::new(),
            run_learned_modules: Vec::new(),
            run_learned_alias_refused: 0,
            learned_staged_files: 0,
            learned_event_loss: 0,
            learned_cap_skipped: 0,
            owned_learned_staged: BTreeSet::new(),
            #[cfg(test)]
            owned_learn_file_probes_for_test: 0,
            #[cfg(test)]
            owned_learn_stage_attempts_for_test: 0,
            #[cfg(test)]
            carried_drop_computations_for_test: 0,
            #[cfg(test)]
            carried_drop_cache_hits_for_test: 0,
            #[cfg(test)]
            held_refresh_skipped_for_test: 0,
            #[cfg(test)]
            carrier_pins_reclaimed_for_test: 0,
            carrier_reclaim_pending: BTreeSet::new(),
            owned_learn_cursor: 0,
            owned_learn_deferred: VecDeque::new(),
            #[cfg(test)]
            owned_learn_naming_for_test: 0,
            #[cfg(test)]
            owned_learn_proofs_built_for_test: 0,
            #[cfg(test)]
            fail_learned_stage_clone_for_test: false,
            #[cfg(test)]
            fail_learned_stage_stat_for_test: false,
            merge_tables_dropped: 0,
            merge_live_tables_dropped: 0,
            learned_frame_owed: false,
            owned_watch_unproven: BTreeMap::new(),
            owned_incomplete_scans: BTreeMap::new(),
            owned_table_gap_scans: BTreeMap::new(),
            inventory_tick_serial: 0,
            owned_watch_seen: BTreeMap::new(),
            owned_watch_last_ns: None,
            owned_watch_cursor: None,
            owned_watch_run_budget_ns: OWNED_WATCH_RUN_BUDGET_NS,
            owned_watch_cheap_scan_bytes: OWNED_WATCH_CHEAP_SCAN_BYTES,
            child_priority_spared: BTreeSet::new(),
            learned_unapplied: false,
            member_stops: member_stop::MemberStopState::default(),
            handles_deferred: BTreeMap::new(),
            handles_last_retry_delay_ns: None,
            handles_freed_frame_owed: false,
            learned_close_expected: false,
            prearm: crate::prearm_module::PrearmState::empty(),
            prearm_witness: None,
            prearm_witness_live: None,
            base_counters: DiscoveryCounters::default(),
            noise_totals: DiscoveryNoiseAggregator::default(),
            budget: CaptureWorkBudget::default(),
            inventory: None,
            next_view_id: 0,
            retired_view_ids: Vec::new(),
            held_view_ids: BTreeSet::new(),
            named_view_ids: BTreeSet::new(),
            last_selection_deferred_any: false,
            last_scope_walk_complete: true,
            carried_drop_cache: None,
            max_scan_pids: MAX_SCAN_PIDS,
            loader_registry: LoaderRegistry::default(),
            owned_initial_exec: None,
            owned_run_pid: None,
            terminal_batch: None,
            terminal_journal: None,
            pending_discovery_records: Vec::new(),
            collected_finish_actions: None,
            collected_finish_assessment_after: None,
            collected_assessment_lap: AssessmentLap::default(),
            graph_inputs_epoch: 0,
            collected_graph_requested: false,
            collected_graph: None,
            collected_graph_pool: SemanticResourcePool::with_limit(COLLECTED_GRAPH_POOL_BYTES),
            mount_park_reserver: None,
            counter_pool: SemanticResourcePool::with_limit(COUNTER_POOL_BYTES),
            #[cfg(test)]
            counter_cpus_override: None,
            #[cfg(test)]
            disable_empty_tick_fast_path_for_test: false,
            #[cfg(test)]
            disable_publish_deferral_for_test: false,
            #[cfg(test)]
            candidate_reuse_for_test: None,
            #[cfg(test)]
            latch_pinned_changed_between_builds_for_test: false,
            plan_rebuild_stable: false,
            graph_backing: None,
            retired_files: None,
            collected_graph_refusal: None,
            collected_graph_reclaim_forgotten: 0,
            pause_owned_batch: false,
            pressure_service_active: false,
            in_refresh_tick: false,
            pressure_selected: None,
            pressure_protection: PressureProtection::default(),
            pressure_episode: None,
            pressure_rotation_pending: false,
            pressure_service_passes: 0,
            pressure_attempts: 0,
            frame_fresh_blocked: false,
            immediate_exec_recovery_frame: false,
            pending_global_retirement: None,
            revival_observed_detached: BTreeSet::new(),
            revival_finalized: BTreeSet::new(),
            withheld_revivable: BTreeMap::new(),
            global_retirement_frame_owed: false,
            terminal_capacity_backlog: 0,
            discovery_held_high_water: 0,
            held_records: BTreeSet::new(),
            paused_loader_views: BTreeSet::new(),
            unpaused_loader_views: BTreeSet::new(),
            // Ordinary tests exercise discovery semantics, not wall-clock
            // bounds, on loaded CI hosts; the H-1 tests opt in explicitly.
            frame_work_budget_ns: if cfg!(test) {
                u64::MAX
            } else {
                LIVE_FRAME_WORK_BUDGET_NS
            },
            frame_deadline_ns: None,
            frame_deferred: false,
            frame_deferrals: 0,
            deferred_live_frames: 0,
            starvation_ticks: 0,
            starvation_tick_active: false,
            polling_rescans_queued: 0,
            polled_pids: BTreeSet::new(),
            cancel_flag: None,
            teardown_deferral: TeardownDeferralBudget::new(),
            scope: Scope::Pid(std::process::id()),
            hooks: HookRegistry::builtin(),
            module_hints: Vec::new(),
            counter_snapshot: CounterSnapshot::default(),
            produced: ProducedSnapshot::default(),
            ring_consumed: crate::ring_accounting::RingConsumed::default(),
            ring_positions: crate::ring_accounting::RingPositions::default(),
            malformed_discovery: 0,
            refresh_queue: RefreshQueue::new(),
            scheduler: DiscoveryScheduler::new(),
            loader_records_accepted: 0,
            loader_benign_hits: 0,
            timings: CausalTimings::default(),
            physical_gap: crate::attach::PhysicalGapSummary::default(),
            continuity_deferred: false,
            stage_timings: crate::timing::StageTimings::new(),
            newcomer_first_seen: BTreeMap::new(),
            newcomer_counted: BTreeMap::new(),
            newcomer_gap_pids: BTreeSet::new(),
            newcomer_gap_overflow: false,
            scope_listed_since: BTreeMap::new(),
            last_scope_walk: None,
            known_kernel_threads: BTreeMap::new(),
            departed_kernel_threads: BTreeSet::new(),
            proc_root: PathBuf::from("/proc"),
            pid_class_cache: BTreeMap::new(),
            pid_cache_hits: 0,
            pid_cache_misses: 0,
            newcomer_ages: crate::timing::NewcomerStats::new(),
            // A fresh engine owes its first tail publication: the revision
            // starts dirty so the first batch tail publishes unconditionally,
            // exactly like the un-gated tail it replaces.
            facts_revision: 1,
            published_facts_revision: 0,
            loader_plan_cache: None,
            tail_publishes: 0,
            tail_skips: 0,
            discovery_truncated: 0,
            exit_ended_truncations: 0,
            exit_ended_by_route: [0, 0, 0],
            pending_rejected_keys: BTreeSet::new(),
            pending_superseded_keys: BTreeSet::new(),
            pending_retirements: BTreeSet::new(),
            quantum_deferred_views: Vec::new(),
            quantum_deferral_unsettled: false,
            quantum_deferral_records: Vec::new(),
            loader_context_gap_views: Vec::new(),
            loader_context_gap_unsettled: BTreeSet::new(),
            retirement_intents: PendingViewRetirements::new(),
            ready_expected_removals: BTreeSet::new(),
            ended_pid_retirement: None,
            ended_loader_origins: VecDeque::new(),
            expected_target_exit_pending: None,
            expected_target_exit: false,
            expected_target_exit_since: None,
            expected_target_exit_blocked: None,
            expected_target_exit_tripped: false,
            pending_leader_exit_views: BTreeSet::new(),
            pending_leader_exit_order: BTreeMap::new(),
            counted_leader_exit_views: BTreeSet::new(),
            leader_exit_hook_ns: BTreeMap::new(),
            group_last_record_ns: BTreeMap::new(),
            exited_removed_leader_exit_views: BTreeMap::new(),
            released_leader_exit_proofs: Vec::new(),
            static_probes_process_wide: None,
            exec_rearm_views: BTreeMap::new(),
            pid_descendant_gaps: 0,
            pid_descendant_gaps_admitted: 0,
            run_tree_handed_back: 0,
            multi_rebuild_gaps: 0,
            coverage_retire: Default::default(),
            exit_proven_views: BTreeSet::new(),
            admitted_cgroup_views: BTreeMap::new(),
            admitted_cgroup_pid_counts: BTreeMap::new(),
            unmatched_leader_exit_events: BTreeSet::new(),
            consumed_leader_exit_events: BTreeSet::new(),
            cgroup_ingress_overflow: false,
            all_leader_exit_events: BTreeSet::new(),
            exit_order_overflow: false,
            extensive: elf_needed::ExtensiveState::new(),
            exit_map: ExitMappingState::default(),
            extensive_owned: None,
            task_uprobe_link_losses: 0,
            next_selection_binding_id: Some(1),
            selection_bindings: BTreeMap::new(),
            view_getter_contexts: BTreeMap::new(),
            next_view_getter_context: 0,
            orphaned_getter_contexts: Vec::new(),
            getter_sites_settled: BTreeSet::new(),
            getter_loader_views: BTreeSet::new(),
            startup_views: BTreeSet::new(),
            getter_unreturned: BTreeSet::new(),
            getter_pass_owed: BTreeSet::new(),
            selection_claims: BTreeMap::new(),
            selection_tables: BTreeMap::new(),
            loader_contexts: BTreeMap::new(),
            pending_loader_scans: BTreeMap::new(),
            pending_loader_arm_scans: BTreeSet::new(),
            broad_admit: false,
            counter_hint: false,
            exploratory_dirty: BTreeSet::new(),
            deep_scans: 0,
            deep_scan_selection: None,
            loader_arms: 0,
            initial_arming_pending: false,
            inventory_passes: 0,
            dropped_pass_gaps: BTreeMap::new(),
            dropped_pass_gap: None,
            held_back: BTreeMap::new(),
            held_back_total: 0,
            force_full_candidate: false,
            consecutive_dropped_passes: 0,
            exploratory_evictions: 0,
            probationary_completions: 0,
            #[cfg(test)]
            loader_memory_scan_attempts: 0,
            #[cfg(test)]
            fail_next_loader_memory_scan: false,
            #[cfg(test)]
            fail_next_apply_for_test: false,
            #[cfg(test)]
            fail_next_apply_reason_for_test: None,
            #[cfg(test)]
            capture_candidates_for_test: false,
            #[cfg(test)]
            captured_candidates_for_test: Vec::new(),
            #[cfg(test)]
            inventory_candidate_calls_for_test: 0,
            #[cfg(test)]
            skip_tick_arm_for_test: false,
            #[cfg(test)]
            stamp_units_spent_for_test: 0,
            #[cfg(test)]
            stamp_stride_for_test: None,
            startup_arms_attempted: BTreeSet::new(),
            #[cfg(test)]
            fail_inventory_candidate_call_for_test: None,
            #[cfg(test)]
            fail_candidate_with_pid_for_test: None,
            #[cfg(test)]
            fail_candidate_with_pid_after_bind_for_test: None,
            #[cfg(test)]
            fail_full_candidate_rebuild_for_test: false,
            #[cfg(test)]
            fail_next_live_candidate_for_test: false,
            #[cfg(test)]
            fail_next_live_candidate_reason_for_test: None,
            #[cfg(test)]
            isolation_trial_budget_for_test: None,
            #[cfg(test)]
            learned_unlink_before_pin_for_test: None,
            #[cfg(test)]
            loader_arm_scan_after_scan: None,
            #[cfg(test)]
            loader_arm_scan_teardown_remaining_for_test: None,
            #[cfg(test)]
            loader_record_scan_after_scan: None,
            #[cfg(test)]
            kill_pid_before_loader_scan_for_test: None,
            #[cfg(test)]
            inject_loader_scan_counters_for_test: None,
            #[cfg(test)]
            fail_loader_scan_result_for_test: false,
            #[cfg(test)]
            fail_loader_scan_result_reason_for_test: None,
            #[cfg(test)]
            kill_pid_between_revalidate_and_repin_for_test: None,
            #[cfg(test)]
            loader_record_scan_teardown_remaining_for_test: None,
            #[cfg(test)]
            loader_force_record_scan_incomplete: false,
            #[cfg(test)]
            fail_next_loader_arm_authority: false,
            #[cfg(test)]
            fail_next_loader_arm_authority_reason_for_test: None,
            #[cfg(test)]
            fail_authority_pins_for_test: false,
            #[cfg(test)]
            fail_authority_snapshot_for_test: false,
            #[cfg(test)]
            authority_entered_for_test: None,
            #[cfg(test)]
            pin_probe_script: RefCell::new(VecDeque::new()),
            #[cfg(test)]
            final_exit_views_for_test: BTreeSet::new(),
            #[cfg(test)]
            last_retirement_caller_line_for_test: None,
            #[cfg(test)]
            fail_next_loader_locate_for_test: false,
            #[cfg(test)]
            fail_next_loader_locate_reason_for_test: None,
            #[cfg(test)]
            inject_loader_pin_skip_for_test: None,
            #[cfg(test)]
            lose_generation_after_arm_for_test: false,
            #[cfg(test)]
            collected_graphs_created: 0,
            #[cfg(test)]
            collected_intake_intents: 0,
            #[cfg(test)]
            graph_authority_visits: 0,
            #[cfg(test)]
            collected_test_pool: SemanticResourcePool::with_limit(COLLECTED_GRAPH_POOL_BYTES),
            #[cfg(test)]
            collected_test_transport_pending: false,
            #[cfg(test)]
            names_inspected: Cell::new(0),
            #[cfg(test)]
            view_log: Vec::new(),
            #[cfg(test)]
            arm_outcomes: Vec::new(),
            #[cfg(test)]
            initial_arming_window_ms_for_test: None,
            exit_taps: VecDeque::new(),
            exit_tap_overflow: 0,
            exit_taps_enabled: true,
        }
    }

    pub(super) fn cancellation_requested(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Marks the batches a pause cycle applies while the owned child is
    /// stopped: its records were held by that stop, and whatever they
    /// publish is attached before the child resumes.
    pub(crate) fn set_pause_owned_batch(&mut self, owned: bool) {
        self.pause_owned_batch = owned;
    }

    /// The capture's operator-stop flag: a live frame that sees it set
    /// defers its remaining work so the loop can end sooner (H-1).
    pub(crate) fn set_cancel_flag(&mut self, stop: crate::run::StopToken) {
        self.cancel_flag = Some(stop.into_inner());
    }

    pub(super) fn finish_start_capture_attempt<T>(
        &mut self,
        snapshot: StartPublicationSnapshot,
        result: Result<T>,
    ) -> Result<T> {
        match result {
            Ok(value) => {
                self.capture_facts.commit_stage()?;
                self.project_capture_facts();
                self.published_facts_revision = self.facts_revision;
                Ok(value)
            }
            Err(error) => {
                self.capture_facts.rollback_stage();
                self.restore_start_publication(snapshot);
                self.owned_initial_exec = None;
                self.settle_all_pending_loader_scans(
                    "a deferred loader memory scan was unresolved when capture start was cancelled",
                );
                record_object_skips(
                    &mut self.plan,
                    &self.counters.object_skips,
                    &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
                );
                Err(error)
            }
        }
    }

    /// Grants this engine's retained views (current and later admitted)
    /// the right to park their mount-table reads across passes, charged
    /// to `reserver`'s pool. Transient views (watch scans, probationary
    /// probes) are opened fresh per scan and never get the grant.
    pub(crate) fn set_mount_park_reserver(&mut self, reserver: SemanticResourceReserver) {
        for view in &self.views {
            view.grant_mount_table_parking(reserver.share());
        }
        self.mount_park_reserver = Some(reserver);
    }

    /// Whether the coordinator wired a mount-table park reserver into
    /// this engine (test seam for the N3 wiring).
    #[cfg(test)]
    pub(crate) fn mount_park_reserver_for_test(&self) -> bool {
        self.mount_park_reserver.is_some()
    }

    /// Performs the existing one-shot initial discovery pass.
    pub fn discover(
        args: &CaptureArgs,
        scope: &Scope,
        named_view: Option<ProcessView>,
    ) -> Result<Self> {
        discover_plan(args, scope, named_view, None)
    }

    /// [`Self::discover`] with the operator stop flag: teardown waits break
    /// early when it is set, so Ctrl-C during a busy-host discovery pass
    /// does not wait out the deferral budget.
    pub fn discover_with_cancel(
        args: &CaptureArgs,
        scope: &Scope,
        named_view: Option<ProcessView>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Self> {
        discover_plan(args, scope, named_view, Some(cancel))
    }

    pub fn plan(&self) -> &plan::AttachPlan {
        &self.plan
    }

    pub fn pinned(&self) -> &PinnedObjects {
        &self.pinned
    }

    pub fn discovery(&self) -> &render::DiscoveryEvidence {
        &self.discovery
    }

    /// The capture's `--exclude-module` records and inputs, for inventory
    /// presentation (which renders from the coordinator, not from this
    /// engine's projected `DiscoveryEvidence`).
    pub(crate) fn budget_excluded_snapshot(
        &self,
    ) -> (
        &[crate::discovery::scan::ExcludedRecord],
        &[std::path::PathBuf],
    ) {
        (self.budget.excluded(), self.budget.excludes())
    }

    /// Set the capture's `--forwarding-module` inputs on the engine
    /// budget (inventory path; the capture path sets it in
    /// `discover_plan`).
    pub(crate) fn set_forwarding(&mut self, forwarding: Vec<std::path::PathBuf>) {
        self.budget.set_forwarding(forwarding);
    }

    /// The capture's `--forwarding-module` inputs for evidence-time
    /// matching against mapped files.
    pub(crate) fn forwarding_inputs(&self) -> &[std::path::PathBuf] {
        self.budget.forwarding()
    }

    /// The capture's `--module` inputs for evidence-time matching
    /// against mapped files.
    pub(crate) fn module_inputs(&self) -> &[std::path::PathBuf] {
        &self.module_hints
    }

    pub(crate) fn retain_return_probe_admission(
        &mut self,
        admission: crate::uretprobe_hazard::ReturnProbeAdmission,
    ) {
        self.return_probe_admission = Some(admission);
    }

    pub fn start_session(
        &mut self,
        policy: CapturePolicy,
        ring_bytes: Option<u32>,
        backend: BackendSelection,
    ) -> Result<Session> {
        self.note_graph_inputs_mutated();
        self.start_session_with(policy, None, None, ring_bytes, backend)
    }

    pub(crate) fn start_owned_session(
        &mut self,
        policy: CapturePolicy,
        child: &mut OwnedChild,
        ring_bytes: Option<u32>,
        backend: BackendSelection,
    ) -> Result<Session> {
        self.note_graph_inputs_mutated();
        self.owned_run_pid = Some(child.pid());
        let generation = OwnedPauseGeneration::from_owned_child(child);
        self.start_session_with(policy, Some(generation), Some(child), ring_bytes, backend)
    }

    /// Arms every retained view's loader at capture start, staging the
    /// DISCOVERY ring after each view so the per-view locator scans, plan
    /// rebuilds and attaches never let it overflow (RB-2). Returns the first
    /// fatal arming error; the caller still runs its cleanup pass. A stop
    /// between views ends the pass early with the unvisited remainder as a
    /// named gap (not a fatal): staging already done persists for the drain.
    pub(super) fn arm_initial_views(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        stop_requested: &dyn Fn() -> bool,
    ) -> (Option<anyhow::Error>, InitialArmCounts) {
        // The initial set is the views retained when arming starts, by ID:
        // servicing discovery between arms (below) can admit and retire
        // views, so positions are re-derived per view instead of walked.
        let initial_ids: Vec<ProcessViewId> = self.views.iter().map(ProcessView::id).collect();
        self.startup_arms_attempted.clear();
        let views = initial_ids.len() as u64;
        let mut stale = 0u64;
        let mut attached = 0u64;
        let arms_before = self.loader_arms;
        let mut last_yield_ns: Option<u64> = None;
        let mut yielded_once = false;
        let mut visited_since_yield = 0u64;
        for (index, view_id) in initial_ids.iter().copied().enumerate() {
            if stop_requested() {
                let done = index as u64;
                let remaining = views.saturating_sub(done);
                self.mark_partial(
                    INITIAL_ARMING_SUBJECT,
                    &format!(
                        "capture stop arrived during initial loader arming after {done} of {views} views; {remaining} views not visited"
                    ),
                );
                return (
                    None,
                    self.initial_arm_counts(views, stale, arms_before, attached),
                );
            }
            let Some(position) = self.views.iter().position(|view| view.id() == view_id) else {
                stale = stale.saturating_add(1);
                continue;
            };
            if !self.views[position].still_the_same() {
                stale = stale.saturating_add(1);
                continue;
            }
            // Presented to the arm phase, whatever the outcome: the export
            // attach must treat this view as attempted (a failed arm keeps
            // its honest gap) and stamp only the never-presented remainder.
            self.startup_arms_attempted.insert(view_id);
            match self.arm_loader_or_partial(position, session, additions_allowed, pending_views) {
                Err(error) => {
                    return (
                        Some(error),
                        self.initial_arm_counts(views, stale, arms_before, attached),
                    );
                }
                Ok(changed) => {
                    if changed {
                        attached = attached.saturating_add(1);
                    }
                }
            }
            // Staged plus Engine-held never exceeds the shared allowance;
            // whatever does not fit waits in the ring for the next staging
            // call after the first batch (producer ring loss counts a real
            // ring overflow meanwhile).
            let held = self.discovery_held_len();
            if let Err(error) = session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held) {
                return (
                    Some(error),
                    self.initial_arm_counts(views, stale, arms_before, attached),
                );
            }
            visited_since_yield = visited_since_yield.saturating_add(1);
            // Arming every initial view can take seconds on a busy host;
            // a program that execs during that window must not wait for
            // the last arm. Between arms, service staged discovery with
            // one ordinary batch (records, loader scans, one inventory
            // tick); the remaining initial arms then continue. Exports
            // still attach only after every initial arm, in the caller's
            // order. Yields are rationed by visited views and wall time
            // so ambient churn cannot stretch arming without bound: at
            // the 256-view cap at most 32 batches interleave.
            let work_waiting = session.staged_discovery_len() > 0
                || !self.pending_discovery_records.is_empty()
                || !self.refresh_queue.is_empty()
                || !self.pending_loader_scans.is_empty();
            if work_waiting && !stop_requested() {
                let now_ns = crate::attach::monotonic_ns();
                let interval_due = match (last_yield_ns, now_ns) {
                    (Some(last), Some(now)) => {
                        now.saturating_sub(last) >= INITIAL_ARMING_YIELD_INTERVAL_NS
                    }
                    _ => true,
                };
                if !yielded_once
                    || (visited_since_yield >= INITIAL_ARMING_YIELD_VIEWS && interval_due)
                {
                    last_yield_ns = now_ns;
                    yielded_once = true;
                    visited_since_yield = 0;
                    if let Err(error) = self.service_discovery_during_initial_arming(session) {
                        return (
                            Some(error),
                            self.initial_arm_counts(views, stale, arms_before, attached),
                        );
                    }
                }
            }
        }
        (
            None,
            self.initial_arm_counts(views, stale, arms_before, attached),
        )
    }

    /// One ordinary discovery batch serviced between initial loader arms:
    /// pull one bounded quantum within the shared allowance and apply it
    /// exactly like a live frame batch (dispatch, deferred loader scans,
    /// one inventory tick). A transport failure applies the pulled prefix
    /// with a gap instead of aborting the arming, like a backlog pass.
    pub(super) fn service_discovery_during_initial_arming(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<()> {
        let budget = Cell::new(self.shared_allowance_remaining(session, 0));
        let (records, malformed) = match Self::collect_discovery_records_budgeted(
            session,
            &budget,
            LIVE_DISCOVERY_DRAIN_QUANTUM,
        ) {
            Ok((records, malformed, _)) => (records, malformed),
            Err(error) => {
                let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                let pulled = incomplete.records;
                let pulled_malformed = incomplete.malformed;
                self.mark_partial(
                    "live discovery transport",
                    &format!(
                        "discovery transport unavailable: dequeue failed after {} records ({} malformed); prefix applied",
                        pulled.len(),
                        pulled_malformed
                    ),
                );
                (pulled, pulled_malformed)
            }
        };
        // A live frame, like the capture loops run: the frame budget and
        // its starvation bound apply, so a full refresh queue parked
        // behind pressure rotation cannot block the inventory tick for
        // the whole arming window the way an unframed batch would
        // (tick_blocked with no starved escape outside a live frame).
        self.with_live_frame(|engine| engine.apply_discovery_batch(session, records, malformed))?;
        Ok(())
    }

    /// Aggregate the initial-arm counts: attempted arms are the
    /// `loader_arms` delta (gated views never increment it), so gated
    /// views are the remainder after stale and attempted ones.
    pub(super) fn initial_arm_counts(
        &self,
        views: u64,
        stale: u64,
        arms_before: u64,
        attached: u64,
    ) -> InitialArmCounts {
        let attempted = self.loader_arms.saturating_sub(arms_before);
        let gated = views.saturating_sub(stale).saturating_sub(attempted);
        InitialArmCounts {
            views,
            gated,
            attempted,
            attached,
        }
    }

    /// `p11scope: timing: startup …` marker lines (startup T1): one
    /// `-v`-only line per initial-start segment, so the silent middle is
    /// named. Missing clock samples render as `n/a`, never zero.
    pub(super) fn startup_segment_line(segment: &'static str, elapsed_ms: Option<u64>) -> String {
        match elapsed_ms {
            Some(ms) => format!("p11scope: timing: startup {segment}={ms}ms"),
            None => format!("p11scope: timing: startup {segment}=n/a"),
        }
    }

    /// The loader-arming marker with per-arm aggregate counts.
    pub(super) fn startup_arming_line(
        elapsed_ms: Option<u64>,
        views: u64,
        gated: u64,
        attempted: u64,
        attached: u64,
    ) -> String {
        let ms = match elapsed_ms {
            Some(ms) => format!("{ms}ms"),
            None => "n/a".to_string(),
        };
        format!(
            "p11scope: timing: startup loader_arming={ms} views={views} gated={gated} attempted={attempted} attached={attached}"
        )
    }

    /// The post-ready arming-window line (startup B4, `-v`-only): names the
    /// window between the `capturing:` line and the end of initial arming,
    /// with the measured milliseconds and the uncounted-calls disclosure.
    /// The JSON report carries the same window as its counted
    /// `initial loader arming` gap (projected to the closed
    /// `discovery unavailable` reason); this line keeps the milliseconds.
    pub(super) fn startup_post_ready_window_line(window_ms: u64) -> String {
        format!(
            "p11scope: post-ready arming window: initial loader arming finished {window_ms}ms after capturing:; calls made before a provider armed were not counted"
        )
    }

    pub(super) fn start_session_with(
        &mut self,
        policy: CapturePolicy,
        mut pause_generation: Option<OwnedPauseGeneration>,
        owned_child: Option<&OwnedChild>,
        ring_bytes: Option<u32>,
        backend: BackendSelection,
    ) -> Result<Session> {
        if let Some(mode) = policy.counter_mode() {
            self.preflight_counter_start(mode, self.plan.slots.len())?;
        }
        self.seed_initial_cgroup_views();
        let snapshot = self.begin_start_capture_attempt()?;
        // Counter captures re-admit the discovery plan under the endpoint
        // budget and prepare banks through the standard start chain; a
        // failure below restores the pre-attempt plan.
        let counter = Self::counter_spec_for_startup(
            policy,
            self.counter_preflight_cpus(),
            self.counter_reserver(),
        )?;
        let counter_budget = if counter.is_some() {
            let mode = policy
                .counter_mode()
                .expect("counter spec implies counter policy");
            let budget = Self::counter_start_budget(mode, self.counter_preflight_cpus())?;
            // Discovery lowers a Detailed plan, so manifest inputs
            // arrive with argument-read authority the Counters
            // policy refuses. The shared helper sheds that
            // authority counters never use, keeping identities and
            // names; the budget refuses before any mutation, so a
            // refusal leaves the plan untouched.
            self.plan
                .admit_counters_under_budget(budget)
                .map_err(|refusal| anyhow!("{refusal}"))?;
            self.plan_rebuild_stable = false;
            Some(budget)
        } else {
            None
        };
        let retained_scope = self.scope.clone();
        let named = matches!(retained_scope, Scope::Pid(_));
        let scope = &retained_scope;
        let admission = self.return_probe_admission.clone();
        // 6.14 Option B: the kernel exe-identity read arms exactly when
        // the engine armed extensive mode under a Detailed policy;
        // a counter policy never forwards the bit even if the engine
        // was armed. Hoisted: the closure below cannot borrow `self`
        // while `start_retained_with` holds it.
        let track_short_lived = self.extensive.enabled() && policy.allows_track_short_lived();
        // Startup markers (T1): one clock-difference closure for the
        // segment lines below; missing samples render as `n/a` there.
        let ms = |start: Option<u64>, end: Option<u64>| match (start, end) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        let session_start_ns = crate::attach::monotonic_ns();
        let mut session =
            match start_retained_with(self, named, process::stale_view_ids, |plan, pinned| {
                Session::start_for_capture(
                    plan,
                    scope,
                    pinned,
                    policy,
                    pause_generation.take(),
                    ring_bytes,
                    owned_child,
                    backend,
                    counter.as_ref(),
                    admission.clone(),
                    track_short_lived,
                )
            }) {
                Ok(session) => session,
                Err(error) => {
                    return self.finish_start_capture_attempt(snapshot, Err(error));
                }
            };
        // Session-start wall is dominated by BPF program loading, so it is
        // named by the segment marker only: charging it to a stage span
        // would mis-attribute load time to the discovery-batch totals.
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_segment_line(
                    "session_start",
                    ms(session_start_ns, crate::attach::monotonic_ns())
                )
            );
        }
        if let Some(budget) = counter_budget
            && let Err(error) = self.restore_counters_policy_after_retain(budget)
        {
            return self.finish_start_capture_attempt(snapshot, Err(error));
        }
        self.record_session_lifecycle_tracking(&session);
        let result = (|| {
            // Lifecycle producers have been live since the load, and the
            // static attach can take seconds: stage what they produced
            // before the per-view phases add more (RB-2), within the
            // shared allowance the Engine still holds nothing of.
            let held = self.discovery_held_len();
            let initial_stage_start = crate::attach::monotonic_ns();
            session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held)?;
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_segment_line(
                        "initial_stage",
                        ms(initial_stage_start, crate::attach::monotonic_ns())
                    )
                );
            }
            // Startup T3: a non-owned start returns here, with the loader
            // arming, exports, backlog drain and first publication pending
            // past the ready line (`complete_initial_arming`, called by the
            // capture loops). Owned starts keep everything below inline:
            // the pre-exec arming must finish before the barrier releases.
            if owned_child.is_none() {
                // Counter bank staging stays in the start: the counter
                // session refuses to run without it, and it is not
                // per-view work.
                if policy.counter_mode().is_some() {
                    self.stage_counter_initial(&mut session)?;
                }
                self.initial_arming_pending = true;
                return Ok(session);
            }
            let mut additions_allowed = true;
            let mut records = Vec::new();
            let mut pending_views = PendingViewRetirements::new();
            let mut closure = PauseClosure::new(true);
            let owned_generation = owned_child.map(OwnedChild::generation);
            let arming_start = crate::attach::monotonic_ns();
            let Some(child) = owned_child else {
                unreachable!("non-owned starts return before loader arming");
            };
            let owned_prearmed = matches!(
                self.arm_owned_loader_before_release(
                    child,
                    &mut session,
                    &mut additions_allowed,
                    &mut pending_views,
                )?,
                OwnedLoaderPrearmOutcome::Armed
            );
            // One initial-set context per owned run, armed or not.
            if let Some(view) = self
                .views
                .iter()
                .find(|view| view.pid() == child.pid())
                .map(ProcessView::id)
            {
                self.record_loader_arm(view, true);
            }
            // The initial set's timing gap is stated once, by
            // `loader_discovery.initial_set_capture`: publishing it as a
            // "discovery unavailable" skip too counted one fact twice and
            // named nothing that was unavailable.
            let arming_counts = InitialArmCounts {
                views: 1,
                gated: 0,
                attempted: 1,
                attached: u64::from(owned_prearmed),
            };
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_arming_line(
                        ms(arming_start, crate::attach::monotonic_ns()),
                        arming_counts.views,
                        arming_counts.gated,
                        arming_counts.attempted,
                        arming_counts.attached
                    )
                );
            }
            #[cfg(test)]
            crate::first_use_probe::discovery_loss(
                crate::first_use_probe::DiscoveryStage::LoaderArmingFinished,
                &session,
            );
            let exports_start = crate::attach::monotonic_ns();
            // The owned prearm presented exactly the owned child; every
            // other current view skipped arming and is a stamp candidate.
            self.startup_arms_attempted.clear();
            if let Some(view) = self.views.iter().find(|view| view.pid() == child.pid()) {
                self.startup_arms_attempted.insert(view.id());
            }
            self.attach_initial_exports(
                &mut session,
                &mut additions_allowed,
                &mut pending_views,
                &mut closure,
            );
            // Counter captures stage banks where Detailed flows attach
            // initial exports (inert for counter policies).
            if policy.counter_mode().is_some() {
                self.stage_counter_initial(&mut session)?;
            }
            // Stage what the export attach let accumulate; the first
            // batch applies it in ring order (RB-2). Anything past the
            // shared allowance waits in the ring for the next staging
            // call after that batch.
            let held = self.discovery_held_len();
            session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held)?;
            if owned_prearmed && let Some(generation) = owned_generation {
                self.mark_owned_selection_pending(generation);
            }
            // No stage span here: the export attach records its own
            // Attach spans inside, and stages never overlap.
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_segment_line(
                        "initial_exports",
                        ms(exports_start, crate::attach::monotonic_ns())
                    )
                );
            }
            #[cfg(test)]
            crate::first_use_probe::discovery_loss(
                crate::first_use_probe::DiscoveryStage::InitialExportsFinished,
                &session,
            );
            // The cleanup pass's nested pulls share one budget seeded
            // from the shared allowance after all staging settled.
            let nested_budget = Cell::new(self.shared_allowance_remaining(&session, records.len()));
            let mut collect =
                |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
            let backlog_start = crate::attach::monotonic_ns();
            self.process_discovery_records(
                &mut session,
                &mut records,
                &mut pending_views,
                &mut additions_allowed,
                &mut collect,
                &mut closure,
            )?;
            record_object_skips(
                &mut self.plan,
                &self.counters.object_skips,
                &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
            );
            self.publish_current_capture_facts()?;
            // No stage span here: the batch records its own spans inside,
            // and stages never overlap.
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_segment_line(
                        "initial_backlog",
                        ms(backlog_start, crate::attach::monotonic_ns())
                    )
                );
            }
            Ok(session)
        })();
        let session = match self.finish_start_capture_attempt(snapshot, result) {
            Ok(session) => session,
            // A failed start drops the witness: no verdict, and no stale
            // live witness survives for a later retry.
            Err(error) => {
                self.prearm_witness_live = None;
                return Err(error);
            }
        };
        // P-C phase 2 (§6.2): finalize after attach, before the return
        // (hence before the ready line). Owned `run` drops it inert.
        let finalize_start = crate::attach::monotonic_ns();
        self.finalize_prearm_witness(owned_child.is_some());
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_segment_line(
                    "finalize_prearm",
                    ms(finalize_start, crate::attach::monotonic_ns())
                )
            );
        }
        Ok(session)
    }

    /// Startup T3: finishes a non-owned start. Wide scopes (`--system`,
    /// `--cgroup`) call this after the ready line; `--pid` calls it before
    /// the ready line, so it has no post-ready window. Runs exactly the
    /// moved start block — initial loader arming, the initial exports
    /// attach, the second discovery staging, the backlog cleanup pass and
    /// the first publication — with three semantic conversions: a fatal
    /// arm error or any other `Err` from the block degrades to a named
    /// `initial loader arming` PARTIAL gap instead of failing the capture,
    /// a stop between views ends the arming early with the unvisited
    /// remainder as a counted gap, and a clean wide-scope completion
    /// names its post-ready arming window as a counted gap only when the
    /// window measures above zero milliseconds and the completion added
    /// counting coverage (a new plan slot), whose calls before it attached
    /// were not counted. No-op
    /// unless a non-owned start pended (owned starts arm inline and
    /// never pend). The capture loops call this around the ready line
    /// and before the first tick, then re-sync their plan consumers: the
    /// cleanup pass can change the plan silently, with no plan-changed
    /// tick to carry it.
    pub(crate) fn complete_initial_arming(
        &mut self,
        session: &mut dyn EngineSession,
        stop_requested: &dyn Fn() -> bool,
    ) -> Result<()> {
        if !self.initial_arming_pending {
            return Ok(());
        }
        self.initial_arming_pending = false;
        // Startup markers (T1): the same clock-difference shape as the
        // start; missing samples render as `n/a` there.
        let ms = |start: Option<u64>, end: Option<u64>| match (start, end) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        // Coverage added by the completion is judged against the plan as
        // it stands now: a slot appearing only during the completion was
        // not counting calls before it appeared.
        let slots_before: BTreeSet<(u32, PinnedObjectId, u64)> = self
            .plan
            .slots
            .iter()
            .map(|slot| (slot.index, slot.object, slot.file_offset))
            .collect();
        let mut additions_allowed = true;
        let mut records = Vec::new();
        let mut pending_views = PendingViewRetirements::new();
        // `PauseClosure` lives exactly here, as it did inside the start's
        // result closure: nothing outside this block consumes it (the
        // start's owned half keeps its own, and the tick paths build
        // theirs per pass).
        let mut closure = PauseClosure::new(true);
        let arming_start = crate::attach::monotonic_ns();
        let (fatal, arming_counts) = self.arm_initial_views(
            &mut *session,
            &mut additions_allowed,
            &mut pending_views,
            stop_requested,
        );
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_arming_line(
                    ms(arming_start, crate::attach::monotonic_ns()),
                    arming_counts.views,
                    arming_counts.gated,
                    arming_counts.attempted,
                    arming_counts.attached
                )
            );
        }
        #[cfg(test)]
        crate::first_use_probe::discovery_loss(
            crate::first_use_probe::DiscoveryStage::LoaderArmingFinished,
            &*session,
        );
        // The fatal arm moves out of `fatal` below; the window gap needs
        // the outcome afterwards.
        let arm_failed = fatal.is_some();
        // The arming window ends when the export attach settles: after that
        // every initial provider's hooks are live. The discovery staging
        // below is bookkeeping a provider call cannot race, so it stays
        // outside the window. Stays `None` on the fatal path, which files
        // its own gap instead.
        let mut armed_ns: Option<u64> = None;
        if fatal.is_none() {
            let exports_start = crate::attach::monotonic_ns();
            // The return (whether any hook newly attached) does not gate
            // the B4 window gap below: export hooks detect publication,
            // they count no calls, so only an added plan slot names it.
            self.attach_initial_exports(
                &mut *session,
                &mut additions_allowed,
                &mut pending_views,
                &mut closure,
            );
            armed_ns = crate::attach::monotonic_ns();
            // Stage what the export attach let accumulate; the first
            // batch applies it in ring order (RB-2). Anything past the
            // shared allowance waits in the ring for the next staging
            // call after that batch.
            let held = self.discovery_held_len();
            if let Err(error) = session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held) {
                self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
            }
            // No stage span here: the export attach records its own
            // Attach spans inside, and stages never overlap.
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_segment_line(
                        "initial_exports",
                        ms(exports_start, crate::attach::monotonic_ns())
                    )
                );
            }
        } else if let Some(error) = fatal {
            self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
        }
        #[cfg(test)]
        crate::first_use_probe::discovery_loss(
            crate::first_use_probe::DiscoveryStage::InitialExportsFinished,
            &*session,
        );
        // The cleanup pass's nested pulls share one budget seeded
        // from the shared allowance after all staging settled.
        let nested_budget = Cell::new(self.shared_allowance_remaining(session, records.len()));
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        let backlog_start = crate::attach::monotonic_ns();
        if let Err(error) = self.process_discovery_records(
            &mut *session,
            &mut records,
            &mut pending_views,
            &mut additions_allowed,
            &mut collect,
            &mut closure,
        ) {
            self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
        }
        // Startup B4: a clean wide-scope post-ready completion names its
        // arming window as a counted gap only when the completion added
        // counting coverage — a plan slot that appeared during it —
        // because calls reaching that slot before it attached were not
        // counted. Newly attached dynamic export hooks alone file no gap:
        // they detect provider publication, they count no calls, and every
        // counting probe was already live since session start — demanding
        // a gap for them marked every quiet wide-scope capture PARTIAL
        // over calls that were all counted. A completion that added no
        // slot (the common quiet case: every provider already counted
        // from the start) files no gap. Pid scope completes before the
        // ready line, so it has no window. Judged here, after the
        // backlog, so slots the cleanup pass added count too; a stop,
        // staging or backlog failure already filed this subject above, so
        // the window stays unfiled then.
        if !arm_failed && !matches!(self.scope, Scope::Pid(_)) {
            #[cfg(test)]
            let window_ms = self
                .initial_arming_window_ms_for_test
                .or_else(|| ms(arming_start, armed_ns))
                .filter(|window| *window > 0);
            #[cfg(not(test))]
            let window_ms = ms(arming_start, armed_ns).filter(|window| *window > 0);
            let slot_added =
                self.plan.slots.iter().any(|slot| {
                    !slots_before.contains(&(slot.index, slot.object, slot.file_offset))
                });
            if slot_added
                && let Some(window_ms) = window_ms
                && !self
                    .counters
                    .object_skips
                    .iter()
                    .any(|skip| skip.subject == INITIAL_ARMING_SUBJECT)
            {
                self.mark_partial(
                    INITIAL_ARMING_SUBJECT,
                    &format!(
                        "initial loader arming finished {window_ms}ms after the capturing: line; calls made before a provider armed were not counted"
                    ),
                );
                if crate::run::capture_diagnostics_on() {
                    eprintln!("{}", Self::startup_post_ready_window_line(window_ms));
                }
            }
        }
        record_object_skips(
            &mut self.plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
        if let Err(error) = self.publish_current_capture_facts() {
            self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
        }
        // No stage span here: the batch records its own spans inside,
        // and stages never overlap.
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_segment_line(
                    "initial_backlog",
                    ms(backlog_start, crate::attach::monotonic_ns())
                )
            );
        }
        Ok(())
    }
}

#[cfg(test)]
impl Engine {
    /// Seed one retained scan input holding several scanned
    /// modules under real scan-style pins (multi-view fixtures).
    pub(crate) fn seed_scan_input_for_test_multi(
        &mut self,
        modules: Vec<crate::discovery::scan::ScannedModule>,
    ) {
        let (pins, skipped) = crate::discovery::identity::pin_scanned_objects(
            std::process::id(),
            &modules,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .expect("scan pinning succeeds");
        assert!(skipped.is_empty(), "{skipped:?}");
        self.seed_scan_input_for_test(modules, pins);
    }

    /// Seed one retained scan input (the per-view scan state passes
    /// maintain), for tests of consumers that must read current
    /// scan state rather than the creation-time module snapshot.
    pub(crate) fn seed_scan_input_for_test(
        &mut self,
        modules: Vec<crate::discovery::scan::ScannedModule>,
        pins: PinnedObjects,
    ) {
        let view = modules
            .first()
            .map(|module| module.view)
            .expect("seeded scan input names its view");
        self.scan_inputs.insert(
            view,
            ScanInput {
                modules,
                pins,
                counters: DiscoveryCounters::default(),
            },
        );
    }

    /// A blank engine for cross-module tests that cannot name the private
    /// constructor: pid scope on the test process, no views, no requests.
    pub(crate) fn empty_for_test() -> Self {
        Self::empty()
    }
}
