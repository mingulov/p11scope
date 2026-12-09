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

/// Named gap for the startup initial loader arming (T3): every completion
/// path — a fatal arm, a stop, a staging/backlog/publish failure, and the
/// clean post-ready window — files under this one subject.
pub(super) const INITIAL_ARMING_SUBJECT: &str = "initial loader arming";

/// Minimum spacing between discovery batches serviced between initial
/// loader arms: a late provider arriving during post-ready arming is
/// admitted within about this long of its record instead of waiting for
/// the whole initial set, while one arm's fixed costs stay amortized
/// between batches. Provisional — ratify by measurement.
pub(super) const INITIAL_ARMING_YIELD_INTERVAL_NS: u64 = 250_000_000;

/// Minimum initial views visited between discovery batches serviced
/// during initial arming (the first batch is unrationed): bounds how far
/// ambient churn can stretch the arming window — at the 256-view cap at
/// most 32 batches interleave — while a late provider still waits at
/// most a few arms. Provisional — ratify by measurement.
pub(super) const INITIAL_ARMING_YIELD_VIEWS: u64 = 8;

#[derive(Debug, Clone, Default)]
pub(super) struct CaptureFacts {
    pub(super) next_module_id: u32,
    pub(super) module_ids: BTreeMap<PinnedTimingKey, plan::ModuleId>,
    pub(super) module_keys: BTreeMap<plan::ModuleId, PinnedTimingKey>,
    pub(super) history: CaptureHistory,
    pub(super) staged: Option<CaptureHistory>,
    /// Open pin-omission windows (one per filed planned-object gap,
    /// first filing wins per history key and object): each settles at
    /// capture end with proof or stands as its skip.
    pub(super) pin_omission_windows: Vec<PinOmissionWindow>,
    /// Pre-stage window snapshot for the capture-start transaction:
    /// a failed start attempt voids its windows (and any rejoin or
    /// loss-latch observation its staged merges made) on rollback.
    pub(super) staged_omissions: Option<Vec<PinOmissionWindow>>,
    /// Omissions proven healed at capture end, published as notes.
    pub(super) settled_pin_omission_notes: Vec<render::PinOmissionNote>,
}

/// One observed post-omission pinning: when a committed-state
/// observation saw the baseline file pinned, with its full opened
/// identity.
#[derive(Debug, Clone)]
pub(super) struct PinRejoin {
    pub(super) ns: u64,
    pub(super) timing: PinnedTimingKey,
}

pub(super) const OFFLINE_SELECTION_LOSS_REASON: &str =
    "offline interface selection helper reported incomplete evidence";

pub(super) fn manifest_acquisition_label(acquisition: &Acquisition) -> String {
    match acquisition {
        Acquisition::Ok => "ok".into(),
        Acquisition::Absent => "absent".into(),
        Acquisition::Empty => "empty".into(),
        Acquisition::Error { detail } => format!("error: {detail}"),
    }
}

impl CaptureFacts {
    pub(super) fn can_record_selection(&self, tuple: &LiveSelectionTuple) -> bool {
        let selections = &self.visible_history().selections;
        selections.iter().any(|known| {
            known.module == tuple.module
                && known.request == tuple.request
                && known.rv == tuple.rv
                && known.result == tuple.result
                && known.inventory_matches == tuple.inventory_matches
                && known.authority == tuple.authority
        }) || selections.len() < MAX_LIVE_SELECTION_TUPLES
    }

    pub(super) fn can_record_selection_claim(&self, tuple: &LiveSelectionTuple) -> bool {
        self.can_record_selection(&LiveSelectionTuple {
            authority: SelectionAuthority::SelectionCountOnly,
            ..tuple.clone()
        })
    }

    pub(super) fn begin_stage(&mut self) -> Result<()> {
        if self.staged.is_some() {
            bail!("capture-fact transaction is already active");
        }
        self.staged = Some(self.history.clone());
        self.staged_omissions = Some(self.pin_omission_windows.clone());
        Ok(())
    }

    pub(super) fn commit_stage(&mut self) -> Result<()> {
        self.history = self
            .staged
            .take()
            .ok_or_else(|| anyhow!("capture-fact transaction is not active"))?;
        self.staged_omissions = None;
        Ok(())
    }

    pub(super) fn rollback_stage(&mut self) {
        self.staged = None;
        // Windows ride the same transaction as their skips: a failed
        // attempt's windows vanish with its staged history, and any
        // rejoin or loss-latch observation its staged merges made is
        // voided with them. Restore files fresh windows after this.
        if let Some(saved) = self.staged_omissions.clone() {
            self.pin_omission_windows = saved;
        }
    }

    pub(super) fn visible_history(&self) -> &CaptureHistory {
        self.staged.as_ref().unwrap_or(&self.history)
    }

    pub(super) fn visible_history_mut(&mut self) -> &mut CaptureHistory {
        self.staged.as_mut().unwrap_or(&mut self.history)
    }

    pub(super) fn replace_visible_history(&mut self, history: CaptureHistory) {
        if self.staged.is_some() {
            self.staged = Some(history);
        } else {
            self.history = history;
        }
    }

    /// Retains only the finite, address-free selection tuple. Returns true
    /// when either the tuple or its exact alias set exceeded the capture bound.
    pub(super) fn record_selection(
        &mut self,
        tuple: LiveSelectionTuple,
        matches_truncated: bool,
    ) -> bool {
        record_selection_in(self.visible_history_mut(), tuple, matches_truncated)
    }
}

impl CaptureFacts {
    pub(super) fn record_selection_loss(&mut self, reason: &str) {
        insert_selection_loss(self.visible_history_mut(), reason);
    }

    /// Observes heals for open omission windows against committed
    /// plan and pins: records the first post-omission pinning of each
    /// baseline identity (file-bound timing match: any pin whose full
    /// opened identity equals the baseline, under whatever object id a
    /// remint or rebuild minted — numeric ids are never consulted, so
    /// id reuse cannot settle a window), refreshes the last-seen entry
    /// set while the row is still planned, latches any loss-surface
    /// drift, and latches any module re-key. Runs at live commits
    /// (`finalize_candidate`, after the canonical swap), projection
    /// merges over committed state, and once more at settle, so the
    /// final committed state is always observed. Never at candidate
    /// construction (the candidate store is uncommitted: refused,
    /// deferred or trial candidates must leave no positive proof),
    /// initial build (no window can predate the first merge), or start
    /// rollback (the restored state is previously-swept state, and
    /// failed-attempt windows are voided by the rollback itself).
    pub(super) fn observe_pin_rejoins(&mut self, plan: &plan::AttachPlan, pinned: &PinnedObjects) {
        if self.pin_omission_windows.is_empty() {
            return;
        }
        let now = crate::attach::monotonic_ns().unwrap_or(0);
        // Direct field read (not `visible_history()`): disjoint from the
        // windows below, so both borrows coexist.
        let history = self.staged.as_ref().unwrap_or(&self.history);
        for window in &mut self.pin_omission_windows {
            if let Some(module) = plan
                .modules
                .iter()
                .find(|module| module.id == window.provenance.module_id)
            {
                let entries_now: BTreeSet<(String, String)> = module
                    .skipped
                    .iter()
                    .map(|skip| (skip.subject.clone(), skip.reason.clone()))
                    .collect();
                if entries_now != window.entries_skipped {
                    window.loss_moved = true;
                }
                window.last_seen_entries_skipped = entries_now;
                if window.provenance.key.is_some_and(|key| module.key != key) {
                    window.key_stable = false;
                }
            }
            // Sticky surfaces are always observable (retirement cannot
            // withdraw them): any drift from the filing snapshot latches.
            let skips_now: BTreeMap<DecodedOccurrence, Skipped> = history
                .skips
                .iter()
                .filter(|(occurrence, _)| occurrence.module() == window.provenance.module_id)
                .map(|(occurrence, skip)| (occurrence.clone(), skip.clone()))
                .collect();
            if skips_now != window.history_skips {
                window.loss_moved = true;
            }
            if history.refusals.get(&window.provenance.module_id) != window.refusal.as_ref() {
                window.loss_moved = true;
            }
            if history.lowerings.get(&window.provenance.module_id) != window.lowering.as_ref() {
                window.loss_moved = true;
            }
            match &window.baseline {
                OmissionBaseline::Unprovable => {}
                OmissionBaseline::Identity(identity) => {
                    let (rejoin, diverged) = observe_baseline_identity(pinned, identity, now);
                    if window.rejoined.is_none() {
                        window.rejoined = rejoin;
                    }
                    window.identity_diverged |= diverged;
                }
                OmissionBaseline::DroppedSlot { slot, module } => {
                    let (rejoin, diverged) = observe_baseline_identity(pinned, slot, now);
                    if window.rejoined.is_none() {
                        window.rejoined = rejoin;
                    }
                    window.identity_diverged |= diverged;
                    let (module_rejoin, module_diverged) =
                        observe_baseline_identity(pinned, module, now);
                    if window.module_rejoined.is_none() {
                        window.module_rejoined = module_rejoin;
                    }
                    window.identity_diverged |= module_diverged;
                }
            }
        }
    }
}

/// Observes one baseline identity against `pinned`: the full opened
/// identity of any pin equal to `baseline`, if one is pinned now, plus
/// whether any pin names the baseline file's maps key with a different
/// identity (the file diverged mid-window). File-bound: object ids are
/// never consulted, so a remint or rebuild that mints a fresh id for
/// the same file still matches, and a different file under a reused id
/// cannot. Mount ids compare only within their boundary (a resolved id
/// never equals an unresolvable zero): straddling fails closed.
pub(super) fn observe_baseline_identity(
    pinned: &PinnedObjects,
    baseline: &PinnedTimingKey,
    now: u64,
) -> (Option<PinRejoin>, bool) {
    let mut rejoin = None;
    let mut diverged = false;
    for summary in pinned.pinned() {
        let Some(timing) = pinned.owned_timing_key(summary.id) else {
            continue;
        };
        if timing == *baseline {
            if rejoin.is_none() {
                rejoin = Some(PinRejoin { ns: now, timing });
            }
        } else if timing.maps_key() == baseline.maps_key() {
            diverged = true;
        }
    }
    (rejoin, diverged)
}

impl CaptureFacts {
    /// Records one filed pin-omission gap's window: resolves the
    /// identity baseline and snapshots the module's loss surfaces from
    /// the committing plan plus the visible history. First filing wins
    /// per (history key, object, slot): a re-filed omission keeps its
    /// earliest window (the longest and strictest), while a second
    /// object sharing the path records separately, so their shared
    /// history entry settles only when every object proves out.
    ///
    /// `pin_baseline` is the same-generation live pin timing the filing
    /// site holds, if any (S4/S5: the committed pin; dropped-slot: the
    /// live slot pin): same-generation object lookups are exact, so it
    /// is used directly. Module windows without one resolve through the
    /// stable module registry (S1/S2/S3); orphan slots without one are
    /// unprovable.
    pub(super) fn record_pin_omission(
        &mut self,
        plan: &plan::AttachPlan,
        provenance: PinGapProvenance,
        skip: &Skipped,
        pin_baseline: Option<PinnedTimingKey>,
        dropped_slot: bool,
    ) {
        let history_key = scan_gap_key(skip);
        if self.pin_omission_windows.iter().any(|known| {
            known.history_key == history_key
                && known.provenance.object == provenance.object
                && known.provenance.slot_index == provenance.slot_index
        }) {
            return;
        }
        let baseline = if dropped_slot {
            match (
                pin_baseline,
                self.module_keys.get(&provenance.module_id).cloned(),
            ) {
                (Some(slot), Some(module)) => OmissionBaseline::DroppedSlot { slot, module },
                _ => OmissionBaseline::Unprovable,
            }
        } else if provenance.slot_index.is_some() {
            // Orphan slot: only a same-generation live pin proves the
            // file; the module registry never names slots.
            match pin_baseline {
                Some(identity) => OmissionBaseline::Identity(identity),
                None => OmissionBaseline::Unprovable,
            }
        } else if let Some(identity) = pin_baseline {
            // S4: the committed pin is the freshest pre-omission
            // observation of the file.
            OmissionBaseline::Identity(identity)
        } else {
            // S1/S2/S3-module: the stable module registry's first-seen
            // key. Stable ids are bijective with timing keys
            // (`resolve_module_id` bails on conflict; ids are never
            // reused for another file), so the lookup cannot name the
            // wrong file — at worst a stale one, which fails closed
            // (the rejoin must equal it exactly).
            match self.module_keys.get(&provenance.module_id).cloned() {
                Some(identity) => OmissionBaseline::Identity(identity),
                None => OmissionBaseline::Unprovable,
            }
        };
        let history = self.visible_history();
        let entries_skipped: BTreeSet<(String, String)> = plan
            .modules
            .iter()
            .find(|module| module.id == provenance.module_id)
            .map(|module| {
                module
                    .skipped
                    .iter()
                    .map(|skip| (skip.subject.clone(), skip.reason.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let history_skips: BTreeMap<DecodedOccurrence, Skipped> = history
            .skips
            .iter()
            .filter(|(occurrence, _)| occurrence.module() == provenance.module_id)
            .map(|(occurrence, skip)| (occurrence.clone(), skip.clone()))
            .collect();
        let refusal = history.refusals.get(&provenance.module_id).cloned();
        let lowering = history.lowerings.get(&provenance.module_id).cloned();
        self.pin_omission_windows.push(PinOmissionWindow {
            provenance,
            history_key,
            omitted_ns: crate::attach::monotonic_ns().unwrap_or(0),
            baseline,
            entries_skipped: entries_skipped.clone(),
            history_skips,
            refusal,
            lowering,
            loss_moved: false,
            identity_diverged: false,
            rejoined: None,
            module_rejoined: None,
            last_seen_entries_skipped: entries_skipped,
            key_stable: true,
        });
    }

    /// Files one live-candidate omission gap: records its settlement
    /// window and stages the skip. Single filing point for all
    /// live-candidate omission sites, so recording can never drift from
    /// filing between the module and slot loops. `pin_baseline` is the
    /// committed pin timing the Engine site holds (S4/S5).
    pub(super) fn file_pin_omission_gap(
        &mut self,
        plan: &plan::AttachPlan,
        provenance: PinGapProvenance,
        skip: Skipped,
        gaps: &mut Vec<Skipped>,
        pin_baseline: Option<PinnedTimingKey>,
    ) {
        self.record_pin_omission(plan, provenance, &skip, pin_baseline, false);
        gaps.push(skip);
    }

    pub(super) fn invalidate_discovery_proofs(
        &mut self,
        modules: impl IntoIterator<Item = plan::ModuleId>,
        fallbacks: impl IntoIterator<Item = (u32, u32)>,
    ) {
        let mut history = self.visible_history().clone();
        for module in modules {
            let was_corroborated = history
                .modules
                .get(&module)
                .is_some_and(|snapshot| snapshot.corroborated);
            // Revoking a *derived* corroboration is exactly dropping its
            // subtraction: the module is a manifest module the plan reports as
            // uncorroborated, so the latched base already counts it. Only a
            // proof the base never counted — one the plan itself called
            // corroborated — becomes a new gap.
            let derived = history.recorroborated.remove(&module).is_some();
            if history.corroboration_tombstones.insert(module) && was_corroborated && !derived {
                history.uncorroborated_tombstones =
                    history.uncorroborated_tombstones.saturating_add(1);
            }
            if let Some(snapshot) = history.modules.get_mut(&module) {
                snapshot.corroborated = false;
                snapshot.corroboration = vec!["uncorroborated"];
            }
        }
        for fallback in fallbacks {
            history.fallback_tombstones.insert(fallback);
            history.fallbacks.remove(&fallback);
        }
        self.replace_visible_history(history);
    }

    pub(super) fn resolve_module_id(&mut self, key: &PinnedTimingKey) -> Result<plan::ModuleId> {
        if let Some(id) = self.module_ids.get(key).copied() {
            if self.module_keys.get(&id) != Some(key) {
                bail!("capture module identity registry is not bijective");
            }
            return Ok(id);
        }
        let id = plan::ModuleId(self.next_module_id);
        let next = self
            .next_module_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("capture module ID space exhausted"))?;
        if self.module_keys.contains_key(&id) {
            bail!("capture module ID {id:?} was already allocated");
        }
        self.module_ids.insert(key.clone(), id);
        self.module_keys.insert(id, key.clone());
        self.next_module_id = next;
        Ok(id)
    }

    pub(super) fn bind_plan_module_ids(
        &mut self,
        candidate: &mut plan::AttachPlan,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        pinned: &PinnedObjects,
    ) -> Result<Vec<SlotBindingLoss>> {
        let mut stable_by_object = BTreeMap::new();
        for object in modules
            .iter()
            .map(|module| module.object)
            .chain(
                manifests
                    .iter()
                    .filter_map(|manifest| manifest_module_object(manifest, pinned)),
            )
            .chain(candidate.modules.iter().map(|module| module.object))
        {
            let key = pinned.owned_timing_key(object).ok_or_else(|| {
                anyhow!("provider object {object:?} has no exact opened identity")
            })?;
            let id = self.resolve_module_id(&key)?;
            if stable_by_object
                .insert(object, id)
                .is_some_and(|known| known != id)
            {
                bail!("provider object {object:?} resolved to unequal stable module IDs");
            }
        }

        let mut remap = BTreeMap::new();
        let mut stable_ids = BTreeSet::new();
        for module in &candidate.modules {
            let stable = stable_by_object[&module.object];
            if remap
                .insert(module.id, stable)
                .is_some_and(|known| known != stable)
            {
                bail!(
                    "candidate module ID {:?} names unequal providers",
                    module.id
                );
            }
            if !stable_ids.insert(stable) {
                bail!("candidate contains the same exact provider more than once");
            }
        }
        let mut losses = Vec::new();
        let mut remapped_slots = Vec::with_capacity(candidate.slots.len());
        for slot in &candidate.slots {
            if !candidate.is_active(slot.index) {
                remapped_slots.push(slot.clone());
                continue;
            }
            let mut remapped = Vec::with_capacity(slot.module_ids.len());
            let mut has_unknown = false;
            for id in &slot.module_ids {
                match remap.get(id).copied() {
                    Some(stable) => remapped.push(stable),
                    None => has_unknown = true,
                }
            }
            if !has_unknown {
                let mut slot = slot.clone();
                slot.module_ids = remapped;
                remapped_slots.push(slot);
            } else if remapped.is_empty() {
                losses.push(SlotBindingLoss {
                    slot: slot.index,
                    dropped: true,
                });
                remapped_slots.push(slot.clone());
            } else {
                losses.push(SlotBindingLoss {
                    slot: slot.index,
                    dropped: false,
                });
                let mut slot = slot.clone();
                slot.module_ids = remapped;
                remapped_slots.push(slot);
            }
        }
        candidate.rebind_module_ids(remapped_slots, &remap);
        for module in &mut candidate.modules {
            module.id = remap[&module.id];
        }
        for loss in &losses {
            if loss.dropped {
                candidate.deactivate(loss.slot);
            }
        }
        Ok(losses)
    }

    pub(super) fn module_id_for_object(
        &self,
        pinned: &PinnedObjects,
        object: PinnedObjectId,
    ) -> Result<plan::ModuleId> {
        let key = pinned
            .owned_timing_key(object)
            .ok_or_else(|| anyhow!("provider object {object:?} has no exact opened identity"))?;
        self.module_ids
            .get(&key)
            .copied()
            .ok_or_else(|| anyhow!("provider exact identity has no stable module ID"))
    }

    /// The fallible surface of `merge_current` as pure checks: every `?`
    /// below runs first, in the same order, in `merge_current` itself, so
    /// this proves exactly what the merge would fail on — without cloning
    /// or walking the history. `preflight_candidate_publication` uses it
    /// instead of a throwaway merge (E25); `merge_current` re-runs it as
    /// its first step and keeps its own interleaved checks, so proof and
    /// merge cannot disagree on current inputs. If a new fallible lookup
    /// is ever added to the merge, it must be added here first, in merge
    /// order — the equivalence tests pin every current failure mode.
    pub(super) fn resolve_merge_inputs(
        &self,
        plan: &plan::AttachPlan,
        pinned: &PinnedObjects,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        manifest_ordinals: &[u32],
    ) -> Result<()> {
        if manifests.len() != manifest_ordinals.len() {
            bail!("accepted manifest history lost its source ordinals");
        }
        for module in modules {
            self.module_id_for_object(pinned, module.object)?;
            pinned
                .owned_timing_key(module.object)
                .ok_or_else(|| anyhow!("scanned provider has no exact opened identity"))?;
            for (table_index, table) in module.scanned.tables.iter().enumerate() {
                let objects = module.entry_objects.get(table_index).ok_or_else(|| {
                    anyhow!("reconciled provider table has no parallel target identities")
                })?;
                if objects.len() != table.entries.len() {
                    bail!("reconciled provider table target identities are incomplete");
                }
                for object in objects {
                    if !pinned.has_owned_timing_key(*object) {
                        bail!("decoded target object has no exact opened identity");
                    }
                }
            }
        }
        for manifest in manifests {
            let object = manifest_module_object(manifest, pinned).ok_or_else(|| {
                anyhow!(
                    "accepted manifest {} has no exact pinned provider identity",
                    manifest.module_path
                )
            })?;
            self.module_id_for_object(pinned, object)?;
            pinned
                .owned_timing_key(object)
                .ok_or_else(|| anyhow!("manifest provider has no exact opened identity"))?;
        }
        for (object, _) in plan.refused_modules() {
            self.module_id_for_object(pinned, object)?;
        }
        // Pin loss degrades at render, never refuses here: a planned
        // module, slot or manifest-fallback replacement without a pin
        // drops only its own rows into a named gap while the other
        // modules publish, so refusing would freeze renderable
        // publications. (`pinned` still feeds the identity checks
        // above.)
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn merge_current(
        &mut self,
        plan: &plan::AttachPlan,
        pinned: &PinnedObjects,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        manifest_ordinals: &[u32],
        counters: &DiscoveryCounters,
        prearm: &crate::prearm_module::PrearmState,
        learned: &BTreeMap<ObjectKey, render::FirstLoadedBy>,
    ) -> Result<()> {
        // Proves the fallible surface before cloning: same checks, same
        // order, same first failure as the interleaved checks below.
        self.resolve_merge_inputs(plan, pinned, modules, manifests, manifest_ordinals)?;
        let mut history = self.visible_history().clone();
        let live_views: BTreeSet<_> = modules.iter().map(|module| module.scanned.view).collect();
        prune_selection_inventory(&mut history, &live_views);
        let (current, pin_gaps) = discovery_evidence(plan, pinned, counters, prearm, learned);
        for gap in pin_gaps {
            if let Some(provenance) = gap.provenance {
                self.record_pin_omission(
                    plan,
                    provenance,
                    &gap.skip,
                    gap.slot_baseline,
                    gap.dropped_slot,
                );
            }
            history
                .losses
                .entry((gap.skip.subject.clone(), gap.skip.reason.clone()))
                .or_insert(gap.skip);
        }
        self.observe_pin_rejoins(plan, pinned);

        // §4.12 by capture end. Each fresh reading replaces the retained one;
        // a publication with nothing to read keeps what the capture already
        // derived, because a retiring view does not unsay that the scan
        // reached this object. A tombstoned module is skipped outright: a
        // proof a later exact identity collision invalidated is never
        // restored.
        for (object, outcome) in recorroborate_at_capture_end(pinned, modules, manifests, counters)
        {
            let Ok(id) = self.module_id_for_object(pinned, object) else {
                continue;
            };
            if history.corroboration_tombstones.contains(&id) {
                continue;
            }
            // Only a tombstone revokes a standing corroboration. A later
            // publication whose pin set no longer holds the scan's decoded
            // tables — a subprocess exited, its view retired — is less
            // informed, not newer evidence that nothing corroborated this.
            let standing = history.recorroborated.get(&id).copied();
            if standing.is_some_and(corroboration_corroborates)
                && !corroboration_corroborates(outcome)
            {
                continue;
            }
            if outcome == Corroboration::Conflict {
                history.conflicted.insert(id);
            }
            history.recorroborated.insert(id, outcome);
        }

        for mut module in current.modules {
            // A tombstone and a re-derived capture-end outcome are both the
            // final word on this module, not another opinion to union in — so
            // both are applied *after* the merge, and the tombstone wins.
            let settled = if history.corroboration_tombstones.contains(&module.id) {
                Some((false, vec!["uncorroborated"]))
            } else {
                history.recorroborated.get(&module.id).map(|outcome| {
                    (
                        corroboration_corroborates(*outcome),
                        vec![corroboration_label(*outcome)],
                    )
                })
            };
            if let Some((corroborated, corroboration)) = settled.clone() {
                module.corroborated = corroborated;
                module.corroboration = corroboration;
            }
            let id = module.id;
            if let Some(known) = history.modules.get_mut(&id) {
                merge_discovered_module(known, module);
                if let Some((corroborated, corroboration)) = settled {
                    known.corroborated = corroborated;
                    known.corroboration = corroboration;
                }
            } else {
                history.modules.insert(id, module);
            }
        }

        for module in modules {
            let owner = self.module_id_for_object(pinned, module.object)?;
            let provider = pinned
                .owned_timing_key(module.object)
                .ok_or_else(|| anyhow!("scanned provider has no exact opened identity"))?;
            // A trusted manifest that locates this object's C_GetInterface
            // states the same fact as a `.dynsym` export of it (a record a
            // getter hook published names only its own hook).
            let located = manifests
                .iter()
                .any(|manifest| locates_interface_getter_in(manifest, pinned, module.object));
            history.standard_exports.entry(owner).or_default().insert(
                if located
                    || module
                        .scanned
                        .exports
                        .iter()
                        .any(|name| name == "C_GetInterface")
                {
                    StandardExportFact::Present
                } else {
                    StandardExportFact::Absent
                },
            );
            // Decoded-target keys for the occurrence pass below: one
            // vector instead of a per-entry B-tree (no node allocation
            // per entry). Occurrence indices count sorted-key runs,
            // which assigns the same per-key multiset the map did.
            let mut target_entries: Vec<(&'static str, Arc<PinnedTimingKey>, u64)> =
                Vec::with_capacity(
                    module
                        .scanned
                        .tables
                        .iter()
                        .map(|table| table.entries.len())
                        .sum(),
                );
            // One exact opened identity per target object, built once per
            // module instead of once per decoded entry.
            let mut timing_keys: BTreeMap<PinnedObjectId, Arc<PinnedTimingKey>> = BTreeMap::new();
            let mut skips = BTreeMap::new();
            let mut surfaces = BTreeMap::new();
            let mut tables = BTreeMap::new();
            for (table_index, table) in module.scanned.tables.iter().enumerate() {
                let functions =
                    table.entries.len() + table.null_entries.len() + table.unpinned.len();
                // The same witness `plan::lower_scanned` scores by, so the
                // published linkage and the plan's naming never disagree.
                let exports = ObjectExports {
                    object: module.scanned.key,
                    symbols: &module.exports,
                    getter_present: module.getter_present,
                    witness_fault: module.witness_fault,
                };
                // A proven 68-slot prefix reports a full walk, like the plan.
                // A table an interface record links keeps the raw decoder
                // walk, like the plan: one table never publishes both.
                let walk = published_walk(
                    table_index,
                    &module.scanned.tables,
                    &module.scanned.interfaces,
                    &exports,
                );
                let surface = (table.version, walk.to_string(), functions);
                let surface_occurrence = surfaces.entry(surface.clone()).or_insert(0usize);
                let scan_surface = SurfaceOccurrence::Scan {
                    module: owner,
                    version: surface.0,
                    walk: surface.1.clone(),
                    functions,
                    occurrence: *surface_occurrence,
                };
                history
                    .surfaces
                    .entry(scan_surface.clone())
                    .or_insert_with(|| plan::SurfaceSummary {
                        source: format!(
                            "{} table {}.{}",
                            module.scanned.path, table.version.0, table.version.1
                        ),
                        walk: walk.to_string(),
                        acquisition: "ok".into(),
                        functions,
                    });
                let mut inventory_bases = table
                    .file_offset
                    .map(|table_file_offset| {
                        vec![InventorySurfaceBase {
                            provider: provider.clone(),
                            table_file_offset,
                            kind: InventorySurfaceKind::Legacy,
                            name: PrivateSelectionName::Legacy,
                            version: inventory_version_class(table.version),
                            flags: 0,
                            manifest_identity: None,
                        }]
                    })
                    .unwrap_or_default();
                for interface in module
                    .scanned
                    .interfaces
                    .iter()
                    .filter(|interface| interface.table == Some(table_index))
                {
                    let interface_surface = SurfaceOccurrence::Interface {
                        module: owner,
                        index: interface.index,
                        name_class: interface.name_class,
                        version: table.version,
                        walk: table.walk.to_string(),
                        functions,
                    };
                    history
                        .surfaces
                        .entry(interface_surface.clone())
                        .or_insert_with(|| plan::SurfaceSummary {
                            source: format!(
                                "interface[{}] {}",
                                interface.index, interface.name_class
                            ),
                            walk: table.walk.to_string(),
                            acquisition: "ok".into(),
                            functions,
                        });
                    if let Some(table_file_offset) = table.file_offset {
                        inventory_bases.push(InventorySurfaceBase {
                            provider: provider.clone(),
                            table_file_offset,
                            kind: InventorySurfaceKind::Interface,
                            name: private_selection_name(interface, module.scanned.view),
                            version: inventory_version_class(table.version),
                            flags: interface.flags,
                            manifest_identity: None,
                        });
                    }
                }
                let admitted =
                    admit_inventory_keys(&mut history, canonical_inventory_keys(inventory_bases));
                if !admitted.is_empty() {
                    history.selection_inventory.insert(
                        ExactSelectionTable {
                            view: module.scanned.view,
                            provider: provider.clone(),
                            address: table.address,
                            file_offset: table.file_offset.expect("admitted table offset"),
                        },
                        admitted,
                    );
                }
                let table_fact = (table.version, table.entries.len());
                let table_occurrence = tables.entry(table_fact).or_insert(0usize);
                let table_score = table_evidence_score(
                    table_index,
                    &module.scanned.tables,
                    &module.scanned.interfaces,
                    &[],
                    &[],
                    &exports,
                );
                let linkage = table_linkage(&table_score);
                let exports_agreeing = export_agreement(table, &exports).agreeing;
                history
                    .tables
                    .entry(TableOccurrence::Scan {
                        module: owner,
                        version: table_fact.0,
                        entries: table_fact.1,
                        occurrence: *table_occurrence,
                    })
                    .and_modify(|known| {
                        // Publication proof is monotonic: a live return
                        // upgrades the initial heuristic linkage, but a later
                        // less-informed reading — a view retired with its
                        // proof — never downgrades a corroborated one.
                        if known.linkage == "heuristic" && linkage != "heuristic" {
                            known.linkage = linkage;
                        }
                        known.exports_agreeing = known.exports_agreeing.max(Some(exports_agreeing));
                    })
                    .or_insert(plan::TableSummary {
                        version: table_fact.0,
                        entries: table_fact.1,
                        source: "scan",
                        file_offset: table.file_offset,
                        linkage,
                        exports_agreeing: Some(exports_agreeing),
                    });
                *table_occurrence += 1;
                *surface_occurrence += 1;

                let objects = module.entry_objects.get(table_index).ok_or_else(|| {
                    anyhow!("reconciled provider table has no parallel target identities")
                })?;
                if objects.len() != table.entries.len() {
                    bail!("reconciled provider table target identities are incomplete");
                }
                for (entry, object) in table.entries.iter().zip(objects) {
                    let object = match timing_keys.get(object) {
                        Some(key) => key.clone(),
                        None => {
                            let key =
                                Arc::new(pinned.owned_timing_key(*object).ok_or_else(|| {
                                    anyhow!("decoded target object has no exact opened identity")
                                })?);
                            timing_keys.insert(*object, key.clone());
                            key
                        }
                    };
                    target_entries.push((entry.name, object.clone(), entry.file_offset));
                }
                for skipped in table
                    .null_entries
                    .iter()
                    .map(|name| Skipped {
                        subject: (*name).to_string(),
                        reason: "null pointer".into(),
                    })
                    .chain(table.unpinned.iter().cloned())
                {
                    let fact = (skipped.subject.clone(), skipped.reason.clone());
                    let occurrence = skips.entry(fact.clone()).or_insert(0usize);
                    let key = DecodedOccurrence::ScanSkip {
                        module: owner,
                        subject: fact.0,
                        reason: fact.1,
                        occurrence: *occurrence,
                    };
                    history.decoded.insert(key.clone());
                    history.skips.entry(key).or_insert(skipped);
                    *occurrence += 1;
                }
            }
            target_entries.sort_unstable_by(decoded_target_key_cmp);
            let mut occurrence = 0usize;
            for (index, (name, object, file_offset)) in target_entries.iter().enumerate() {
                if index > 0
                    && decoded_target_key_cmp(&target_entries[index - 1], &target_entries[index])
                        == std::cmp::Ordering::Equal
                {
                    occurrence += 1;
                } else {
                    occurrence = 0;
                }
                history.decoded.insert(DecodedOccurrence::Target {
                    module: owner,
                    name: std::borrow::Cow::Borrowed(name),
                    object: object.clone(),
                    file_offset: *file_offset,
                    occurrence,
                });
            }
        }

        // Occurrences of one exact target across every accepted manifest: a
        // repeated claim stays its own occurrence (ordinals remain distinct),
        // while the first one meets the scan's occurrence 0 and merges with it.
        let mut manifest_targets = BTreeMap::new();
        for (manifest, manifest_ordinal) in manifests.iter().zip(manifest_ordinals) {
            let object = manifest_module_object(manifest, pinned).ok_or_else(|| {
                anyhow!(
                    "accepted manifest {} has no exact pinned provider identity",
                    manifest.module_path
                )
            })?;
            let owner = self.module_id_for_object(pinned, object)?;
            let provider = pinned
                .owned_timing_key(object)
                .ok_or_else(|| anyhow!("manifest provider has no exact opened identity"))?;
            // A located C_GetInterface getter is the export fact itself: the
            // manifest names where the getter is, so it is present.
            let located = locates_interface_getter_in(manifest, pinned, object);
            let export = match manifest.selection_evidence.acquisition {
                _ if located => StandardExportFact::Present,
                SelectionAcquisition::Queried => StandardExportFact::Present,
                SelectionAcquisition::ExportAbsent => StandardExportFact::Absent,
                SelectionAcquisition::ExportOutsideModule => StandardExportFact::Outside,
            };
            history
                .standard_exports
                .entry(owner)
                .or_default()
                .insert(export);
            let mut manifest_surface_keys = BTreeMap::new();
            let manifest_surface_candidates: Vec<_> = manifest
                .surfaces
                .iter()
                .enumerate()
                .filter(|(_, surface)| selection_surface_usable(surface))
                .filter_map(|(surface_index, surface)| {
                    manifest_inventory_surface_key(
                        provider.clone(),
                        *manifest_ordinal,
                        surface_index,
                        surface,
                    )
                })
                .collect();
            for surface_key in admit_inventory_keys(&mut history, manifest_surface_candidates) {
                if let Some((ordinal, surface_index)) = surface_key.base.manifest_identity
                    && ordinal == *manifest_ordinal
                {
                    manifest_surface_keys.insert(surface_index as usize, surface_key);
                }
            }
            for (surface_index, surface) in manifest.surfaces.iter().enumerate() {
                let surface_key = SurfaceOccurrence::Manifest {
                    module: owner,
                    manifest: *manifest_ordinal,
                    surface: surface_index,
                };
                history
                    .surfaces
                    .entry(surface_key)
                    .or_insert_with(|| plan::SurfaceSummary {
                        source: plan::source_label(&surface.source),
                        walk: crate::manifest_input::effective_surface_walk(surface),
                        acquisition: manifest_acquisition_label(&surface.acquisition),
                        functions: surface.functions.len(),
                    });
                history
                    .tables
                    .entry(TableOccurrence::Manifest {
                        module: owner,
                        manifest: *manifest_ordinal,
                        surface: surface_index,
                    })
                    .or_insert(plan::TableSummary {
                        version: surface
                            .version
                            .map_or((0, 0), |version| (version.major, version.minor)),
                        entries: surface.functions.len(),
                        source: "manifest",
                        file_offset: None,
                        linkage: "manifest",
                        exports_agreeing: None,
                    });
                for (function_index, function) in surface.functions.iter().enumerate() {
                    let key = DecodedOccurrence::ManifestFunction {
                        module: owner,
                        manifest: *manifest_ordinal,
                        surface: surface_index,
                        function: function_index,
                    };
                    match manifest_function_target(manifest, pinned, &function.resolution) {
                        Some((object, file_offset)) => {
                            let fact = (function.name.clone(), object, file_offset);
                            let occurrence = manifest_targets.entry(fact.clone()).or_insert(0usize);
                            history.decoded.insert(DecodedOccurrence::Target {
                                module: owner,
                                name: std::borrow::Cow::Owned(fact.0),
                                object: Arc::new(fact.1),
                                file_offset: fact.2,
                                occurrence: *occurrence,
                            });
                            *occurrence += 1;
                        }
                        // Nothing the scan can have decoded too: it is counted
                        // under its own manifest-record identity, and skipped.
                        None => {
                            history.decoded.insert(key.clone());
                        }
                    }
                    if let Some(skipped) = manifest_function_skip(
                        manifest,
                        pinned,
                        &function.name,
                        &function.resolution,
                    ) {
                        history.skips.entry(key).or_insert(skipped);
                    }
                }
            }
            if history
                .manifest_selection_ordinals
                .insert(*manifest_ordinal)
            {
                if manifest.selection_evidence.selection_truncated {
                    history.selection_truncated = true;
                    insert_selection_loss_for(
                        &mut history,
                        "offline interface selection",
                        OFFLINE_SELECTION_LOSS_REASON,
                    );
                }
                for query in &manifest.selection_evidence.queries {
                    let mut matches = Vec::new();
                    let mut match_loss = false;
                    for found in &query.inventory_matches {
                        let Some(surface) = manifest_surface_keys.get(&found.surface) else {
                            match_loss = true;
                            continue;
                        };
                        matches.push(LiveInventoryMatch {
                            surface: surface.clone(),
                            name_agrees: found.name_agrees,
                            version_agrees: found.version_agrees,
                        });
                    }
                    if query.helper_failure.is_some() || match_loss {
                        history.selection_truncated = true;
                        insert_selection_loss_for(
                            &mut history,
                            "offline interface selection",
                            OFFLINE_SELECTION_LOSS_REASON,
                        );
                    }
                    record_selection_in(
                        &mut history,
                        LiveSelectionTuple {
                            module: owner,
                            request: query.request,
                            rv: query.rv,
                            result: query.result,
                            inventory_matches: matches,
                            authority: query.authority,
                            count: 1,
                        },
                        false,
                    );
                }
            }
        }

        let retired_scan_gaps: Vec<_> = history
            .losses
            .iter()
            .filter(|(_, skipped)| scan_gap_this_capture_attached(&plan.modules, skipped))
            .map(|(key, _)| key.clone())
            .collect();
        for key in retired_scan_gaps {
            history.losses.remove(&key);
            history.scan_gap_tombstones.insert(key);
        }
        for skipped in &counters.object_skips {
            let key = scan_gap_key(skipped);
            if scan_gap_this_capture_attached(&plan.modules, skipped) {
                history.scan_gap_tombstones.insert(key);
            } else if !history.scan_gap_tombstones.contains(&key) {
                history.losses.entry(key).or_insert_with(|| skipped.clone());
            }
        }
        for (object, refused, refused_kind) in plan.refused_modules_typed() {
            let id = self.module_id_for_object(pinned, object)?;
            // A capacity lowering keeps its own high-water entry, never the
            // refusal entry: the module attached, so the lowering neither
            // replaces nor blocks an omission or refusal for it, in either
            // arrival order. Among lowerings the largest lowered count the
            // capture saw is kept, like every omission above.
            if refused_kind == plan::RefusalKind::CapacityLowering {
                let known = history
                    .lowerings
                    .entry(id)
                    .or_insert_with(|| refused.clone());
                let larger = matches!(
                    (
                        plan::capacity_lowered_count(&known.reason),
                        plan::capacity_lowered_count(&refused.reason),
                    ),
                    (Some(known), Some(current)) if current > known
                );
                if larger {
                    known.clone_from(refused);
                }
                continue;
            }
            // One record per module, a high-water mark like every omission
            // above: a whole refusal stays the capture's record of it and
            // outranks any growth omission (G-03); among growth omissions the
            // largest omitted count the capture saw is kept, so a growth that
            // later shrinks never under-reports what was missed. That count
            // is a lower bound on the endpoints omitted over the capture.
            // Whole capacity refusals rank by what they needed the same way
            // (PD-T6-1); any other whole refusal stays first-wins, except an
            // awaiting-publication gap, which any counted capacity refusal
            // replaces: "nothing published yet" no longer describes a module
            // whose published set names a demand.
            let rank = |reason: &str| {
                (
                    !plan::is_growth_omission(reason),
                    plan::growth_omitted_count(reason).unwrap_or(0),
                )
            };
            let known = history
                .refusals
                .entry(id)
                .or_insert_with(|| (refused.clone(), refused_kind));
            let larger_whole = matches!(
                (
                    plan::whole_refusal_needed_count(&known.0.reason),
                    plan::whole_refusal_needed_count(&refused.reason),
                ),
                (Some(known), Some(refused)) if refused > known
            );
            // PA-5 I1: a later prefix record replaces an earlier whole-refusal
            // record for the same closure module. Without this the report says
            // "not attached" while the prefix is counting calls. JK-22a: the
            // same holds for a later provider-prefix record replacing an
            // earlier whole refusal for the same provider module.
            let prefix_replaces_whole = (plan::is_closure_array_refusal(&known.0.reason)
                && plan::is_closure_array_prefix(&refused.reason))
                || (plan::whole_refusal_needed_count(&known.0.reason).is_some()
                    && plan::is_provider_prefix(&refused.reason));
            // An awaiting-publication record ranks below any counted capacity
            // refusal for the same module: once its published set names a
            // demand, the earlier "nothing published yet" is stale. Never the
            // reverse: the counted refusal is the high-water mark. Keyed on
            // the merge-time kinds, never on the wording.
            let unpublished_replaced_by_counted = known.1 == plan::RefusalKind::AwaitingPublication
                && refused_kind == plan::RefusalKind::CapacityWhole;
            if larger_whole
                || prefix_replaces_whole
                || unpublished_replaced_by_counted
                || (plan::is_growth_omission(&known.0.reason)
                    && rank(&refused.reason) >= rank(&known.0.reason))
            {
                known.0.clone_from(refused);
                known.1 = refused_kind;
            }
        }
        for fallback in current.manifest_object_fallbacks {
            let key = (fallback.manifest, fallback.object);
            if !history.fallback_tombstones.contains(&key) {
                history.fallbacks.entry(key).or_insert(fallback);
            }
        }
        // All three stay pure high-water marks of what the plan reports.
        // What the capture-end re-derivation adds or removes is held in
        // `recorroborated`, and `discovery` combines the two once — a latch
        // that could drop below `current` would let one module's re-derivation
        // absorb another module's tombstone gap. The spill latch below is the
        // separately-kept history `plan.rs` promises: the plan's counter
        // resolves on a live merge, this one never does.
        history.conflicts = history.conflicts.max(current.conflicts);
        history.uncorroborated = history.uncorroborated.max(current.uncorroborated);
        history.uncorroborated_candidates = history
            .uncorroborated_candidates
            .max(plan.uncorroborated_candidates);
        history.scan_unavailable = history.scan_unavailable.take().or(current.scan_unavailable);
        history.scan_ms = history.scan_ms.max(current.scan_ms);
        history.vendor_interfaces = history.vendor_interfaces.max(plan.vendor_interfaces);
        if history.interface_list.is_empty() || history.interface_list == "absent" {
            history.interface_list.clone_from(&plan.interface_list);
        }
        self.replace_visible_history(history);
        Ok(())
    }

    pub(super) fn apply_to_plan(&self, plan: &mut plan::AttachPlan) {
        let history = self.visible_history();
        plan.entries_seen = history.decoded.len();
        plan.surfaces = history.surfaces.values().cloned().collect();
        plan.skipped = self
            .visible_history()
            .skips
            .values()
            .chain(history.losses.values())
            .cloned()
            .collect();
        plan.modules_skipped = history
            .refusals
            .values()
            .map(|(skipped, _)| skipped.clone())
            .chain(history.lowerings.values().cloned())
            .collect();
        plan.vendor_interfaces = history.vendor_interfaces;
        if !history.interface_list.is_empty() {
            plan.interface_list.clone_from(&history.interface_list);
        }
    }

    pub(super) fn discovery(
        &self,
        plan: &plan::AttachPlan,
        excluded: &[crate::discovery::scan::ExcludedRecord],
        excludes: &[std::path::PathBuf],
        forwarding: &[std::path::PathBuf],
    ) -> render::DiscoveryEvidence {
        let history = self.visible_history();
        let modules: Vec<render::DiscoveredModule> = history
            .modules
            .values()
            .cloned()
            .map(|mut module| {
                module.tables = history
                    .tables
                    .iter()
                    .filter(|(occurrence, _)| occurrence.module() == module.id)
                    .map(|(_, table)| table.clone())
                    .collect();
                module.skipped = history
                    .skips
                    .iter()
                    .filter(|(occurrence, _)| occurrence.module() == module.id)
                    .map(|(_, skipped)| render::capture_skipped_out(skipped))
                    .collect();
                module
            })
            .collect();
        // The three facts, combined once: the attach-time high-water mark, the
        // corroborations the capture-end §4.12 pass derived out of it, and the
        // revoked proofs it never counted. Kept apart until here so no order of
        // publications can let one cancel another.
        let derived_conflicts = history.conflicted.len() as u64;
        let derived_corroborated = history
            .recorroborated
            .values()
            .filter(|outcome| corroboration_corroborates(**outcome))
            .count() as u64;
        let (excluded_modules, unmatched_excludes) = render::aggregate_excluded(excluded, excludes);
        let module_keys: Vec<(plan::ModuleId, String, (u64, u64), u64)> = modules
            .iter()
            .map(|module| (module.id, module.path.clone(), module.dev, module.ino))
            .collect();
        let (forwarding_declared, unmatched_forwarding) =
            render::match_forwarding_inputs(forwarding, &module_keys);
        render::DiscoveryEvidence {
            modules,
            forwarding_declared,
            unmatched_forwarding,
            conflicts: history.conflicts.saturating_add(derived_conflicts),
            uncorroborated: history
                .uncorroborated
                .saturating_sub(derived_corroborated)
                .saturating_add(history.uncorroborated_tombstones),
            module_ambiguous: plan.module_ambiguous as u64,
            // Lifetime spill exposure: the latched maximum, never below the
            // current plan — projection paths that skip a merge (restore,
            // invalidation) must not hide what the engine holds right now.
            uncorroborated_candidates: history
                .uncorroborated_candidates
                .max(plan.uncorroborated_candidates),
            modules_skipped: history
                .refusals
                .values()
                .map(|(skipped, _)| skipped_out(skipped))
                .chain(history.lowerings.values().map(skipped_out))
                .collect(),
            manifest_object_fallbacks: history.fallbacks.values().cloned().collect(),
            scan_unavailable: history.scan_unavailable.clone(),
            scan_ms: history.scan_ms,
            excluded_modules,
            unmatched_excludes,
            ..render::DiscoveryEvidence::default()
        }
    }

    #[cfg(test)]
    pub(super) fn module_key(&self, id: plan::ModuleId) -> Option<&PinnedTimingKey> {
        self.module_keys.get(&id)
    }
}

pub(super) struct ScanInput {
    pub(super) modules: Vec<ScannedModule>,
    pub(super) pins: PinnedObjects,
    pub(super) counters: DiscoveryCounters,
}

pub(super) struct ManifestInput {
    pub(super) path: PathBuf,
    pub(super) manifest: Manifest,
    pub(super) pins: PinnedObjects,
    pub(super) stale: Vec<StaleManifestObject>,
}

/// Fixed accounting limit for the Engine's dedicated collected-graph pool.
/// Measured system-scale peak is 211,743,432 bytes (~202 MiB), which sits
/// in the 192–288 MiB band and therefore selects 384 MiB (recorded with
/// the T4c-2 sizing numbers).
pub(super) const COLLECTED_GRAPH_POOL_BYTES: usize = 384 * 1024 * 1024;

/// Fixed accounting limit for the Engine's dedicated counter pool. It funds
/// one capture's terminal hold, keepalive, stages and reads under the same
/// envelope the growth cells prove at 512 MiB; the sizing test pins the
/// terminal, envelope and read legs at the host CPU count.
pub(crate) const COUNTER_POOL_BYTES: usize = 512 * 1024 * 1024;

/// Lap tracker for pending leader-exit assessments at Q (R-26 N1/OD-12).
/// `dirty` when a record queued a new assessment mid-lap, `at_q` while every
/// call of the lap observed transport at Q, `clean` counting consecutive
/// clean passes. A write-off needs two.
#[derive(Debug, Default)]
pub(super) struct AssessmentLap {
    pub(super) dirty: bool,
    pub(super) at_q: bool,
    pub(super) clean: u8,
}

pub(super) type BatchStart =
    std::result::Result<Vec<QueuedDiscoveryRecord>, (anyhow::Error, Vec<QueuedDiscoveryRecord>)>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct ModuleTiming {
    pub(super) first_causal_ns: Option<u64>,
    pub(super) attach_complete_ns: Option<u64>,
    pub(super) lost: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct CausalTimings {
    pub(super) modules: BTreeMap<PinnedTimingKey, ModuleTiming>,
    pub(super) invalidated: bool,
}

impl CausalTimings {
    pub(super) fn clear(timing: &mut ModuleTiming) {
        timing.lost = true;
        timing.first_causal_ns = None;
        timing.attach_complete_ns = None;
    }

    pub(super) fn observe(&mut self, module: &PinnedTimingKey, timestamp_ns: u64) {
        let timing = self.modules.entry(module.clone()).or_default();
        if self.invalidated || timing.lost {
            Self::clear(timing);
            return;
        }
        timing.first_causal_ns = Some(
            timing
                .first_causal_ns
                .unwrap_or(timestamp_ns)
                .min(timestamp_ns),
        );
    }

    pub(super) fn complete(&mut self, module: &PinnedTimingKey, timestamp_ns: u64) {
        let timing = self.modules.entry(module.clone()).or_default();
        if self.invalidated
            || timing.lost
            || timing
                .first_causal_ns
                .is_none_or(|first| first > timestamp_ns)
        {
            Self::clear(timing);
            return;
        }
        timing.attach_complete_ns = Some(
            timing
                .attach_complete_ns
                .unwrap_or(timestamp_ns)
                .max(timestamp_ns),
        );
    }

    pub(super) fn lose(&mut self, module: &PinnedTimingKey) {
        Self::clear(self.modules.entry(module.clone()).or_default());
    }

    pub(super) fn invalidate(&mut self) {
        self.invalidated = true;
        self.modules.values_mut().for_each(Self::clear);
    }

    /// The capture-level gap: the maximum of the defined per-module gaps and
    /// `null` when none is defined (design §5.5). Subtraction is checked and a
    /// lost or invalidated module never contributes an invented zero.
    pub(super) fn max_gap_ms(&self) -> Option<u64> {
        if self.invalidated {
            return None;
        }
        self.modules
            .values()
            .filter(|timing| !timing.lost)
            .filter_map(|timing| {
                timing
                    .attach_complete_ns?
                    .checked_sub(timing.first_causal_ns?)
            })
            .max()
            .map(|ns| ns / 1_000_000)
    }

    #[cfg(test)]
    pub(super) fn gap_ns(&self, module: &PinnedTimingKey) -> Option<u64> {
        let timing = self.modules.get(module)?;
        (!timing.lost)
            .then_some((timing.first_causal_ns?, timing.attach_complete_ns?))
            .and_then(|(first, last)| last.checked_sub(first))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ManifestFallback {
    pub(super) manifest: u32,
    pub(super) object: u32,
    pub(super) reason: ManifestStaleReason,
    pub(super) replacement: PinnedObjectId,
    pub(super) proof: BoundFallbackProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingManifestFallback {
    pub(super) manifest: u32,
    pub(super) object: u32,
    pub(super) reason: ManifestStaleReason,
    pub(super) candidate: CandidateFallbackProof,
}

/// Private raw scan instance that can be resolved only against the final
/// reconciled module set. It deliberately includes a process view and pathname:
/// a raw map key alone cannot select a peer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ScanOutcomeLocator {
    pub(super) view: ProcessViewId,
    pub(super) key: ObjectKey,
    pub(super) path: String,
}

impl ScanOutcomeLocator {
    pub(super) fn module(module: &ScannedModule) -> Self {
        Self {
            view: module.view,
            key: module.key,
            path: module.path.clone(),
        }
    }
}

/// Private raw manifest instance captured from the opened manifest pin before
/// recorded provenance is retargeted. It is never a public key/path relation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ManifestOutcomeLocator {
    pub(super) key: ObjectKey,
    pub(super) path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum OutcomeOwner {
    Scan(ScanOutcomeLocator),
    Manifest(ManifestOutcomeLocator),
}

/// One rendered corroboration item. `Vec` preserves the repeatable
/// `--manifest` input order; its owners become final pinned IDs only after every
/// accepted manifest has been absorbed and scans have been reconciled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingCorroboration {
    pub(super) owners: Vec<OutcomeOwner>,
    pub(super) label: &'static str,
}

/// Per-run wall-time budget for the owned-tree watch, in nanoseconds:
/// a run stops scanning further members once it has spent this long,
/// so mapping-heavy members cannot starve the frame's own discovery
/// behind megabytes of rescans. At least one eligible member scans
/// per run (progress); the rest wait for the next run. The per-member
/// backoff carries the steady-state bound (a 345 KB-maps shape drops
/// from 9.3 s to ~3 s of scan stage on backoff alone); this cap is the
/// backstop for pathological single scans, so it sits a hundredfold
/// above typical small-member scans (~1 ms) rather than inside loaded
/// test timing.
pub(crate) const OWNED_WATCH_RUN_BUDGET_NS: u64 = 100_000_000;

/// Attempted-I/O bytes below which one watch scan counts as cheap: an
/// unproductive cheap member keeps the 10 ms watch cadence instead of
/// backing off, so a small interpreted worker that loads its provider
/// a few hundred milliseconds after birth is still proven in time.
/// Only mapping-heavy members (their scans read more) back off.
/// Measured (charged attempted I/O per scan, local 7.0 host): a `sleep`
/// member 20 KB, a python worker with ssl/json/ctypes/hashlib/socket/
/// sqlite3 loaded 21 KB (6 KB of maps); the scan reads mostly the maps
/// text, so the 345 KB-maps shape the backoff exists for costs at
/// least 345 KB. The bound sits well above small interpreters and
/// below that shape.
pub(crate) const OWNED_WATCH_CHEAP_SCAN_BYTES: u64 = 128 * 1024;

/// [`corroborate`] for one manifest. A getter-only manifest claims no
/// table, only where its getters are (`targets_agree` then asks whether a
/// decoded table holds one of them there), so a scan that decoded other
/// targets is not a contradiction: it stays uncorroborated until a table
/// holds a getter. The identity comparison is unchanged.
pub(super) fn corroborate_manifest(
    getter_only: bool,
    scan_unavailable: bool,
    identity: Option<bool>,
    targets_agree: impl FnOnce(bool) -> bool,
    scan_empty: bool,
) -> Corroboration {
    let agree = targets_agree(getter_only);
    match corroborate(scan_unavailable, identity, agree, scan_empty) {
        Corroboration::Conflict | Corroboration::ScanEmpty if getter_only => {
            Corroboration::Uncorroborated
        }
        outcome => outcome,
    }
}

/// The scan views of the exact opened object a manifest describes. A digest is a
/// comparison conjunct, never authority to choose among byte-identical ordinary
/// files. Every process view of the same exact object is retained for target union.
pub(super) fn scan_view<'a>(
    m: &Manifest,
    modules: &'a [ScannedModule],
    scan_pins: &PinnedObjects,
    manifest_pins: &PinnedObjects,
) -> Option<ScanView<'a>> {
    let sha = m
        .objects
        .iter()
        .find(|object| object.path == m.module_path)
        .and_then(|object| object.identity.sha256.as_deref());
    let own = manifest_pins.id_for_path(&m.module_path);
    let exact: Vec<&ScannedModule> = modules
        .iter()
        .filter(|module| {
            let Some(scan) = scan_pins.id_for_scanned(module, module.key, &module.path) else {
                return false;
            };
            let Some(own) = own else { return false };
            scan_pins.exactly_matches(scan, manifest_pins, own)
                && scan_pins.summary(scan).map(|pin| pin.sha256) == sha
        })
        .collect();
    if !exact.is_empty() {
        return Some(ScanView {
            modules: exact,
            agrees: true,
        });
    }
    let path_matches: Vec<&ScannedModule> = modules
        .iter()
        .filter(|module| {
            module.path == m.module_path
                && scan_pins
                    .id_for_scanned(module, module.key, &module.path)
                    .is_some()
        })
        .collect();
    // A module the scan saw but could not pin has no hash to disagree with: that is
    // "nothing corroborated it", never "the manifest is wrong".
    (!path_matches.is_empty()).then_some(ScanView {
        modules: path_matches,
        agrees: false,
    })
}

pub(super) fn scanned_targets_without(
    modules: &[&ScannedModule],
    pinned: &PinnedObjects,
    ignored: &BTreeSet<PinnedObjectId>,
) -> Option<BTreeSet<(PinnedObjectId, u64)>> {
    modules
        .iter()
        .flat_map(|module| {
            module.tables.iter().flat_map(move |table| {
                table.entries.iter().map(move |entry| {
                    let id = pinned.id_for_scanned(module, entry.object, &entry.object_path)?;
                    Some((!ignored.contains(&id)).then_some((id, entry.file_offset)))
                })
            })
        })
        .collect::<Option<Vec<_>>>()
        .map(|targets| targets.into_iter().flatten().collect())
}

/// The same set resolved through the manifest's exact opened pins in this capture.
pub(super) fn manifest_targets(
    m: &Manifest,
    pinned: &PinnedObjects,
) -> Option<BTreeSet<(PinnedObjectId, u64)>> {
    manifest_target_resolutions(m)
        .into_iter()
        .filter_map(|resolution| match *resolution {
            Resolution::Resolved {
                object,
                file_offset,
            } => {
                let record = m.objects.iter().find(|o| o.id == object)?;
                Some((record, file_offset))
            }
            _ => None,
        })
        .map(|(record, file_offset)| Some((pinned.id_for_path(&record.path)?, file_offset)))
        .collect()
}

/// The file identities (`st_dev`, `st_ino`) of every manifest's program
/// object (`module_path`) whose manifest hooks table getters. The scan
/// reads these objects for file-backed function tables, the same search
/// `--module <program>` runs, without narrowing the scan: a process that
/// fetched its table before the capture began is counted through the
/// scanned table, and the getter hooks still cover runtime tables.
/// Unreadable manifests and paths contribute nothing here; the pin path
/// reports them through its own errors.
pub(crate) fn getter_manifest_objects(manifests: &[PathBuf]) -> Vec<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let mut objects = Vec::new();
    for path in manifests {
        let Ok(manifest) = read_manifest_file(path) else {
            continue;
        };
        if manifest.getters.is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(&manifest.module_path) {
            objects.push((meta.dev(), meta.ino()));
        }
    }
    objects.sort_unstable();
    objects.dedup();
    objects
}

/// [`scan_and_pin_with`] plus the scan's own shape proof for
/// view-collapse coverage: the negative examined-file evidence and the
/// provider `.so`-set of the scan's own initial maps. The completeness
/// verdict is computed once, here, identically for both wrappers.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_and_pin_with_proof(
    view: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
    broad_admit: bool,
    stage: &mut crate::timing::StageTimings,
    teardown: &mut TeardownDeferralBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    scan: impl FnOnce(
        &ScanRequest<'_>,
        &ProcessView,
        &mut CaptureWorkBudget,
    ) -> std::result::Result<
        (ScanOutcome, Vec<ExaminedObject>, BTreeSet<ObjectKey>),
        String,
    >,
    mut reserve: Option<&mut crate::fd_budget::FdReserveTick>,
    filing: Filing<'_>,
) -> Result<ScanProofResult> {
    let mount_parked_before = view.has_parked_mount_table();
    let stop_before = budget.stopped_reason();
    let refusals_before = budget.refusal_counts();
    // A group already in its final exit when its scan starts can run no
    // code during or after the scan, so a refusal or pin skip on it is the
    // process ending, not a provider gone unobserved. A group that was
    // live at scan start keeps every refusal, even if it exits mid-scan.
    let ending_at_start = view.final_exit_in_progress();
    #[cfg(test)]
    let ending_at_start = ending_at_start || FORCE_ENDING_AT_SCAN_START.with(std::cell::Cell::get);
    // The executable a later exit-rescan record names is sampled here,
    // while the group still runs code — never from a group already in
    // its final exit.
    if !ending_at_start && !budget.exit_rescans().is_off() {
        view.sample_exe();
    }
    let scan_start = crate::attach::monotonic_ns();
    let request = ScanRequest {
        pid: view.pid(),
        hints,
        hooks,
    };
    #[cfg(test)]
    let scanned = if FORCE_SCAN_MEM_GONE.with(std::cell::Cell::get) {
        crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
            &request,
            view,
            budget,
            "opening retained proc member: No such file or directory (os error 2)",
        )
        .map(|outcome| (outcome, Vec::new(), BTreeSet::new()))
    } else {
        scan(&request, view, budget)
    };
    #[cfg(not(test))]
    let scanned = scan(&request, view, budget);
    // The scan's first-read stash is taken on every path, the error
    // return included, so it never reaches another view's record.
    let first_read = budget.exit_rescans_mut().take_first_read(view.pid());
    stage.span(
        crate::timing::StageKind::Scan,
        "scan_view",
        scan_start,
        crate::attach::monotonic_ns(),
    );
    #[allow(unused_mut)]
    let (mut outcome, scan_examined, scan_shape) =
        scanned.map_err(|error| anyhow!("scanning process view {:?}: {error}", view.id()))?;
    #[cfg(test)]
    INJECT_SCAN_SKIPS.with(|inject| {
        let injected = std::mem::take(&mut *inject.borrow_mut());
        match &mut outcome {
            ScanOutcome::Scanned { skipped, .. } | ScanOutcome::Unavailable { skipped, .. } => {
                skipped.extend(injected)
            }
        }
    });
    // A leader torn down between the scan-start proof and the scan's
    // own reads (`PF_EXITING`-not-zombie, empty maps, pidfd unready)
    // proves nothing yet but will prove within its page-teardown window:
    // hold its refusals and its mem-`gone` latch across one bounded wait
    // and re-proof, recording only if still unproven. Live groups never
    // enter — their leader carries no `PF_EXITING` — and stay loud
    // without waiting. The census itself is unchanged: a non-zombie
    // leader still proves nothing, the engine only waits for the zombie.
    let mut deferred_proven = false;
    let mut deferral_ran = false;
    if !ending_at_start {
        let has_gone = outcome.unavailable_reason() == Some("gone");
        let has_deferrable_skip = outcome
            .skipped()
            .iter()
            .any(|skip| skip_is_ending_refusal(skip) || skip_is_mid_scan_exit_refusal(skip));
        if (has_gone || has_deferrable_skip) && process::leader_exiting_not_zombie(view) {
            deferral_ran = true;
            let wait_start = crate::attach::monotonic_ns();
            deferred_proven = teardown_wait_and_reprove(view, teardown, budget, cancel);
            stage.span(
                crate::timing::StageKind::Scan,
                "teardown_wait",
                wait_start,
                crate::attach::monotonic_ns(),
            );
        }
    }
    let complete = outcome.unavailable_reason().is_none()
        && stop_before.is_none()
        && budget.stopped_reason().is_none()
        && budget.refusal_counts() == refusals_before
        && !outcome
            .skipped()
            .iter()
            .any(|skip| scan_skip_truncates(&skip.reason));
    // A mem `gone` is a process exiting under its re-scan, not a
    // capture-wide loss: it becomes one held exit-rescan record instead
    // of the latch (see `crate::discovery::exit_rescan`). The record
    // takes the same lazy post-scan proof as the mid-scan exit races
    // (zombie or reaped by now, or the teardown wait just proved it);
    // unproven, it waits for the view's retirement and keeps the
    // capture-wide latch if it never proves. Only a `gone` pays for the
    // proof read; any other unavailable reason latches as before, and so
    // does a `gone` the full ledger refuses.
    let gone = outcome.unavailable_reason() == Some("gone");
    let gone_proven = gone
        && if deferral_ran {
            deferred_proven
        } else {
            process::whole_group_proven_exited(view)
        };
    // Metrics (no exit taps, no call tally): the v0.7.2 rule exactly, a
    // proven `gone` is silent and an unproven one latches; no record.
    let rescans_off = budget.exit_rescans().is_off();
    let gone_silenced = rescans_off && gone_proven;
    let gone_held = gone && !rescans_off && {
        let proven = gone_proven;
        budget.exit_rescans_mut().hold(
            crate::discovery::exit_rescan::ExitRescan::new(
                view.id(),
                view.pid(),
                view.admitted_ns(),
                view.start_time(),
                proven,
                first_read,
            )
            .with_scan_ns(scan_start)
            .with_executable(view.sampled_exe()),
        )
    };
    if !gone_held && !gone_silenced {
        counters.scan_unavailable = counters.scan_unavailable.or(outcome.unavailable_reason());
    }
    // Retain acquisition losses before pinning can fail on an exited
    // generation. Refusals an ending group may excuse are held until the
    // pins are done: a capture-wide stop set during this scan can hide
    // behind their text, so such a scan excuses nothing.
    let mut held = Vec::new();
    // A group that was live at scan start but provably exited by the
    // failed validation takes the silent exited path for its exit races:
    // no record (an exit is not undisclosed loss), but the class still
    // counts in the retry breakdown like every other skip. Evaluated
    // lazily and once: only an exit-shaped refusal pays for the fresh
    // proof read. When the teardown wait already ran, its verdict is
    // reused — the same proof, moments old — instead of a second read.
    let mut mid_scan_exit: Option<bool> = deferral_ran.then_some(deferred_proven);
    let mem_subject = crate::discovery::scan::mem_open_subject(view.pid());
    for skipped in outcome.skipped() {
        // The mem-open record of a held `gone` is replaced by the
        // exit-rescan record: counted like any exit race here. A `gone`
        // the ledger refused keeps its record and its latch.
        if gone_held && skipped.subject == mem_subject {
            counters.noise.note_skip(&skipped.subject, &skipped.reason);
            attribution::note(skipped);
            continue;
        }
        if (ending_at_start || deferred_proven) && skip_is_ending_refusal(skipped) {
            held.push(skipped.clone());
            continue;
        }
        // When the teardown wait ran, `mid_scan_exit` already holds its
        // verdict — the same whole-group proof, moments old — so no
        // second proof read runs here.
        if skip_is_mid_scan_exit_refusal(skipped)
            && *mid_scan_exit.get_or_insert_with(|| mid_scan_exit_proven(view))
        {
            counters.noise.note_skip(&skipped.subject, &skipped.reason);
            attribution::note(skipped);
            continue;
        }
        record_scan_skip(counters, skipped.clone());
    }
    if let ScanOutcome::Scanned { scan_ms, .. } = &outcome {
        counters.scan_ms = counters.scan_ms.saturating_add(*scan_ms);
    }
    let mut modules = match outcome {
        ScanOutcome::Scanned { modules, .. } | ScanOutcome::Unavailable { modules, .. } => modules,
    };
    // Broad (Task 1.6) augments swept modules with validated fixed-family
    // tables before pinning, so pinning covers the union with one call.
    if broad_admit {
        broad_fixed_pool_pass(view, &mut modules, budget, counters);
    }
    let pin_start = crate::attach::monotonic_ns();
    // Fix7 F1: the tick's reserve budgets the pin loop itself, so a scan
    // that wants more pins than the headroom covers stops with the rest
    // pending instead of opening into `EMFILE`. Every site files
    // through the single `acquire()`, so one scan can no longer retain
    // past the cap.
    let mut pin_wait_causes = Vec::new();
    let pinned = pin_scanned_view_objects_with_filing(
        view,
        &modules,
        budget,
        reserve.as_deref(),
        filing,
        &mut pin_wait_causes,
    );
    stage.span(
        crate::timing::StageKind::Pin,
        "pin_view_objects",
        pin_start,
        crate::attach::monotonic_ns(),
    );
    let excuse = (ending_at_start || deferred_proven) && budget.stopped_reason() == stop_before;
    if excuse {
        counters.ending_suppressed_skips += held.len() as u64;
    } else {
        for skipped in held {
            record_scan_skip(counters, skipped);
        }
    }
    let (pinned, pin_skips) =
        pinned.map_err(|error| anyhow!("pinning process view {:?}: {error}", view.id()))?;
    // N1: the typed wait causes ride beside the gaps (waits are never
    // excused below, so the two stay aligned one cause per wait gap).
    counters.pin_wait_causes.extend(pin_wait_causes);
    for skipped in pin_skips {
        if excuse && skip_is_ending_refusal(&skipped) {
            counters.ending_suppressed_skips += 1;
            continue;
        }
        record_scan_skip(counters, skipped);
    }
    // The scan's mount-table park, if newly retained, debits here beside
    // the pins: the slot persists across passes, so the next admission
    // decision must see it the same tick. This covers every return where
    // the view can persist, including waited-whole named views (which
    // retain their parks); the pinning-error return above skips it, but
    // both reserve callers drop the view there, so the park is dropped
    // with it and the next snapshot corrects — conservative like the
    // pidfd debit, which never refunds either.
    if let Some(tick) = reserve.as_mut() {
        tick.note_mount_table_park(mount_parked_before, view.has_parked_mount_table());
    }
    Ok((modules, pinned, complete, scan_examined, scan_shape))
}

/// View-collapse fix1c, hardened by fix4: counts unselected eligible
/// pids whose exact `.so`-set matches a shape a retained deep scan
/// actually examined — the collapsed processes file discovery still
/// covers through one view per shape. `examined` carries the credited
/// shapes of complete retained scans only (each scan's own validated
/// maps plus per-member examination proof, never the advisory phase-1
/// sweep's and never a caller-side pre-read): a representative whose
/// maps changed between sweep and scan, whose scan was incomplete, or
/// whose scan left any shape member unproved contributes nothing, and
/// its old sweep shape stays in the remainder. Empty keys (unmapped
/// individuals, unavailable snapshots) never count: each needs its own
/// slot. Kernel-thread exclusions never count either. Key comparison is
/// sound here because every credited shape carries key-global proof for
/// every member (see [`credited_scan_shape`]); unproved shapes never
/// enter `examined`. Pure over the sweep plus the caller-supplied
/// examined set, so the twins pin it without `/proc`.
pub(crate) fn deep_scan_shape_covered(
    sweep: &[(u32, Vec<MapEntry>)],
    retained: &[u32],
    excluded: &BTreeSet<u32>,
    examined: &BTreeSet<BTreeSet<ObjectKey>>,
) -> usize {
    let retained_set: BTreeSet<u32> = retained.iter().copied().collect();
    sweep
        .iter()
        .filter(|(pid, _)| !retained_set.contains(pid) && !excluded.contains(pid))
        .filter(|(_, entries)| {
            let key = shape_key(entries);
            !key.is_empty() && examined.contains(&key)
        })
        .count()
}

/// View-collapse fix4, hardened by fix5 F1: the shape one retained deep
/// scan may cover — `Some` only when the scan was complete and proved
/// every member of its own shape examined. `own_shape` is the provider
/// `.so`-set of the scan's own initial maps snapshot (never a caller-side
/// pre-read, so a representative that churned between sweep and scan cannot
/// credit its stale old shape). Proof is the union of actual provider
/// observations (`modules`, post-bracket) and negative examined-file
/// evidence (`examined`): a member the scan skipped, narrowed out,
/// excluded, or never opened (notably a data-only `.so` dropped before
/// the scan loop) withholds the whole shape, and the unselected processes
/// sharing it stay counted in the remainder.
///
/// A maps key is not one physical file (Btrfs subvolumes share one maps
/// device while numbering inodes independently), so each member counts
/// as proved only with key-global proof (`key_is_identity`): negative
/// evidence for file A must never credit a process mapping different
/// file B under the same key. Without that proof the whole shape is
/// withheld — per-range `map_files` proof in unselected processes is not
/// wired into this counter, so absence of proof stays in the remainder
/// rather than crediting. Pure over the scan's own result, so the twins
/// pin it without `/proc`.
pub(crate) fn credited_scan_shape(
    complete: bool,
    own_shape: &BTreeSet<ObjectKey>,
    modules: &[ScannedModule],
    examined: &[ExaminedObject],
) -> Option<BTreeSet<ObjectKey>> {
    if !complete || own_shape.is_empty() {
        return None;
    }
    let proved: BTreeSet<ObjectKey> = modules
        .iter()
        .filter(|module| module.key_is_identity)
        .map(|module| module.key)
        .chain(
            examined
                .iter()
                .filter(|object| object.key_is_identity)
                .map(|object| object.key),
        )
        .collect();
    if own_shape.iter().all(|key| proved.contains(key)) {
        Some(own_shape.clone())
    } else {
        None
    }
}

/// The pass-cursor member outcome a waited scan owes (N1): a scan
/// cut short by a capture-budget stop files `CutShortBudgetStop`
/// even though it defers whole. Handle-class waits record nothing
/// (as before), and a scan that ran under an already-stopped
/// budget never got a working turn.
pub(super) fn waited_member_outcome(
    stop_before: Option<&str>,
    causes: &[WaitCause],
) -> Option<crate::discovery::scan_pass::MemberOutcome> {
    if stop_before.is_some() {
        return None;
    }
    causes
        .iter()
        .any(|cause| cause.is_capture_budget_stop())
        .then_some(crate::discovery::scan_pass::MemberOutcome::CutShortBudgetStop)
}

/// Pids in `sweep` that are kernel threads with no user address space, to
/// be excluded before the deep-scan cap is applied: a successfully-read
/// but empty maps snapshot (never an unavailable one) plus the
/// `PF_KTHREAD` flag in `{proc_root}/<pid>/stat`. Callers count every
/// excluded pid on the pass budget's kernel-thread note and select from
/// the rest, so leftover slots reach user processes instead of threads
/// that can never call a provider. Fail-closed: an unreadable or
/// unparsable stat, a missing flag, a non-empty snapshot, or an
/// unavailable pid all stay eligible. Selection reads a snapshot: a pid
/// recycled between the sweep and the stat read is handled no worse than
/// today's deep-scan classification of a changed generation.
pub(crate) fn kernel_thread_exclusions(
    sweep: &SweepSnapshots,
    unavailable: &BTreeSet<u32>,
    proc_root: &Path,
) -> BTreeSet<u32> {
    kernel_thread_exclusions_with(sweep, unavailable, &mut |pid| {
        std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat"))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MapsSnapshot {
    Read(Vec<MapEntry>),
    Unavailable,
}

/// Discovery for one capture: scan the scope, read and corroborate any manifests,
/// merge into one plan, pin every object, and record how all of it was found.
/// Task 1.6 experiment switch, read once per discovery (read-only, so
/// parallel tests without the variable set always observe `false`).
pub(super) fn broad_admit_from_env() -> bool {
    std::env::var_os("P11SCOPE_BROAD_ADMIT").is_some_and(|value| value == "1")
}

/// Retains a named capture's scope-resolution view with its scan
/// pending (view-collapse fix8 F3): an initial deferral (reserve,
/// handle budget, or pin wait) must pend the original generation for
/// a retry tick instead of terminating startup at the named-view
/// guard. The retained view keeps its pidfd custody — the retry tick
/// rescans the same generation through its bound refresh, never a
/// pid reopen — and the session starts over the pending view. No-op
/// without a held named view (non-named scopes, or an already-taken
/// view): their pids re-enumerate without a custody promise.
pub(super) fn retain_named_view_pending(
    discovered: &mut Engine,
    named_view: &mut Option<ProcessView>,
) {
    let Some(view) = named_view.take() else {
        return;
    };
    // The ID pool is empty at initial discovery, so this retains;
    // a failure keeps today's terminal shape (plus the filed gap)
    // rather than installing an unowned view.
    if discovered.retain_view_id(view.id()).is_err() {
        return;
    }
    // Pushed before the refresh binds: the request owner is the
    // retained view, so the retry can only serve the original
    // generation. The queue is empty at initial discovery, so the
    // request is accepted; the handles-first mark is filed by the
    // deferring break beside this call.
    let pid = view.pid();
    discovered.views.push(view);
    discovered.request_refresh(pid, crate::attach::monotonic_ns());
}

/// Modules whose offsets nothing corroborated, plus every `--manifest` ignored
/// as stale (§4.12 case 4). An ignored manifest never becomes a plan module, so
/// the filter cannot see it — and a stale manifest supplied for exactly the
/// provider the scan cannot read leaves that provider unobserved with nothing
/// else in the document to notice. Counted here, it forces `PARTIAL`.
pub(super) fn uncorroborated_count(
    plan: &plan::AttachPlan,
    identity_mismatches: usize,
    manifest_fallbacks: usize,
) -> u64 {
    let uncorroborated = plan
        .modules
        .iter()
        .filter(|m| {
            (m.source.contains("manifest") || m.source.contains("prearm")) && !m.corroborated
        })
        .count();
    (uncorroborated + identity_mismatches + manifest_fallbacks) as u64
}

/// The merge refuses an over-capacity module whole rather than attaching a
/// prefix (`plan::merge`). One provider over the ceiling must not cost the
/// capture the other providers could still have shared, so a refusal is
/// reported — it reaches `evidence.modules_skipped` and forces PARTIAL — rather
/// than aborting. It stays an error only when it leaves nothing to attach: an
/// empty capture whose emptiness was caused by a refusal is not the "no modules
/// discovered" case (spec §4.10) and must not read like it.
///
/// A proxy closure array waiting for a published table is not a capacity
/// refusal: it attaches nothing yet whatever the free capacity, and the
/// providers it forwards to attach as they load. A capture whose only gaps
/// are such closures starts, PARTIAL, like one with nothing mapped yet.
pub(super) fn refusal_error(plan: &plan::AttachPlan) -> Option<String> {
    // Reads the public gap list, not the merge-time kinds: the start gate
    // also judges hand-built plans, which carry gaps without refused
    // records. The pause-seed check beside it decides on types.
    let refused = plan
        .modules_skipped
        .iter()
        .find(|skipped| !plan::is_closure_awaiting_publication(&skipped.reason))?;
    plan.slots.is_empty().then(|| {
        format!(
            "every module discovery found was refused at the {} attach-slot ceiling, \
             leaving nothing to attach - first refusal: {} - {}",
            p11scope_ebpf_common::MAX_SLOTS,
            refused.subject,
            refused.reason
        )
    })
}

/// Placement of one count-only seed against the candidate plan: the
/// loader hook's per-seed verdict, shared by the seed loop so the
/// terminal-or-partial mapping stays pinned in one place.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SeedPlacement {
    /// The seed needs no plan work: an unpublished closure's seed is
    /// terminal for the cycle.
    Terminal,
    /// The seed placed a provisional slot (or needed none).
    Placed,
    /// The seed is a counted incompleteness with this cause.
    Partial(&'static str),
}

pub(super) fn place_count_only_seed(
    candidate: &mut LiveCandidate,
    seed: &CountOnlySeedWork,
) -> SeedPlacement {
    let (first, second) = {
        let mut owners = candidate
            .plan
            .modules
            .iter()
            .filter(|module| module.object == seed.object);
        (
            owners.next().map(|module| module.id),
            owners.next().is_some(),
        )
    };
    let Some(module) = first else {
        if seed_without_owner_is_terminal(candidate, seed) {
            return SeedPlacement::Terminal;
        }
        return SeedPlacement::Partial(
            "a C_GetFunctionList seed had no unique candidate module owner",
        );
    };
    if second {
        return SeedPlacement::Partial(
            "a C_GetFunctionList seed had no unique candidate module owner",
        );
    }
    match candidate
        .plan
        .add_provisional_get_function_list(plan::ProvisionalGetFunctionList {
            module,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset,
        }) {
        Ok(Some(slot)) => {
            candidate.delta.new.push(slot);
            SeedPlacement::Placed
        }
        Ok(None) => SeedPlacement::Placed,
        Err(_) => SeedPlacement::Partial(
            "a C_GetFunctionList seed could not be added to the candidate plan",
        ),
    }
}

pub(super) const MANIFEST_FALLBACK_WITHOUT_PIN_SUBJECT: &str = "manifest object fallback";

/// One `discovery_evidence` gap with optional pin-omission provenance.
/// `None` marks gaps outside the planned-object class (manifest fallback
/// replacement pins), which never settle.
#[derive(Debug)]
pub(crate) struct PinEvidenceGap {
    pub skip: Skipped,
    pub provenance: Option<PinGapProvenance>,
    /// The dropped-slot arm only: the live slot pin's full opened
    /// identity at filing (the filing filter proves the pin present;
    /// `None` for an unhashed pin, whose gap stays a skip). Every other
    /// arm leaves this `None` and resolves baselines at recording.
    pub slot_baseline: Option<PinnedTimingKey>,
    /// True only for the dropped-slot context subtype (hg F2): the gap
    /// needs the publisher module's baseline in addition to the slot's.
    pub dropped_slot: bool,
}

pub(super) fn corroboration_label(outcome: Corroboration) -> &'static str {
    match outcome {
        Corroboration::Uncorroborated => "uncorroborated",
        Corroboration::Agreed => "agreed",
        Corroboration::Conflict => "conflict",
        Corroboration::ScanEmpty => "scan_empty",
        Corroboration::IdentityMismatch => "identity_mismatch",
    }
}

pub(super) fn manifest_outcome_locator(
    manifest: &Manifest,
    pins: &PinnedObjects,
) -> Option<ManifestOutcomeLocator> {
    let mut modules = manifest
        .objects
        .iter()
        .filter(|object| object.path == manifest.module_path);
    let object = modules.next()?;
    if modules.next().is_some() {
        return None;
    }
    let id = pins.id_for_path(&object.path)?;
    let summary = pins.summary(id)?;
    Some(ManifestOutcomeLocator {
        key: summary.key,
        path: object.path.clone(),
    })
}

pub(super) fn pending_corroboration(
    view: Option<&ScanView<'_>>,
    manifest: &Manifest,
    manifest_pins: &PinnedObjects,
    label: &'static str,
) -> Result<PendingCorroboration> {
    let owners: Vec<_> = view
        .map(|view| {
            view.modules
                .iter()
                .map(|module| OutcomeOwner::Scan(ScanOutcomeLocator::module(module)))
                .collect()
        })
        .unwrap_or_else(|| {
            manifest_outcome_locator(manifest, manifest_pins)
                .map(OutcomeOwner::Manifest)
                .into_iter()
                .collect()
        });
    if owners.is_empty() {
        bail!(
            "an accepted manifest outcome had no exact opened object instance to bind after reconciliation"
        );
    }
    Ok(PendingCorroboration { owners, label })
}

pub(super) fn bind_pending_corroboration(
    pending: Vec<PendingCorroboration>,
    modules: &[ReconciledModule],
    pinned: &PinnedObjects,
    counters: &mut DiscoveryCounters,
) -> Result<BTreeSet<PinnedObjectId>> {
    let mut corroborated = BTreeSet::new();
    for outcome in pending {
        let objects: Option<BTreeSet<_>> = outcome
            .owners
            .iter()
            .map(|owner| resolve_outcome_owner(owner, modules, pinned))
            .collect();
        let Some(objects) = objects.filter(|objects| !objects.is_empty()) else {
            bail!(
                "an accepted manifest outcome lost its exact final object during identity reconciliation"
            );
        };
        if matches!(outcome.label, "agreed" | "conflict") {
            corroborated.extend(&objects);
        }
        counters.corroboration.push((objects, outcome.label));
    }
    Ok(corroborated)
}

/// How long one live discovery frame may work before it defers the rest of
/// its records, deferred loader scans, loader arming and export attach to
/// the next frame (H-1). A frame used to run all of it with no clock check —
/// 4-5.6 s ticks were measured — while EVENTS, signals, pause stops and
/// first-use attach waited. 100 ms is a tenth of the default profile frame
/// and half the trace frame; one item already started is always finished,
/// so a frame overruns by at most one item. Pause cycles and terminal
/// drains are never bounded by it: they must finish their causal work.
pub(crate) const LIVE_FRAME_WORK_BUDGET_NS: u64 = 100_000_000;

pub(super) fn format_module_refusal(subject: &str, reason: &str) -> String {
    // The stderr verdict agrees with the report: a partially covered
    // module (growth kept, closure prefix, provider prefix) is named
    // partial, never refused. Whole refusals keep their verb.
    let verb = if crate::plan::is_partial_coverage(reason) {
        "module partially covered"
    } else {
        "module refused"
    };
    format!(
        "p11scope: {verb}: {} - {}",
        render::escape_controls(subject),
        render::escape_controls(reason)
    )
}

/// The default-verbosity aggregate for whole capacity refusals: one line
/// naming the provider files no slot watched, so a reader without `-v`
/// still sees the real gaps. `None` when nothing was refused whole.
pub(super) fn format_capacity_refusal_summary(refused: &[&str]) -> Option<String> {
    if refused.is_empty() {
        return None;
    }
    let names: Vec<String> = refused
        .iter()
        .take(3)
        .map(|name| render::escape_controls(name).into_owned())
        .collect();
    let mut line = format!(
        "p11scope: {} provider file(s) not watched (attach slots): {}",
        refused.len(),
        names.join(", ")
    );
    if refused.len() > 3 {
        line.push_str(&format!(" and {} more", refused.len() - 3));
    }
    line.push_str(" - see Module gaps in the report");
    Some(line)
}

/// The default-verbosity line for a host-sized attach-slot ceiling: one
/// plain line naming the effective ceiling, the compiled ceiling and the
/// budget inputs. `None` when the ceiling loaded unchanged.
pub(super) fn format_slot_sizing_summary(sizing: &crate::capacity::SlotSizing) -> Option<String> {
    if !sizing.downsized() {
        return None;
    }
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    Some(format!(
        "p11scope: attach slots sized to {} of {} (STATS budget {} MiB at {} possible CPUs, {} GiB RAM)",
        sizing.effective_slots,
        sizing.requested_slots,
        sizing.budget_bytes / MIB,
        sizing.possible_cpus,
        sizing.mem_total_bytes / GIB,
    ))
}

/// Locates one exact scan module and an injective table proof for every manifest
/// surface this stale object would remove. Raw paths and mapping keys only locate
/// this pending candidate; reconciliation binds it to canonical opened identities.
pub(super) fn scanned_replacement(
    manifest: &Manifest,
    stale: &StaleManifestObject,
    modules: &[ScannedModule],
    pinned: &PinnedObjects,
    manifest_pins: &PinnedObjects,
) -> Option<CandidateFallbackProof> {
    let object = manifest
        .objects
        .iter()
        .find(|object| object.id == stale.object)?;
    let (recorded_key, provenance_path) = manifest_object_key(manifest, stale.object)?;
    let is_module = object.path == manifest.module_path;
    let requirements = fallback_requirements(manifest, stale.object, is_module)?;
    let module_owners: BTreeSet<_> = if is_module {
        BTreeSet::new()
    } else {
        let view = scan_view(manifest, modules, pinned, manifest_pins)?;
        if !view.agrees {
            return None;
        }
        view.modules
            .iter()
            .map(|module| (module.view, module.key))
            .collect()
    };
    let mut selected: Option<CandidateFallbackProof> = None;
    for module in modules {
        if !is_module && !module_owners.contains(&(module.view, module.key)) {
            continue;
        }
        let module_id = pinned.id_for_scanned(module, module.key, &module.path);
        let locator = CandidateFallbackProof {
            module_view: module.view,
            module_key: module.key,
            module_path: module.path.clone(),
            recorded_key,
            object_path: object.path.clone(),
            provenance_path: provenance_path.to_string(),
            is_module,
            replacement: PinnedObjectId(u32::MAX),
            tables: Vec::new(),
        };
        if is_module
            && !module_id.is_some_and(|id| {
                relation_matches(&locator, module.key, &module.path)
                    && pinned
                        .summary(id)
                        .is_some_and(|summary| summary.key == recorded_key)
            })
        {
            continue;
        }
        let claims: Vec<_> = module
            .tables
            .iter()
            .map(|table| raw_table_claims(module, table, pinned, &locator))
            .collect();
        let Some(assignment) = injective_table_assignment(&requirements, &module.tables, &claims)
        else {
            continue;
        };
        let replacement = if is_module {
            module_id?
        } else {
            let target_ids: BTreeSet<_> = assignment
                .iter()
                .flat_map(|table| &module.tables[*table].entries)
                .filter(|entry| relation_matches(&locator, entry.object, &entry.object_path))
                .filter_map(|entry| pinned.id_for_scanned(module, entry.object, &entry.object_path))
                .collect();
            if target_ids.len() != 1 {
                continue;
            }
            *target_ids.first()?
        };
        let candidate = CandidateFallbackProof {
            replacement,
            tables: assignment
                .into_iter()
                .zip(requirements.iter().cloned())
                .map(|(table, requirement)| CandidateTableProof {
                    address: module.tables[table].address,
                    requirement,
                })
                .collect(),
            ..locator
        };
        match &selected {
            Some(existing) if existing.replacement != candidate.replacement => return None,
            Some(_) => {}
            None => selected = Some(candidate),
        }
    }
    selected
}

pub(super) fn bind_fallback_proof(
    candidate: &CandidateFallbackProof,
    modules: &[ReconciledModule],
) -> Option<(PinnedObjectId, BoundFallbackProof)> {
    let mut matching = modules.iter().filter(|module| {
        module.scanned.view == candidate.module_view
            && module.scanned.key == candidate.module_key
            && module.scanned.path == candidate.module_path
    });
    let module = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    let mut bound_tables = Vec::with_capacity(candidate.tables.len());
    let mut required_targets = BTreeMap::new();
    let mut replacement_ids = BTreeSet::new();
    for table_proof in &candidate.tables {
        let mut matching = module
            .scanned
            .tables
            .iter()
            .enumerate()
            .filter(|(_, table)| table.address == table_proof.address);
        let (table_index, table) = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        let claims = bound_table_claims(module, table_index, candidate);
        if !requirement_covered(&table_proof.requirement, table, &claims) {
            return None;
        }
        for (name, count) in &table_proof.requirement.resolved_names {
            let mut remaining = *count;
            for (entry, object) in table.entries.iter().zip(&module.entry_objects[table_index]) {
                if entry.name != name
                    || !candidate.is_module
                        && !relation_matches(candidate, entry.object, &entry.object_path)
                {
                    continue;
                }
                replacement_ids.insert(*object);
                *required_targets
                    .entry(RequiredTarget {
                        object: *object,
                        file_offset: entry.file_offset,
                        name: name.clone(),
                    })
                    .or_insert(0) += 1;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
            if remaining != 0 {
                return None;
            }
        }
        bound_tables.push(BoundTableProof {
            address: table.address,
            version: table.version,
            entries: table.entries.len(),
        });
    }
    let replacement = if candidate.is_module {
        module.object
    } else {
        if replacement_ids.len() != 1 {
            return None;
        }
        *replacement_ids.first()?
    };
    Some((
        replacement,
        BoundFallbackProof {
            module: module.object,
            tables: bound_tables,
            required_targets,
        },
    ))
}

pub(super) fn filter_manifest_fallbacks(
    manifest: &mut Manifest,
    stale: &BTreeSet<u32>,
) -> Result<()> {
    // A getter locates code in one exact file: a stale object's getter
    // has no replacement location, so it leaves with its object (the
    // stale object's own gap names the loss).
    manifest.getters.retain(|getter| {
        !matches!(
            getter.resolution,
            Resolution::Resolved { object, .. } if stale.contains(&object)
        )
    });
    for surface in &mut manifest.surfaces {
        for function in &mut surface.functions {
            if matches!(
                function.resolution,
                Resolution::Resolved { object, .. } if stale.contains(&object)
            ) {
                function.resolution = Resolution::UnusableFile {
                    reason: FALLBACK_UNUSABLE_REASON.into(),
                    path_hex: String::new(),
                };
            }
        }
    }

    let provenance: Vec<Option<usize>> = manifest
        .objects
        .iter()
        .map(|object| plan::provenance_of(manifest, object))
        .collect();
    let mut ids = BTreeMap::new();
    let mut objects = Vec::new();
    let mut kept_provenance = BTreeSet::new();
    for (index, object) in manifest.objects.iter().enumerate() {
        if stale.contains(&object.id) {
            continue;
        }
        let new_id = u32::try_from(objects.len()).expect("manifest object cap fits u32");
        ids.insert(object.id, new_id);
        let mut object = object.clone();
        object.id = new_id;
        objects.push(object);
        if let Some(provenance) = provenance[index] {
            kept_provenance.insert(provenance);
        }
    }
    manifest.objects = objects;
    manifest.provenance_objects = std::mem::take(&mut manifest.provenance_objects)
        .into_iter()
        .enumerate()
        .filter_map(|(index, object)| kept_provenance.contains(&index).then_some(object))
        .collect();
    for surface in &mut manifest.surfaces {
        for function in &mut surface.functions {
            if let Resolution::Resolved { object, .. } = &mut function.resolution {
                *object = ids[object];
            }
        }
    }
    for getter in &mut manifest.getters {
        if let Resolution::Resolved { object, .. } = &mut getter.resolution {
            *object = ids[object];
        }
    }
    manifest.alias_groups.retain_mut(|group| {
        let Some(object) = ids.get(&group.object).copied() else {
            return false;
        };
        group.object = object;
        true
    });
    let problems = validate_structure(manifest);
    if !problems.is_empty() {
        bail!(
            "manifest became structurally invalid after stale-object fallback: {}",
            problems.join("; ")
        );
    }
    Ok(())
}

/// Merge the rebuilt aggregate into the cumulative retry totals, then
/// clear every noise source so live accumulation starts fresh. Shared by
/// the initial-discovery flush and the stale-view flush: both rebuild
/// first (folding base and scan-input noise into the aggregate), then
/// flush here — one site pins both.
pub(super) fn flush_rebuilt_noise_to_totals(discovered: &mut Engine) {
    discovered.noise_totals.merge(&discovered.counters.noise);
    discovered.counters.noise.clear();
    discovered.base_counters.noise.clear();
    for input in discovered.scan_inputs.values_mut() {
        input.counters.noise.clear();
    }
}

pub(super) fn start_retained_with<S>(
    discovered: &mut Engine,
    named: bool,
    mut stale_views: impl FnMut(&[ProcessView]) -> Vec<ProcessViewId>,
    mut start: impl FnMut(&plan::AttachPlan, &PinnedObjects) -> Result<S>,
) -> Result<S> {
    if named && discovered.views.len() != 1 {
        // A named scope always carries its PID; anything else here is a
        // test fixture, which keeps the internal wording. A pid with no
        // live process fails typed, so the caller passes the one line
        // through instead of wrapping it in attach context.
        if let Scope::Pid(pid) = &discovered.scope
            && crate::process::generation_gone(*pid)
        {
            return Err(crate::process::MissingNamedProcess { pid: *pid }.into());
        }
        let message = match &discovered.scope {
            Scope::Pid(pid) => missing_named_process_message(*pid),
            _ => "the named process generation was not retained through discovery".to_string(),
        };
        bail!("{message}");
    }
    // Before any session exists a stale view costs one plan rebuild, and each
    // pass removes at least one accepted view, so this is bounded by them.
    loop {
        let stale = stale_views(&discovered.views);
        if stale.is_empty() {
            break;
        }
        if named {
            bail!("the named process generation changed before attach");
        }
        remove_stale_views(discovered, &stale)?;
    }

    let session = start(&discovered.plan, &discovered.pinned)?;
    let stale = stale_views(&discovered.views);
    if stale.is_empty() {
        return Ok(session);
    }
    if named {
        // No event/map consumer can see this session. Dropping it first tears
        // down every just-created link before the named capture fails.
        drop(session);
        bail!("the named process generation changed while attaching");
    }
    // H-2: a multi-process capture starts once. Restarting the whole session
    // for an ambient exit during the seconds-long load and attach detached
    // every link and attached them all again, once per exit and with no bound.
    // A view that went stale meanwhile is retired live instead, like any
    // member that ends mid-capture: the startup record pass settles it — a
    // provable exit as an expected removal, anything else as a counted
    // generation loss — and its conservative replay retires every endpoint
    // only that view owned. Until then its links stay exactly the ones the
    // accepted plan names.
    let stale: BTreeSet<_> = stale.into_iter().collect();
    discovered.queue_stale_views(&stale, &mut PendingViewRetirements::new());
    Ok(session)
}

/// 6.14 Option A capture-local state: the mapped/unknown counts plus
/// the bounded per-PID exec-timing behind the late-watch rule.
/// Active only while extensive mode is armed; the published key is
/// `None` otherwise.
#[derive(Debug, Default)]
pub(crate) struct ExitMappingState {
    pub(super) enabled: bool,
    pub(super) mapped: u64,
    pub(super) unknown: u64,
    pub(super) execs: BTreeMap<u32, u64>,
    #[cfg(test)]
    pub(super) reasons: Vec<ExitMappingReason>,
}

impl ExitMappingState {
    pub(super) fn set_enabled(&mut self, on: bool) {
        self.enabled = on;
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    /// Record one EXEC observed during the capture. Every EXEC
    /// counts as observed (observation, not authority: no ticket
    /// gate); a re-exec overwrites, and a full table evicts the
    /// smallest PID first, mirroring the Option B stash bound.
    pub(super) fn note_exec(&mut self, pid: u32, hook_ts_ns: u64) {
        if !self.enabled {
            return;
        }
        if self.execs.len() >= elf_needed::HINT_MAX_EXE_STASH_ENTRIES
            && !self.execs.contains_key(&pid)
        {
            self.execs.pop_first();
        }
        self.execs.insert(pid, hook_ts_ns);
    }

    /// An admitted PID's exits match its admission, never a gap, so
    /// its exec timing is dead. Dropping it also bounds the table
    /// against long-lived processes that never gap.
    pub(super) fn drop_exec_for_pid(&mut self, pid: u32) {
        self.execs.remove(&pid);
    }

    /// Classify one novel unmatched kind-7 exit (the caller checked
    /// the kind) into exactly one split entry, in contract priority
    /// order: refused hooks, shared mm, local fault, late watch,
    /// then named slots. Unarmed captures record nothing. There is
    /// no negative outcome: every non-`Mapped` reason feeds the
    /// single `unknown` count.
    pub(super) fn classify(&mut self, record: &DiscoveryRecord, hooks_refused: bool) {
        debug_assert_eq!(record.kind, DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        if !self.enabled {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let status = record.status_flags;
        let timely_exec = self
            .execs
            .get(&pid)
            .is_some_and(|exec_ts| *exec_ts < record.hook_ts_ns);
        let reason = if hooks_refused || status & DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED != 0 {
            ExitMappingReason::UnknownHooksRefused
        } else if status & DISCOVERY_STATUS_EXIT_MAP_SHARED_MM != 0 {
            ExitMappingReason::UnknownSharedMm
        } else if status & DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT != 0 {
            ExitMappingReason::UnknownLocalFault
        } else if !timely_exec {
            ExitMappingReason::UnknownLateWatch
        // OVERFLOW is deliberately not an arm: named slots still
        // count as `mapped` when the leader record overflowed (the
        // set may be partial, but what is named was observed).
        } else if record.pointers[..RECORD_SLOTS]
            .iter()
            .any(|cell| (1..=u64::from(FILE_SLOTS)).contains(cell))
        {
            ExitMappingReason::Mapped
        } else {
            ExitMappingReason::UnknownEmpty
        };
        match reason {
            ExitMappingReason::Mapped => {
                self.mapped = self.mapped.saturating_add(1);
            }
            _ => {
                self.unknown = self.unknown.saturating_add(1);
            }
        }
        #[cfg(test)]
        self.reasons.push(reason);
    }
}

/// Per-arm aggregate counts for the startup `loader_arming` marker.
pub(super) struct InitialArmCounts {
    pub(super) views: u64,
    pub(super) gated: u64,
    pub(super) attempted: u64,
    pub(super) attached: u64,
}
