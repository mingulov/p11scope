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

pub(super) fn manifest_acquisition_label(acquisition: &Acquisition) -> String {
    match acquisition {
        Acquisition::Ok => "ok".into(),
        Acquisition::Absent => "absent".into(),
        Acquisition::Empty => "empty".into(),
        Acquisition::Error { detail } => format!("error: {detail}"),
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

pub(super) const MANIFEST_FALLBACK_WITHOUT_PIN_SUBJECT: &str = "manifest object fallback";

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
    // Selection tables resolve into the same numbered objects, so a
    // selection function aimed at a stale object is unusable for the
    // same reason: without this its numeric id survives the
    // renumbering below and silently names another file. A degraded
    // table is inventory-incomplete, so the evidence says truncated.
    let mut selection_degraded = false;
    for table in &mut manifest.selection_evidence.tables {
        for function in &mut table.functions {
            if matches!(
                function.resolution,
                Resolution::Resolved { object, .. } if stale.contains(&object)
            ) {
                function.resolution = Resolution::UnusableFile {
                    reason: FALLBACK_UNUSABLE_REASON.into(),
                    path_hex: String::new(),
                };
                selection_degraded = true;
            }
        }
    }
    manifest.selection_evidence.selection_truncated |= selection_degraded;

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
    for table in &mut manifest.selection_evidence.tables {
        for function in &mut table.functions {
            if let Resolution::Resolved { object, .. } = &mut function.resolution {
                *object = ids[object];
            }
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

/// Wrong-data B195: the stale-object fallback renumbers surviving
/// objects and remaps surfaces, getters and alias groups — but not
/// `selection_evidence` tables. A selection function that resolved
/// into the stale object keeps its numeric id, which now names a
/// different file, with no gap: hooks and attribution silently move.
#[cfg(test)]
mod wrongdata_b195_tests {
    use super::*;
    use p11scope_manifest::identity::{IdentityKind, ObjectIdentity};
    use p11scope_manifest::manifest::WalkOutcome;
    use p11scope_manifest::manifest::{
        Acquisition, FunctionRecord, Manifest, ObjectRecord, ProvenanceObject, Resolution, SCHEMA,
        SelectionAcquisition, SelectionAuthority, SelectionEvidence, SelectionNameClass,
        SelectionQuery, SelectionRequest, SelectionTable, SelectionVersionClass, SurfaceRecord,
        SurfaceSource, Version,
    };
    use p11scope_manifest::validate::validate_structure;
    use std::collections::BTreeSet;

    fn identity(tag: &str) -> ObjectIdentity {
        ObjectIdentity {
            kind: IdentityKind::GnuBuildId,
            value: Some(tag.into()),
            sha256: Some(tag.repeat(32)),
            reusable: true,
            note: None,
        }
    }

    /// Three objects (the module plus two more) with a queried 3.0
    /// selection table whose `C_Initialize` resolves into `target`
    /// (mirrors `engine_tests::manifest_selection_evidence`).
    fn manifest_with_selection_ref(target: u32) -> Manifest {
        let objects = ["aa", "bb", "cc"]
            .iter()
            .enumerate()
            .map(|(index, tag)| ObjectRecord {
                id: index as u32,
                path: format!("/lib-{}.so", ["a", "b", "c"][index]),
                identity: identity(tag),
            })
            .collect::<Vec<_>>();
        let provenance_objects = objects
            .iter()
            .enumerate()
            .map(|(index, object)| ProvenanceObject {
                path: object.path.clone(),
                device_major: 8,
                device_minor: 1 + index as u64,
                inode: 101 + index as u64,
                identity: object.identity.clone(),
            })
            .collect();
        let functions = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: if field.name == "C_Initialize" {
                    Resolution::Resolved {
                        object: target,
                        file_offset: 0x1000,
                    }
                } else {
                    Resolution::NullPointer
                },
            })
            .collect();
        let mut queries = Vec::new();
        for selector in 0..5u8 {
            for flags in 0..=1u64 {
                let (name, version) = match selector {
                    0 => (SelectionNameClass::Null, SelectionVersionClass::Null),
                    1 => (
                        SelectionNameClass::ExactStandard,
                        SelectionVersionClass::Null,
                    ),
                    2 => (
                        SelectionNameClass::ExactStandard,
                        SelectionVersionClass::V3_0,
                    ),
                    3 => (
                        SelectionNameClass::ExactStandard,
                        SelectionVersionClass::V3_1,
                    ),
                    _ => (
                        SelectionNameClass::ExactStandard,
                        SelectionVersionClass::V3_2,
                    ),
                };
                let request = SelectionRequest {
                    name,
                    version,
                    flags,
                };
                queries.push(if selector == 2 && flags == 0 {
                    SelectionQuery {
                        selector,
                        request,
                        rv: 0,
                        result: Some(request),
                        inventory_matches: Vec::new(),
                        selection_table: Some(0),
                        authority: SelectionAuthority::SelectionCountOnly,
                        helper_failure: None,
                    }
                } else {
                    SelectionQuery {
                        selector,
                        request,
                        rv: 1,
                        result: None,
                        inventory_matches: Vec::new(),
                        selection_table: None,
                        authority: SelectionAuthority::None,
                        helper_failure: None,
                    }
                });
            }
        }
        Manifest {
            schema: SCHEMA.into(),
            module_path: "/lib-a.so".into(),
            objects,
            provenance_objects,
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Absent,
                version: None,
                walk: WalkOutcome::NotWalked,
                functions: Vec::new(),
            }],
            vendor_interfaces: Vec::new(),
            alias_groups: Vec::new(),
            selection_evidence: SelectionEvidence {
                acquisition: SelectionAcquisition::Queried,
                queries,
                tables: vec![SelectionTable {
                    id: 0,
                    version: Version { major: 3, minor: 0 },
                    walk: WalkOutcome::Full,
                    functions,
                    semantic_authorized: false,
                }],
                selection_truncated: false,
            },
            getters: Vec::new(),
        }
    }

    #[test]
    fn stale_object_fallback_keeps_selection_functions_on_their_file() {
        let mut manifest = manifest_with_selection_ref(1);
        assert!(
            validate_structure(&manifest).is_empty(),
            "precondition: the manifest is valid before the fallback: {:?}",
            validate_structure(&manifest)
        );
        filter_manifest_fallbacks(&mut manifest, &BTreeSet::from([1]))
            .expect("fallback succeeds; the mis-remap below is silent, not a bail");
        // Object 1 ("/lib-b.so") is gone; surviving id 1 now names
        // old object 2 ("/lib-c.so"). The selection function must not
        // still resolve there: either it follows its file (impossible
        // for a stale target) or it is marked unusable like surfaces.
        let table = manifest
            .selection_evidence
            .tables
            .iter()
            .find(|table| table.id == 0)
            .expect("selection table survives the fallback");
        let init = table
            .functions
            .iter()
            .find(|function| function.name == "C_Initialize")
            .expect("C_Initialize survives the fallback");
        match &init.resolution {
            Resolution::Resolved { object, .. } => {
                let target = manifest
                    .objects
                    .iter()
                    .find(|record| record.id == *object)
                    .expect("resolved selection names an existing object");
                assert_eq!(
                    target.path, "/lib-b.so",
                    "selection still resolves into the stale file's id, now a different object"
                );
            }
            Resolution::UnusableFile { .. } => {}
            other => panic!("unexpected selection resolution after fallback: {other:?}"),
        }
    }

    #[test]
    fn surviving_selection_function_follows_its_file_after_fallback() {
        let mut manifest = manifest_with_selection_ref(2);
        filter_manifest_fallbacks(&mut manifest, &BTreeSet::from([1]))
            .expect("fallback succeeds with a surviving selection target");
        assert!(
            !manifest.selection_evidence.selection_truncated,
            "a fallback that degrades no selection table marks nothing truncated"
        );
        // Old object 2 ("/lib-c.so") is renumbered to 1; the
        // selection function follows its file there.
        let table = manifest
            .selection_evidence
            .tables
            .iter()
            .find(|table| table.id == 0)
            .expect("selection table survives the fallback");
        let init = table
            .functions
            .iter()
            .find(|function| function.name == "C_Initialize")
            .expect("C_Initialize survives the fallback");
        match &init.resolution {
            Resolution::Resolved { object, .. } => {
                let target = manifest
                    .objects
                    .iter()
                    .find(|record| record.id == *object)
                    .expect("resolved selection names an existing object");
                assert_eq!(target.path, "/lib-c.so");
                assert_eq!(*object, 1);
            }
            other => panic!("a surviving selection target stays resolved: {other:?}"),
        }
    }

    #[test]
    fn stale_selection_function_marks_evidence_truncated() {
        let mut manifest = manifest_with_selection_ref(1);
        filter_manifest_fallbacks(&mut manifest, &BTreeSet::from([1]))
            .expect("a degraded selection table stays valid once marked truncated");
        assert!(
            manifest.selection_evidence.selection_truncated,
            "losing a selection target degrades the table, so the evidence says truncated"
        );
    }
}
