//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/initial_plan.rs

use super::*;

pub(in crate::discovery::engine) fn discover_plan(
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
    discovered.selection.configure(
        broad_admit_from_env(),
        a.metrics && a.counter_mode.is_none(),
    );
    discovered.inputs.set_command_line(scope, a);
    discovered.watch_child_programs(scope);
    discovered.open_unseen_book();
    discovered.budget.set_excludes(a.exclude_modules.clone());
    // Only the program objects that manifests name here are read as getter
    // objects: a getter that a hook sees later adds no file.
    discovered
        .budget
        .set_getter_objects(getter_manifest_objects(&a.manifests));
    // P-C phase 2 (§6.2): start the pre-arm witness BEFORE the scope-start
    // stamp, so its hooks precede every observation. No pre-arm modules
    // or an unavailable startup leaves no witness: today's output.
    let pin_list: &[PathBuf] = if a.module_only.is_empty() {
        &a.prearm_modules
    } else {
        &a.module_only
    };
    let mut prearm_witness_live = if pin_list.is_empty() {
        None
    } else {
        match crate::attach::prearm_witness::start(
            pin_list,
            scope,
            matches!(
                crate::pidns::observer(),
                crate::pidns::ObserverPidNs::Initial
            ),
            &mut discovered.budget,
        ) {
            Ok(witness) => Some(witness),
            Err(reason) => {
                // "ftrace" alone reads as "switch ftrace on": say which of
                // the two it is, off or not readable.
                let detail = match &reason {
                    crate::attach::prearm_witness::Unavailable::Ftrace(why) => format!(" ({why})"),
                    _ => String::new(),
                };
                eprintln!(
                    "p11scope: pre-arm witness unavailable: {}{detail}",
                    reason.class()
                );
                None
            }
        }
    };
    // The capture's scope start, before any observation: the outer bound of
    // every unobserved window. (The `run` path overrides with its pre-spawn
    // instant once it knows it.)
    discovered
        .prearm_watch
        .set_scope_start_ns(crate::attach::monotonic_ns());
    // The witness records the stamp it precedes (condition 3).
    if let Some(witness) = prearm_witness_live.as_mut() {
        witness.scope_start_ns = discovered.prearm_watch.watches().scope_start_ns();
    }
    discovered.prearm_watch.install_witness(prearm_witness_live);
    discovered.turnover.set_scan_limit(
        a.max_scan_pids
            .filter(|cap| *cap > 0)
            .unwrap_or(MAX_SCAN_PIDS),
    );
    if !a.module_only.is_empty() {
        discovered.inputs.set_module_only(&a.module_only);
        super::module_only::pin_module_only(a, scope, &mut discovered, named_view)?;
        // The listed files' own tables, like `--prearm-module`: every
        // function is hooked before the first call.
        discovered.read_tables_of_named_files();
        super::module_only::finish_discovered_plan(&mut discovered)?;
        return Ok(discovered);
    }
    // `--module` names files to hook; those with an absolute path are
    // staged here like `--prearm-module`, so their tables are read before
    // the first call. Anything else stays a scan-time hint.
    let mut staged: Vec<PathBuf> = a.prearm_modules.clone();
    let mut hint_staged = Vec::new();
    for hint in &a.modules {
        if hint.is_absolute() && !staged.contains(hint) {
            staged.push(hint.clone());
            hint_staged.push(hint.clone());
        }
    }
    discovered.inputs.set_hint_staged(hint_staged);
    let (pids, unlisted) = scope_pids(scope);
    attribution::note_all(&unlisted);
    for skip in unlisted {
        discovered.cgroup.note_base_skip_once(skip);
    }
    // A confined observer reads almost nothing past here: sample once, warn
    // once, and record the named gap first so the startup line names the
    // confinement. Unconfined hosts skip this; a named pid never fills a sample.
    if let Some(block) = crate::process_access::detect(&pids) {
        crate::process_access::warn_once(&block);
        let skipped = Skipped {
            subject: crate::process_access::CHECK_NAME.into(),
            reason: crate::process_access::gap_reason(&block, None),
        };
        attribution::note(&skipped);
        discovered.cgroup.note_base_skip(skipped);
    }
    // The first tick's newcomer baseline: everything enumerated here was
    // observed at discovery, so only truly later arrivals read as newcomers.
    discovered
        .scheduler
        .note_enumeration(&pids.iter().copied().collect());
    // The pid the operator named is the capture; a cgroup's processes are many,
    // however few happen to be in it right now.
    let named = matches!(scope, Scope::Pid(_));
    let max_scan_pids = discovered.turnover.scan_limit();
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
                discovered.cgroup.note_base_skip_once(skipped);
            }
            let select_start = crate::attach::monotonic_ns();
            let selected = select_excluding_kernel_threads(
                &sweep,
                discovered.inputs.module_hints(),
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
            // cap is undiscovered, unprobed, and has nothing else to show. Formed after selection.
            let skipped = scan_cap_deferral(eligible, selected.len(), max_scan_pids, false)
                .skipped(&scope_label(scope));
            attribution::note(&skipped);
            discovered.cgroup.note_base_skip_once(skipped);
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
        discovered.cgroup.note_base_skip(skipped);
    }
    // Trusted reservation: before the scan loop, count every trusted
    // object (manifests parsed without views, pre-arm paths counted —
    // no opens) and hold that many rows aside, so scans admit into
    // `cap - R` and trusted pinning in today's position fits up to the
    // cap. Released after the C1/C2 loop below.
    let trusted_reserved = discovered
        .handles
        .reserve_trusted(count_trusted_reservation_rows(&a.manifests, &staged));
    // Library-handle cap, read live from the capture-owned table: at
    // most 1000 distinct library files held at once. One prune per pass
    // keeps the O(1) `len()` pre-check below honest; the in-loop
    // `acquire()` is exact, so a stale count only ever defers a pass
    // that the next pass admits.
    let library_cap = discovered.library_handle_cap();
    discovered.handles.prune_closed();
    // One shared teardown-deferral budget for this pass: at most 1 s of
    // teardown waiting in total, however many processes tear down at once.
    discovered.teardown_deferral = TeardownDeferralBudget::new();
    let mut member_outcomes = Vec::new();
    for (index, pid) in selected.iter().enumerate() {
        // The user asked for a stop: `profile` and `trace` end the start and
        // show nothing of this plan. `run` goes on to its report; its scope
        // holds one process at this time, and the first is always looked at.
        if index > 0 && cancel.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed)) {
            break;
        }
        // The pass counts its own opens against the snapshot (conservative
        // within the pass: drops are not subtracted; the fresh snapshot
        // bounds the drift every pass).
        if crate::fd_budget::reserve_defers(
            reserve_tick.as_ref(),
            crate::fd_budget::VIEW_ADMISSION_FD_RESERVE,
        ) {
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
            discovered.cgroup.note_base_skip(skipped);
            // Fix8 F3: a named capture's original generation pends for
            // a retry tick instead of terminating startup.
            retain_named_view_pending(&mut discovered, &mut named_view);
            break;
        }
        // Past the handle cap the rest wait for the next tick with their
        // counted named gap, never dropped; a later pass with freed
        // handles serves them instead of losing the work.
        if crate::fd_budget::library_handle_budget_exhausted(
            discovered.handles.table().len(),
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
            discovered.cgroup.note_base_skip(skipped);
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
                    discovered.cgroup.note_base_skip(skipped);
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
                // stays fatal too (deferred): its number is not free,
                // and only collected exits take the gap path above.
                if process::look(*pid).is_free() {
                    if let Some(skipped) = discovered.cgroup.unreadable_member(
                        *pid,
                        true,
                        &format!("the named process exited before discovery: {error}"),
                    ) {
                        attribution::note(&skipped);
                        discovered.cgroup.note_base_skip(skipped);
                    }
                    continue;
                }
                return Err(anyhow!(error));
            }
            Err(error) => {
                // Not even opened: the allowance is used up, not the process
                // gone.
                if discovered.budget.waits_for_next_pass() && discovered.retry_cut_scan(*pid) {
                    discovered.defer_startup_scans(&selected[index..]);
                    break;
                }
                // A zombie is an exited generation: silent like a reaped
                // exit instead of an unreadable-member skip.
                let gone = process::runs_no_more(*pid);
                if let Some(skipped) = discovered.cgroup.unreadable_member(
                    *pid,
                    gone,
                    &format!("the process generation could not be pinned: {error}"),
                ) {
                    attribution::note(&skipped);
                    discovered.cgroup.note_base_skip(skipped);
                    // The first tick tries it again, or counts its end.
                    discovered.mark_newcomer_arrival(*pid, crate::attach::monotonic_ns());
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
            discovered.cgroup.note_base_skip(skipped);
            break;
        }
        let mut counters = DiscoveryCounters::default();
        let broad_admit = discovered.selection.broad_admit();
        // View-collapse fix4: the shape proof comes from the scan
        // itself (its own initial maps plus its examined evidence),
        // never from a caller-side maps pre-read outside the scan's
        // validation bracket. Same scan work as `scan_process_view`;
        // only already-computed values are surfaced. The pin loop files
        // through the single `acquire()`, so one scan can no longer
        // retain past the cap; shares file no new row.
        let admits_before = discovered.handles.table().stats().admits;
        let stop_before = discovered.budget.stopped_reason();
        // The scan takes this mark on entry: a held view's empty decode
        // proves no absence (pre-relocation bytes under the freeze).
        discovered
            .budget
            .set_scan_view_held(discovered.member_stops.is_held(view.pid()));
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
            Filing::Acquire(discovered.handles.filer(), DeferredReason::Initial),
        );
        // 6.14 Option B: the scan observed this generation alive; learn
        // its executable path whether or not the scan completed.
        elf_needed::learn_view_exe(&mut discovered.extensive, &view);
        discovered.turnover.note_deep_scan();
        match unless_it_ended(&view, scan_result, |scan| scan.0.is_empty()) {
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
                        discovered.view_table.retain(view);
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
                    discovered.cgroup.note_dropped_scan(&counters);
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
                    discovered.cgroup.note_base_skip(skipped);
                    break;
                }
                // Cut short by the allowance that earlier scans used up: this
                // process and the rest are new to the first tick, which has a
                // whole allowance.
                if !named
                    && discovered.budget.waits_for_next_pass()
                    && discovered.retry_cut_scan(*pid)
                {
                    member_outcomes.push((
                        (*pid, view.start_time()),
                        crate::discovery::scan_pass::MemberOutcome::CutShortBudgetStop,
                        0,
                    ));
                    discovered.release_view_id(view.id());
                    discovered.defer_startup_scans(&selected[index..]);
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
                    tick.note_opened_n(discovered.handles.table().stats().admits - admits_before);
                }
                discovered.note_scan_observed(view.id(), view.view_admission(), &found);
                discovered.view_table.keep_scan(
                    view.id(),
                    ScanInput {
                        modules: found,
                        pins,
                        counters,
                    },
                );
                discovered.view_table.retain(view);
            }
            // Never-stop: a named pid that exits between listing and
            // scanning gaps exactly like a cgroup member and reports an
            // empty PARTIAL plan — never an abort with no report.
            Err(error) => {
                // Allocated but never admitted: the failed scan drops
                // this view, so its ID returns to the pool.
                discovered.release_view_id(view.id());
                discovered.cgroup.note_dropped_scan(&counters);
                // A zombie is an exited generation even when the pin fell
                // back to /proc identity: silent like a reaped exit
                // instead of an unreadable-member skip.
                let gone = view.runs_no_more();
                if let Some(skipped) = discovered.cgroup.unreadable_member(
                    *pid,
                    gone,
                    &format!("the process could not be scanned: {error:#}"),
                ) {
                    attribution::note(&skipped);
                    discovered.cgroup.note_base_skip(skipped);
                    // The first tick tries it again, or counts its end.
                    discovered.mark_newcomer_arrival(*pid, crate::attach::monotonic_ns());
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
            discovered.cgroup.note_base_skip(Skipped {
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
            let views_pids: Vec<u32> = discovered
                .view_table
                .views()
                .iter()
                .map(|view| view.pid())
                .collect();
            let deep_scanned = discovered.view_table.views().len();
            let shape_covered =
                deep_scan_shape_covered(&sweep, &views_pids, &excluded, &examined_shapes);
            discovered
                .turnover
                .note_deep_scan_selection(render::DeepScanSelection {
                    processes: eligible as u64,
                    deep_scanned: deep_scanned as u64,
                    shape_covered: shape_covered as u64,
                    scan_cap: max_scan_pids as u64,
                });
        }
    }

    discovered.seed_initial_cgroup_views();
    for path in &a.manifests {
        let manifest = read_manifest_file(path)
            .inspect_err(|_| discovered.cgroup.base_counters().report_notes())?;
        let pin_start = crate::attach::monotonic_ns();
        let pinning_result = pin_manifest_objects_deferred_in_views_with_budget_and_filing(
            &manifest,
            discovered.view_table.views(),
            &mut discovered.budget,
            Filing::Acquire(discovered.handles.filer(), DeferredReason::Trusted),
        );
        discovered.stage_timings.span(
            crate::timing::StageKind::Pin,
            "pin_manifest_objects",
            pin_start,
            crate::attach::monotonic_ns(),
        );
        let pinning = pinning_result.map_err(|error| {
            discovered.cgroup.base_counters().report_notes();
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
        let gaps = pinning.skipped.iter().chain(&pinning.refused);
        for skip in gaps.clone() {
            eprintln!(
                "p11scope: discovery skipped {} - {}",
                crate::render::escape_controls(&skip.subject),
                crate::render::escape_controls(&skip.reason)
            );
            attribution::note(skip);
        }
        discovered.cgroup.note_base_skips(gaps.cloned().collect());
        discovered.inputs.add_manifest(ManifestInput {
            path: path.clone(),
            manifest: pinning.manifest,
            pins: pinning.pins,
            stale: pinning.stale,
        });
    }

    if !staged.is_empty() {
        pin_staged(&mut discovered, scope, &staged)?;
    }
    discovered.handles.release_trusted(trusted_reserved);

    super::module_only::finish_discovered_plan(&mut discovered)?;
    Ok(discovered)
}

/// Staged inputs pin once at startup, after the manifests, through the
/// shared worker and budget (R2-D1-1/2/3). Per-path failures become
/// gaps naming the bad path; good pins continue. No staged input
/// populates `module_hints` or manufactures manifest claims.
pub(in crate::discovery::engine) fn pin_staged(
    discovered: &mut Engine,
    scope: &Scope,
    staged: &[PathBuf],
) -> Result<()> {
    let named_pid = match scope {
        Scope::Pid(pid) => Some(*pid),
        Scope::Cgroup { .. } | Scope::System => None,
    };
    let (prior_objects, prior_bytes) = discovered.inputs.pinned_totals();
    let pinning = pin_prearm_objects_in_views_with_budget_and_filing(
        staged,
        discovered.view_table.views(),
        named_pid,
        prior_objects,
        prior_bytes,
        &mut discovered.budget,
        Filing::Acquire(discovered.handles.filer(), DeferredReason::Trusted),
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
    discovered.cgroup.note_base_skips(pinning.skipped.clone());
    discovered.inputs.set_staged_requested(staged);
    for skip in &pinning.skipped {
        discovered.inputs.note_staged_skip(skip.clone());
    }
    // The scans ran before this: a name they matched has no gap here.
    discovered.withdraw_answered_module_gaps();
    eprintln!(
        "p11scope: pre-armed {} provider file(s) before any mapping",
        pinning.inputs.len()
    );
    discovered.inputs.set_prearm(PrearmInput {
        pins: pinning.pins,
        inputs: pinning.inputs,
    });
    discovered.read_tables_of_named_files();
    Ok(())
}
