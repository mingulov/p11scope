//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/initial_plan.rs

use super::*;

/// What a first scan found, or an error when it found no library of interest
/// and the process has ended: its memory can have been gone by then.
pub(in crate::discovery::engine) fn unless_it_ended<Scan>(
    view: &ProcessView,
    scan: Result<Scan>,
    is_empty: impl Fn(&Scan) -> bool,
) -> Result<Scan> {
    match scan {
        Ok(found) if is_empty(&found) && view.runs_no_more() => {
            Err(anyhow!("the process ended while it was scanned"))
        }
        scan => scan,
    }
}

pub(in crate::discovery::engine) struct ScanInput {
    pub(in crate::discovery::engine) modules: Vec<ScannedModule>,
    pub(in crate::discovery::engine) pins: PinnedObjects,
    pub(in crate::discovery::engine) counters: DiscoveryCounters,
}

/// The scan views of the exact opened object a manifest describes. A digest is a
/// comparison conjunct, never authority to choose among byte-identical ordinary
/// files. Every process view of the same exact object is retained for target union.
pub(in crate::discovery::engine) fn scan_view<'a>(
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
            let Some(scan) = scan_pins.id_of_scanned(module) else {
                return false;
            };
            let Some(own) = own else { return false };
            scan_pins.is_same_file(scan, manifest_pins, own)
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
        .filter(|module| module.path == m.module_path && scan_pins.id_of_scanned(module).is_some())
        .collect();
    // A module the scan saw but could not pin has no hash to disagree with: that is
    // "nothing corroborated it", never "the manifest is wrong".
    (!path_matches.is_empty()).then_some(ScanView {
        modules: path_matches,
        agrees: false,
    })
}

pub(in crate::discovery::engine) fn scanned_targets_without(
    modules: &[&ScannedModule],
    pinned: &PinnedObjects,
    ignored: &BTreeSet<PinnedObjectId>,
) -> Option<NamedTargets> {
    modules
        .iter()
        .flat_map(|module| {
            module.tables.iter().flat_map(move |table| {
                table.entries.iter().map(move |entry| {
                    let id = pinned.id_for_scanned(module, entry.object, &entry.object_path)?;
                    let place = (entry.name.to_string(), entry.file_offset);
                    Some((!ignored.contains(&id)).then_some((id, place)))
                })
            })
        })
        .collect::<Option<Vec<_>>>()
        .map(|targets| targets.into_iter().flatten().collect())
}

/// [`scan_and_pin_with`] plus the scan's own shape proof for
/// view-collapse coverage: the negative examined-file evidence and the
/// provider `.so`-set of the scan's own initial maps. The completeness
/// verdict is computed once, here, identically for both wrappers.
#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::engine) fn scan_and_pin_with_proof(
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
    let end_loses_nothing = budget.take_end_loses_nothing();
    counters.of_held_program = end_loses_nothing;
    let stop_before = budget.stopped_reason();
    let refusals_before = budget.refusal_counts();
    // A group already in its final exit when its scan starts can run no
    // code during or after the scan, so a refusal or pin skip on it is the
    // process ending, not a provider gone unobserved. A group that was
    // live at scan start keeps every refusal, even if it exits mid-scan.
    let ending_at_start = matches!(
        view.life_within(budget.effective_deadline_ns()),
        Life::Ended(_)
    );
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
    #[cfg_attr(not(test), expect(unused_mut, reason = "only a test injects skips"))]
    let (mut outcome, scan_examined, scan_shape) =
        scanned.map_err(|error| anyhow!("scanning process view {:?}: {error}", view.id()))?;
    #[cfg(test)]
    INJECT_SCAN_SKIPS.with(|inject| {
        let injected = std::mem::take(&mut *inject.borrow_mut());
        if let ScanOutcome::Scanned { modules, .. } = &mut outcome {
            // A refused file is not among the modules.
            modules.retain(|module| !injected.iter().any(|row| row.subject == module.path));
        }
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
    let is_its_end = |skip: &Skipped| {
        skip_is_ending_refusal(skip) || end_loses_nothing && skip_names_an_exit(skip)
    };
    let mut deferred_proven = false;
    let mut deferral_ran = false;
    if !ending_at_start {
        let has_gone = outcome.unavailable_reason() == Some("gone");
        let has_deferrable_skip = outcome
            .skipped()
            .iter()
            .any(|skip| is_its_end(skip) || skip_is_mid_scan_exit_refusal(skip));
        if (has_gone || has_deferrable_skip) && view.main_thread_is_leaving() {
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
    // A program that could use no file without hooks lost nothing by ending
    // while it was read: all that the scan says about its end is excused.
    let ended = ending_at_start
        || deferred_proven
        || end_loses_nothing
            && !deferral_ran
            && !outcome.skipped().is_empty()
            && mid_scan_exit_proven(view, budget.effective_deadline_ns());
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
            matches!(
                view.life_within(budget.effective_deadline_ns()),
                Life::Ended(_)
            )
        };
    // Metrics (no exit taps, no call tally): the v0.7.2 rule exactly, a
    // proven `gone` is silent and an unproven one latches; no record.
    let rescans_off = budget.exit_rescans().is_off();
    let gone_silenced = gone_proven && (rescans_off || end_loses_nothing);
    let gone_held = gone && !rescans_off && !gone_silenced && {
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
        if (gone_held || gone_silenced && end_loses_nothing) && skipped.subject == mem_subject {
            counters.noise.note_skip(&skipped.subject, &skipped.reason);
            attribution::note(skipped);
            continue;
        }
        if ended && is_its_end(skipped) {
            held.push(skipped.clone());
            continue;
        }
        // When the teardown wait ran, `mid_scan_exit` already holds its
        // verdict — the same whole-group proof, moments old — so no
        // second proof read runs here.
        if skip_is_mid_scan_exit_refusal(skipped)
            && *mid_scan_exit
                .get_or_insert_with(|| mid_scan_exit_proven(view, budget.effective_deadline_ns()))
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
    let excuse = ended && budget.stopped_reason() == stop_before;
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
        if excuse && is_its_end(&skipped) {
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
    #[expect(
        clippy::disallowed_fields,
        reason = "one scan: the rows of a program are found by its own numbers"
    )]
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
