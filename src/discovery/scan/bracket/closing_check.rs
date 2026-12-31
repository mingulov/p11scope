//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/bracket.rs
//! The closing bracket: a second maps read, the dependency comparisons and the
//! final generation check decide which decoded modules may be published.
use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn close_bracket(
    pid: u32,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    mut closing: ClosingGeneration,
    mut modules: Vec<ScannedModule>,
    dependencies: &BTreeMap<ObjectKey, ScanDependencies<'_>>,
    pending_cursors: &[PendingCursor],
    skipped: &mut Vec<Skipped>,
    examined: &mut Vec<ExaminedObject>,
) -> Vec<ScannedModule> {
    let mut bracket_verdicts: Vec<Option<bool>> = vec![None; modules.len()];
    let validation = (|| {
        let maps_b = acquire_scan_maps(view, budget, io).map_err(|error| error.reason)?;
        let index_b = index_maps_or_refuse(&maps_b, budget)?;
        budget.spend(maps_b.len() as u64).map_err(str::to_owned)?;
        let groups_b = candidate_groups(&maps_b);
        let mut accepted = Vec::with_capacity(modules.len());
        for (index, module) in modules.iter().enumerate() {
            #[expect(
                clippy::disallowed_fields,
                reason = "one program: its own mappings are compared"
            )]
            let verdict = dependencies[&module.key]
                .validate(module, &index_b, &groups_b, budget)
                .map_err(str::to_owned)?;
            bracket_verdicts[index] = Some(verdict);
            accepted.push(verdict);
        }
        if let Some(reason) = budget.stopped_now() {
            return Err(reason.into());
        }
        Ok::<_, String>(accepted)
    })();
    let generation = io.final_generation(view, budget);
    match (validation, generation) {
        (Ok(accepted), Ok(())) => {
            modules = modules
                .into_iter()
                .zip(accepted)
                .filter_map(|(module, accepted)| {
                    #[expect(
                        clippy::disallowed_fields,
                        reason = "one program: its own mappings are compared"
                    )]
                    if accepted {
                        // Validated: the staged frontier and rows record.
                        record_pending_cursor(budget, pending_cursors, &module.key);
                        Some(module)
                    } else {
                        // Proven mapping change: the candidate decode is
                        // discarded (rows and frontier alike), never
                        // carried as a resume point for shifted bytes.
                        skipped.push(scan_skip(&module.path, MAPPING_CHANGED_REASON.into()));
                        budget.drop_stale_decode_cursors(pid, module.key.device, module.key.inode);
                        None
                    }
                })
                .collect();
        }
        (validation, generation) => {
            if let Err(ref reason) = validation {
                skipped.push(scan_skip(
                    "capture discovery",
                    format!("{FINAL_MAPS_UNAVAILABLE_REASON}: {reason}"),
                ));
            }
            if let Err(ref reason) = generation {
                skipped.push(scan_skip(
                    "capture discovery",
                    format!("{SCAN_GENERATION_CHANGED_REASON}: {reason}"),
                ));
            }
            // A budget-starved bracket other than a work-starved one keeps
            // what the scan decoded: the budget bought a full allowance
            // of decode work and only the re-validation ran dry, so the
            // decoded modules publish with the bracket failure named
            // above — never an empty view (owner data-always rule
            // 2026-11-09). A work-starved bracket clears instead: its
            // pins cannot succeed, so publishing would only feed the
            // fail-closed key rejection. The live pin must still hold
            // (a dead pin is a proven change). The keep needs EVERY
            // failing half to name a kept budget reason: a passed half
            // beside a starved half keeps, but one starved half never
            // overrides a genuine failure in the other (a proven mapping
            // change, an unreadable maps snapshot, a lost generation, a
            // truncated maps ceiling, a work-starved half). This arm
            // always has at least one Err, so no separate sticky-stop
            // check is needed: a stop both halves agree on keeps,
            // anything else clears. The check's own failure reasons are
            // read, not the sticky stop: DetailedLegacy IO exhaustion
            // names its ceiling without setting one.
            // Absence evidence always needs the full bracket.
            let resource_starved = validation
                .as_ref()
                .err()
                .is_none_or(|reason| bracket_keep_exhaustion(reason))
                && generation
                    .as_ref()
                    .err()
                    .is_none_or(|reason| bracket_keep_exhaustion(reason));
            if resource_starved && closing.verdict(|admit| view.life_metered(admit)) == Life::Runs {
                // A module the check PROVED changed is dropped with its
                // mapping-changed row, like the healthy arm; only passed
                // and never-validated modules keep. Kept modules never
                // claim a finished tables scan: the sole-complete-table
                // grant needs the full check. Staging follows the
                // verdict: proved mappings ride validated for count-only
                // resume, while a module the check never validated rides
                // unvalidated — its rows and frontiers accumulate across
                // starved passes (a restart would livelock under tight
                // recurring budgets), and the next use re-proves their
                // bytes and re-collects their targets instead of
                // replaying, so a mid-pass flap the unrun check cannot
                // see cannot poison the resume.
                let mut kept = Vec::with_capacity(modules.len());
                for (mut module, verdict) in modules.into_iter().zip(bracket_verdicts) {
                    #[expect(
                        clippy::disallowed_fields,
                        reason = "one program: its own mappings are compared"
                    )]
                    if verdict == Some(false) {
                        skipped.push(scan_skip(&module.path, MAPPING_CHANGED_REASON.into()));
                        budget.drop_stale_decode_cursors(pid, module.key.device, module.key.inode);
                    } else {
                        module.tables_scan_finished = false;
                        record_pending_cursor_uncompleted(
                            budget,
                            pending_cursors,
                            &module.key,
                            verdict == Some(true),
                        );
                        kept.push(module);
                    }
                }
                modules = kept;
            } else {
                // A work-starved bracket over a live view clears its
                // publication (flood contract) but still stages its
                // frontiers and rows unvalidated: without the staging,
                // an object larger than one pass would restart every
                // pass and never converge. Staging follows the verdict
                // like the keep arm. Anything else clears with no
                // staging (unproven bytes are not a resume point); a
                // proven generation loss or death additionally retires
                // the pid's carried cursors at this proved lifecycle
                // boundary.
                let budget_starved = validation
                    .as_ref()
                    .err()
                    .is_none_or(|reason| bracket_budget_exhaustion(reason))
                    && generation
                        .as_ref()
                        .err()
                        .is_none_or(|reason| bracket_budget_exhaustion(reason));
                if budget_starved && closing.verdict(|admit| view.life_metered(admit)) == Life::Runs
                {
                    #[expect(
                        clippy::disallowed_fields,
                        reason = "one program: its own mappings are compared"
                    )]
                    for (index, module) in modules.iter().enumerate() {
                        let verdict = bracket_verdicts.get(index).copied().flatten();
                        record_pending_cursor_uncompleted(
                            budget,
                            pending_cursors,
                            &module.key,
                            verdict == Some(true),
                        );
                    }
                }
                modules.clear();
                // Pid-wide retirement needs a proved exit or reuse; a
                // failed check that proves nothing (a denied namespace
                // read, a poll error) keeps the carried cursors.
                if budget.resume_armed()
                    && matches!(
                        closing.verdict(|admit| view.life_metered(admit)),
                        Life::Ended(_)
                    )
                {
                    budget.drop_decode_cursors_for_pid(pid);
                }
            }
            examined.clear();
        }
    }
    modules
}
