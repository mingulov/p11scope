//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/refresh.rs
//! The last stage of an inventory tick: arming and export attaches.

use super::*;

impl Engine {
    /// Arms and attaches the exports of the views this tick refreshed or
    /// admitted, then requests again whatever the tick left undone.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn arm_tick_views(
        &mut self,
        refreshed_ok: &BTreeSet<ProcessViewId>,
        new_view_ids: &BTreeSet<ProcessViewId>,
        failed_refresh_pids: &mut BTreeSet<u32>,
        export_incomplete: &mut BTreeSet<ProcessViewId>,
        tail_settled: &mut bool,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<bool> {
        let mut changed = false;
        #[cfg(feature = "h6-reexec-diagnostic")]
        let setup_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Setup,
                [
                    Some(refreshed_ok.len() as u64),
                    Some(new_view_ids.len() as u64),
                    None,
                    None,
                ],
            )
        });
        // Priority lane (scan-1k guard): this tick's arming order serves
        // late arrivals before the refreshed backlog, so a view admitted
        // for a brand-new provider file does not wait behind the initial
        // backlog. Membership is the unchanged refreshed-or-new set; the
        // snapshot also feeds the export loop below (ids, stable across
        // retirements during arming).
        let tick_view_ids: Vec<ProcessViewId> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .collect();
        let mut tick_arm_order =
            order_tick_arms_newcomers_first(&tick_view_ids, refreshed_ok, new_view_ids);
        // Owned runs arm the direct child first: its re-arm after exec
        // must not starve behind provider-free descendants' arming
        // lift. When the child is scheduled this tick it moves to the
        // front, and provider-free descendants defer — requested, so
        // the next tick rescans and arms them, exactly like an H-1
        // deferral but without booking frame exhaustion. Descendants
        // spared last tick still arm, so a repeatedly-rescheduled
        // child cannot starve them.
        let child_priority = self.owned_child_arm_priority(&tick_view_ids, &mut tick_arm_order);
        let mut child_priority_deferred = BTreeSet::new();
        #[cfg(test)]
        let skip_arm = self.tick.skip_tick_arm_for_test;
        #[cfg(not(test))]
        let skip_arm = false;
        let arms_ran = *additions_allowed && !skip_arm;
        let arm_result = if arms_ran {
            arm_refreshed_views_with(&tick_arm_order, |position| {
                // H-1: a spent live frame arms no more views; each one left
                // records a resume intent, so the next pass arms it
                // without forcing a rescan (validated at serve time).
                if self.frame_work_exhausted() {
                    self.note_frame_deferral();
                    // A view that is not to be armed is owed nothing.
                    if !self.loader_arming_gated(tick_view_ids[position]) {
                        self.record_resume_arm(tick_view_ids[position]);
                    }
                    return Ok(false);
                }
                if let Some(child) = child_priority
                    && tick_view_ids[position] != child
                    && !self.tick.was_spared(tick_view_ids[position])
                    && !self.view_owns_provider(tick_view_ids[position])
                {
                    child_priority_deferred.insert(tick_view_ids[position]);
                    let pid = self.view_table.views()[position].pid();
                    failed_refresh_pids.insert(pid);
                    self.request_refresh(pid, crate::attach::monotonic_ns());
                    return Ok(false);
                }
                // Presented to the arm phase, whatever the outcome,
                // including nested startup-service ticks: the final
                // startup attach must treat this view as attempted.
                // Post-startup ticks also record; the set is only read
                // by initial export attach, and release prunes it.
                if let Some(view_id) = tick_view_ids.get(position).copied() {
                    self.getter.note_arm_presented(view_id);
                }
                self.arm_loader_or_partial(position, session, additions_allowed, pending_views)
            })
        } else {
            Ok(false)
        };
        // A tick that closed additions skipped every loader arm — that is
        // the typed never-attempted set for this pass — but the export
        // loop below still runs: without the typed mark its attach would
        // file a permanent no-context gap for an arm that never ran, a
        // stale PARTIAL skip beside exact counts (the re-arm lands on the
        // next open tick and attaches). Stamp the deferred re-arm each
        // skipped arm owes, so the attach retries on the existing typed
        // path; the U-07 sweep below re-requests these views and the next
        // arm attempt consumes the mark. Stride-exhausted candidates defer
        // past the export loop with their refresh already queued.
        let skipped: Vec<(ProcessViewId, u32, bool)> = if arms_ran {
            Vec::new()
        } else {
            tick_arm_order
                .iter()
                .filter_map(|position| {
                    self.view_table
                        .views()
                        .get(*position)
                        .map(|view| (view.id(), view.pid(), view.uses_pidfd_pin()))
                })
                .collect()
        };
        #[cfg(test)]
        let stamp_stride = self.getter.stamp_stride_for_test.unwrap_or(GRAPH_STRIDE);
        #[cfg(not(test))]
        let stamp_stride = GRAPH_STRIDE;
        let stamp_deferred = self.stamp_skipped_arm_marks(&skipped, stamp_stride);
        self.tick.note_spared(child_priority_deferred);
        let fatal = match arm_result {
            Ok(arm_changed) => {
                changed |= arm_changed;
                // The same priority lane for the export attach: newcomers
                // first, by id (a view retired during arming simply has no
                // modules left to attach).
                let export_order: Vec<ProcessViewId> = tick_arm_order
                    .iter()
                    .map(|position| tick_view_ids[*position])
                    .collect();
                // Released getter owners detach every tick, not only when a
                // refreshed view runs a getter pass.
                if !self.detach_orphaned_getter_contexts(session, additions_allowed) {
                    closure.fail();
                }
                for view in export_order {
                    // H-1: export attach left for the next frame. The arm of
                    // a view with a context stands, so only the attach is
                    // owed, as in the stride: a rescan would take the loader
                    // hook of a running process away and set it again.
                    let frame_spent = self.frame_work_exhausted();
                    #[cfg(test)]
                    let frame_spent = frame_spent || self.resume_arm.take_lost_frame_for_test();
                    if frame_spent {
                        self.note_frame_deferral();
                        if self.loader_view_has_live_context(view) {
                            self.record_resume_arm(view);
                        }
                        export_incomplete.insert(view);
                        continue;
                    }
                    // Stride deferral mirrors H-1: the stamp pass spent its
                    // per-pass budget before this never-armed view, whose
                    // refresh is already queued; skipping its attach leaves
                    // no gap for an arm that never ran, and the next pass
                    // re-evaluates it.
                    if stamp_deferred.contains(&view) {
                        export_incomplete.insert(view);
                        continue;
                    }
                    let outcome = self.attach_refreshed_exports(view, session, additions_allowed);
                    self.getter.note_pass_done(view);
                    self.book_export_attach(
                        view,
                        outcome,
                        *additions_allowed,
                        pending_views,
                        closure,
                        export_incomplete,
                    );
                }
                self.run_owed_getter_passes(
                    session,
                    additions_allowed,
                    pending_views,
                    closure,
                    export_incomplete,
                );
                None
            }
            Err(error) => Some(error),
        };
        // A closed tick skips arming: the whole phase when the closure came
        // after the apply, and every view after the one that raised it inside
        // the phase. Keep a serviced request until that setup finishes, and
        // request any newly admitted owner the closed tick left unarmed.
        // Without that intent its loader would never be armed and its
        // dynamic exports never attached (U-07): once it owns modules polling
        // never rescans it. The next open tick rescans and arms it.
        *tail_settled = true;
        if !*additions_allowed {
            let unarmed: Vec<_> = self
                .view_table
                .views()
                .iter()
                .filter(|view| {
                    (new_view_ids.contains(&view.id()) || refreshed_ok.contains(&view.id()))
                        && view.still_the_same()
                        && self.loader_registry.ids_for_view(view.id()).is_empty()
                        && !self.loader_arming_gated(view.id())
                })
                .map(ProcessView::pid)
                .collect();
            for pid in unarmed {
                failed_refresh_pids.insert(pid);
                self.request_refresh(pid, crate::attach::monotonic_ns());
            }
            // The unarmed filter cannot see an armed view whose export work
            // the closed tick skipped: request it too (helper shared with startup).
            self.request_skipped_export_views(SkipOrigin::TailClosed, export_incomplete);
        }
        if *additions_allowed && self.frame.is_deferred() {
            // Intent-covered views ride the stride's arm+export retry, not
            // the refresh flow: their queued intent re-runs the attach on a
            // later stride, which books a skip through the same helper, so
            // excluding them keeps their serviced requests completed.
            let export_retry: BTreeSet<ProcessViewId> = export_incomplete
                .iter()
                .filter(|view| !self.resume_arm.is_queued(**view))
                .copied()
                .collect();
            self.request_skipped_export_views(SkipOrigin::TailFrameDeferred, &export_retry);
        }
        failed_refresh_pids.extend(self.view_table.views().iter().filter_map(|view| {
            (export_incomplete.contains(&view.id()) && !self.resume_arm.is_queued(view.id()))
                .then_some(view.pid())
        }));
        let cleanup = self.process_discovery_records(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        );
        if let Some(error) = fatal {
            return Err(error);
        }
        changed |= cleanup?;
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = setup_span {
            span.finish(DiagnosticOutcome::Ok);
        }
        Ok(changed)
    }
}
