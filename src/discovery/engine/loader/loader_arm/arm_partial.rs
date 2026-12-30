//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn arm_loader_or_partial(
        &mut self,
        position: usize,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<bool> {
        if self.module_only_active() {
            // Module-only arms no loader on any view (initial, refreshed
            // or revalidated): arming scans the view's mappings for a
            // settlement this mode never performs.
            return Ok(false);
        }
        // Ownership-gated arming (Package C): loader contexts are finite
        // slot IDs (256 live; freed slots recycle under pressure with
        // fresh incarnations, see
        // `loader_registry_reuses_freed_slots_and_retires_contexts`)
        // backing event-driven tracking, so in multi-process scopes
        // they are spent only where a provider is owned. Provider-free
        // views stay unarmed and
        // exploratory: rotation polls them within the exploration bound,
        // and a polling rescan that finds a provider upgrades the view to
        // owned and arms it then. Pid scope always arms: the one named
        // generation is the capture, not exploration. So does the owned
        // run child's view under any scope (see `loader_arming_gated`).
        // The skip is silent like NotArmable — the exploration envelope is
        // stated, not a per-capture loss — and unrecorded, so gated views
        // never inflate the `unavailable` aggregate.
        let view_id = self.view_table.views()[position].id();
        if self.loader_arming_gated(view_id) {
            return Ok(false);
        }
        // This attempt consumes any prior deferred re-arm mark for the view;
        // only a fresh `Deferred` outcome below re-arms it. Without this a
        // stale mark would retry forever after the re-arm resolved another
        // way (success or ordinary failure on a retained entry, whose
        // ordinary re-queues leave existing fields untouched).
        let pid = self.view_table.views()[position].pid();
        self.refresh_queue.consume_deferred_rearm(pid, view_id);
        // An arm that waited in line may find that a tick armed the view
        // meanwhile. It then has nothing to do and is no attempt.
        if self.loader_registry.ids_for_view(view_id).is_empty() {
            self.loader.loader_arms = self.loader.loader_arms.saturating_add(1);
        }
        let named = matches!(self.inputs.scope(), Scope::Pid(_));
        let result = self.arm_loader_for_view(position, session, additions_allowed, pending_views);
        let generation_valid = self
            .view_table
            .views()
            .get(position)
            .is_some_and(|view| view.id() == view_id && view.still_the_same());
        #[cfg(test)]
        let generation_valid = generation_valid
            && !std::mem::take(&mut self.loader.lose_generation_after_arm_for_test);
        if !self.loader_registry.ids_for_view(view_id).is_empty()
            && let Some(view) = self.view_table.view(view_id)
        {
            view.set_left_unhooked(false);
        }
        let outcome =
            match loader_arm_outcome(generation_valid, result, attribution::global_ledger()) {
                // A group in its final exit fails its arm reads (`ENOENT` on
                // its executable or mappings) while its pidfd is not yet
                // ready. It can never load anything again, so the failure is
                // the process ending, not a refused arm: no record and no gap,
                // exactly like a gone executable. A failure naming a
                // capture-wide budget stop is the capture's limit and stays.
                LoaderArmOutcome::OrdinaryFailure(ref error)
                    if !self.loader_view_has_live_context(view_id)
                        && !crate::discovery::scan::names_capture_budget_stop(&format!(
                            "{error:#}"
                        ))
                        && self.original_ending(view_id) =>
                {
                    self.invalidate_causal_timing();
                    LoaderArmOutcome::NotArmable
                }
                outcome => outcome,
            };
        #[cfg(test)]
        self.record_arm_outcome(view_id, Some(pid), Self::arm_outcome_kind(&outcome));
        // NotArmable views stay out of the loader aggregate entirely: no
        // record, so they never inflate the `unavailable` count. So does a
        // generation lost to an expected exit when no context bound: the
        // dead view can never produce a future loader hit, and its
        // retirement (or the descendant gap, when unmatched) already
        // accounts the exit, so recording it unbound would file a
        // `loader_discovery` gap for loads that cannot exist. The aggregate
        // stays silent exactly when the skip accounting does
        // (`mark_generation_change` on an exited original). A context that
        // bound before the exit still records, as does any generation loss
        // the exit does not explain. So does a deferred arm stay
        // unrecorded: binding was never attempted, so no context exists
        // to classify; the re-arm records honestly. Every other outcome
        // records exactly as today.
        let not_armable = matches!(
            outcome,
            LoaderArmOutcome::NotArmable
                | LoaderArmOutcome::GenerationLost {
                    failure: Some(LoaderArmFailure::NotArmable),
                    ..
                }
        );
        let lost_to_expected_exit = matches!(outcome, LoaderArmOutcome::GenerationLost { .. })
            && (self.original_exited(view_id) || self.original_ending(view_id))
            && !self.loader_view_has_live_context(view_id);
        let deferred = matches!(
            outcome,
            LoaderArmOutcome::Deferred { .. }
                | LoaderArmOutcome::GenerationLost {
                    failure: Some(LoaderArmFailure::Deferred { .. }),
                    ..
                }
        );
        if !not_armable && !lost_to_expected_exit && !deferred {
            self.record_loader_arm(view_id, false);
        }
        match outcome {
            LoaderArmOutcome::NotArmable => Ok(false),
            LoaderArmOutcome::Deferred { changed, .. } => {
                // The arm was denied before any binding was attempted,
                // so — like an H-1 frame deferral — the next frame
                // rescans and arms it, with no record. No frame note:
                // this is per-view scheduling, not frame exhaustion,
                // and the tick's U-07 sweep notes none either.
                // (`generation_valid` held, so `position` still names
                // this view. The funnel already counted the site.)
                self.stamp_deferred_rearm(view_id);
                Ok(changed)
            }
            LoaderArmOutcome::Changed(changed) => Ok(changed),
            LoaderArmOutcome::OrdinaryFailure(error) => {
                self.invalidate_causal_timing();
                let reason = format!("{error:#}");
                self.mark_partial(LOADER_ARMING_SUBJECT, &reason);
                // Only the allowance was used up: the next tick rescans the
                // view and arms it.
                if crate::discovery::scan::names_pass_allowance(&reason) {
                    self.owe_cut_scan(position);
                    self.stamp_deferred_rearm(view_id);
                } else if reason == CHANGED_AT_EVERY_READ {
                    self.read_again_next_pass(view_id);
                    self.stamp_deferred_rearm(view_id);
                }
                Ok(false)
            }
            LoaderArmOutcome::Invariant(error) => Err(error),
            LoaderArmOutcome::GenerationLost { changed, failure } => {
                // A deferral that also lost the generation owes the same
                // re-arm: binding was never attempted, so the next pass
                // rescans and arms it. No stamp for a loss the exit
                // already accounts: a dead view with no live context can
                // never produce a future loader hit.
                if matches!(failure, Some(LoaderArmFailure::Deferred { .. }))
                    && !lost_to_expected_exit
                {
                    self.stamp_deferred_rearm(view_id);
                }
                self.queue_stale_views(&[view_id].into_iter().collect(), pending_views);
                self.mark_generation_change(
                    view_id,
                    "live loader arming",
                    "the process generation changed before the loader-arm postcheck",
                );
                // `generation_valid` is false for an exit and a replacement
                // alike; the retained pin tells them apart, as it does for
                // `queue_retirement`, which already queued an expected removal.
                let exited = self.original_exited(view_id);
                match failure {
                    Some(LoaderArmFailure::Invariant(error)) => Err(error),
                    _ if named && exited => Ok(changed),
                    Some(LoaderArmFailure::Ordinary(error)) if named => Err(error),
                    _ if named => {
                        bail!("the named process generation changed during loader arming")
                    }
                    _ => Ok(changed),
                }
            }
        }
    }

    /// Pin omissions proven healed at capture end, published as notes.
    pub(crate) fn settled_pin_omission_notes(&self) -> &[render::PinOmissionNote] {
        &self.publish.capture_facts().settled_pin_omission_notes
    }
}
