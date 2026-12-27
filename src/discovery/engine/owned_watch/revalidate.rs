//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/owned_watch.rs

use super::*;

impl Engine {
    /// The look at the released program ended with an error; the ordinary
    /// ticks go on looking.
    pub(crate) fn note_exec_look_failed(&mut self, error: &anyhow::Error) {
        self.mark_partial("owned initial-set discovery", &format!("{error:#}"));
    }

    /// Task 8 calls this only after its coordinator armed the pause epoch and
    /// released the barrier. A changed direct target, shebang, or later exec
    /// chain retires the speculative pre-exec context and uses the ordinary
    /// exact mapped-loader route without upgrading empty-catalog evidence.
    pub(crate) fn revalidate_owned_session_with(
        &mut self,
        child: &OwnedChild,
        session: &mut dyn EngineSession,
        collect: &mut DiscoveryCollector<'_>,
    ) -> Result<DiscoveryBatchOutcome> {
        if self.module_only_active() {
            // Module-only armed no owned loader context, so there is no
            // initial exec to revalidate and no ordinary-discovery
            // fallback to run: nothing was scanned, nothing is owed.
            return Ok(DiscoveryBatchOutcome {
                changed: false,
                required_complete: true,
            });
        }
        self.note_graph_inputs_mutated();
        let Some(view) = self
            .view_table
            .views()
            .iter()
            .find(|view| view.pid() == child.pid())
            .map(ProcessView::id)
        else {
            self.owned_run.doubt_initial_exec();
            self.mark_partial(
                "owned initial-set discovery",
                "the owned child generation was absent after barrier release",
            );
            return Ok(DiscoveryBatchOutcome {
                changed: false,
                required_complete: false,
            });
        };
        let direct_stable = child.revalidate_after_exec().unwrap_or(false);
        let mut additions_allowed = true;
        let mut records = Vec::new();
        let mut pending_views = PendingViewRetirements::new();
        let mut closure = PauseClosure::new(true);
        let mut no_terminal_selection_handoffs = TerminalSelectionHandoffs::new();
        if direct_stable && !self.loader_registry.ids_for_view(view).is_empty() {
            self.owned_run.confirm_initial_exec(view);
            return Ok(DiscoveryBatchOutcome {
                changed: false,
                required_complete: true,
            });
        }
        self.owned_run.doubt_initial_exec();
        if !self.loader_registry.ids_for_view(view).is_empty() {
            let (_, complete) = self.retire_loader_contexts(
                view,
                &mut no_terminal_selection_handoffs,
                session,
                &mut additions_allowed,
                &mut pending_views,
                collect,
                &mut closure,
            )?;
            additions_allowed &= complete;
        }
        // With the right file and no hook, the arming before the release has
        // said why; the loop below tries once more.
        if !direct_stable {
            self.mark_partial(
                "owned initial-set discovery",
                "the direct executable identity did not revalidate after exec; ordinary live discovery remains the fallback",
            );
        }
        let mut changed = false;
        for position in 0..self.view_table.views().len() {
            if !self.view_table.views()[position].still_the_same() {
                continue;
            }
            changed |= self.arm_loader_or_partial(
                position,
                session,
                &mut additions_allowed,
                &mut pending_views,
            )?;
        }
        changed |= self.process_discovery_records(
            session,
            &mut records,
            &mut pending_views,
            &mut additions_allowed,
            collect,
            &mut closure,
        )?;
        self.publish_batch_tail(changed)?;
        Ok(DiscoveryBatchOutcome {
            changed,
            required_complete: closure.required_complete() && additions_allowed,
        })
    }
}
