//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs

use super::*;

impl ClassicDriver<'_> {
    /// Bind the dashboard's promotion control to this run's capture
    /// (DR37 ordinary enable). Headless runs have no display and stay
    /// unbound; a bound display keeps its capture (a second enable
    /// never rebinds it). Returns whether the control is bound to
    /// `capture` afterwards.
    pub(in crate::inventory) fn enable_run_promotion(
        &mut self,
        capture: crate::inventory_promotion::CaptureId,
    ) -> bool {
        self.display
            .as_mut()
            .is_some_and(|display| display.promotion_enable(capture))
    }

    /// Install the native completion minter (DR37 A→B). Run setup
    /// calls this once the native lane lands its source; until then
    /// the field stays `None` and retiring domains hold.
    pub(in crate::inventory) fn set_completion_source(
        &mut self,
        source: Box<dyn crate::inventory_promotion::lifecycle::NativeCompletionSource>,
    ) {
        self.selected.set_completion_source(source);
    }

    /// Schedule one pre-view baseline acquisition (DR37 ordinary
    /// scheduling): while the display's candidate frame carries a
    /// cursor pair no batch names, acquire a single-target batch for
    /// that pair through the retained capture and stage it for the
    /// next draw, which commits it with that draw's revision. The
    /// service hook runs before the display tick, so a demand raised
    /// for a still-undrawn frame acquires ahead of its qualifying
    /// draw. At most one attempt per frame/caller (failures stay
    /// quiet until a new frame or cursor); scan-only runs (no
    /// capture), cgroup scope (the resolver refuses it) and missing
    /// custody skip without native work. Called from the
    /// capture-service hook, sharing the service tick.
    pub(in crate::inventory) fn schedule_promotion_baseline(
        &mut self,
        capture: Option<&mut dyn crate::inventory_capture::CaptureLane<crate::process::PidPin>>,
    ) {
        let Some(display) = self.display.as_ref() else {
            return;
        };
        let Some((capture_id, frame, pair)) = display.baseline_demand() else {
            return;
        };
        // Selected preparation supports PID and system parents only;
        // the resolver fails cgroup closed, so no acquisition starts
        // for it.
        if matches!(self.scope, InventoryRunScope::Cgroup) {
            return;
        }
        let Some(lane) = capture else {
            return;
        };
        let caller = crate::discovery::caller_registry::CallerId(pair.caller());
        let Ok((original, incarnation)) = self.coordinator.prepare_selected_caller_custody(caller)
        else {
            return;
        };
        let Ok(window) = crate::attach::capture::ReadWindow::new(
            1,
            crate::clock::now() + PROMOTION_BASELINE_WINDOW,
        ) else {
            return;
        };
        let target = crate::attach::selected_detailed::baseline::BaselineTarget {
            caller,
            incarnation,
            original,
        };
        let registry = self.coordinator.registry();
        let mut reserve = |bytes| registry.reserve_semantic_storage(bytes);
        match lane.query_promotion_baselines(
            capture_id,
            frame,
            std::slice::from_ref(&target),
            window,
            &mut reserve,
        ) {
            Ok(batch) => {
                if let Some(display) = self.display.as_mut() {
                    display.note_baseline_batch(std::sync::Arc::new(batch), pair);
                }
            }
            Err(_) => {
                if let Some(display) = self.display.as_mut() {
                    display.note_baseline_failed(pair);
                }
            }
        }
    }

    /// Resolve one taken request into its preparation bundle plus the
    /// native CAS source (DR37 resolver): the qualified parent scope,
    /// a live run window, the clicked provider's attested subset
    /// minted twice over the same retained sources, the caller's
    /// original custody, and the pre-view baseline the viewed frame
    /// carries. Every missing input fails closed on its own axis;
    /// permission is checked before custody and baseline, so an
    /// uncovered pair reports no manifest permission even when the
    /// caller or view would also refuse.
    pub(in crate::inventory) fn resolve_preparation_job(
        &mut self,
        request: &crate::inventory_promotion::PromotionRequest,
    ) -> Result<
        (
            crate::inventory_promotion::lifecycle::PreparationBundle,
            Box<dyn crate::inventory_promotion::lifecycle::NativeActivationSource>,
        ),
        crate::inventory_promotion::PromotionRefusal,
    > {
        use crate::inventory_promotion::PromotionRefusal;
        // Selected preparation supports PID and system parents; cgroup
        // migration is unqualified (the native owner refuses it), so
        // resolve fails closed before loading any BPF.
        let parent = match self.scope {
            InventoryRunScope::Pid(pid) => Scope::Pid(pid),
            InventoryRunScope::System => Scope::System,
            InventoryRunScope::Cgroup => return Err(PromotionRefusal::ScopeUnsupported),
        };
        // A dead run takes no new preparation: starting BPF loads for
        // it wastes seconds and can never install.
        if self
            .deadline
            .is_some_and(|deadline| crate::clock::now() >= deadline)
        {
            return Err(PromotionRefusal::ScopeEnded);
        }
        // One preparation quantum: a single original bounds the rows;
        // the deadline bounds the bootstrap queries plus one joined
        // fallback settle. BPF loads run outside this window, like the
        // manifest lane; run-end cancel still wins via the service.
        let window = crate::attach::capture::ReadWindow::new(
            1,
            crate::clock::now() + SELECTED_PREPARATION_WINDOW,
        )
        .map_err(|_| PromotionRefusal::ScopeEnded)?;
        // Manifest permission for the clicked provider, minted twice:
        // the attach seal consumes one mint, the other stays the
        // conversion envelope.
        let attach = self
            .coordinator
            .prepare_selected_subset(request.provider())?;
        let convert = self
            .coordinator
            .prepare_selected_subset(request.provider())?;
        let (original, incarnation) = self
            .coordinator
            .prepare_selected_caller_custody(request.caller())?;
        // Pre-view agreement: the request's immutable viewed frame
        // must carry the genuine acquisition batch for this original.
        let baseline = request
            .viewed()
            .baseline()
            .ok_or(PromotionRefusal::StaleView)
            .and_then(|batch| {
                batch
                    .for_request(request, &original, incarnation)
                    .map_err(|_| PromotionRefusal::StaleView)
            })?;
        Ok((
            crate::inventory_promotion::lifecycle::PreparationBundle {
                attach,
                convert,
                baseline,
                original,
                parent,
                backend: self.attach_backend,
                window,
            },
            Box::new(crate::attach::selected_detailed::NativeActivationMinter::new()),
        ))
    }
}
