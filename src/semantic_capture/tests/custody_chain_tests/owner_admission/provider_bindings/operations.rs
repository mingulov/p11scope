//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Provider preparation, custody refresh and publication for the shared test scene.

use super::super::OwnedStoppedChild;
use super::ProviderScene;
use crate::process::PidPin;
use crate::semantic_capture::{InvalidationScope, TickReport};
use std::sync::Arc;

impl ProviderScene {
    pub(super) fn admit(
        &mut self,
        file: u32,
    ) -> Result<
        (),
        crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingRefusal,
    > {
        self.admit_as(file, file)
    }

    /// Admit from a scan of the live process that ended right after it.
    pub(super) fn admit_ended(
        &mut self,
        file: u32,
    ) -> Result<
        (),
        crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingRefusal,
    > {
        self.admit_after(file, file, |child| {
            drop(std::mem::replace(child, OwnedStoppedChild::new()))
        })
    }

    pub(super) fn admit_as(
        &mut self,
        file: u32,
        module_file: u32,
    ) -> Result<
        (),
        crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingRefusal,
    > {
        self.admit_after(file, module_file, |_| {})
    }

    fn admit_after(
        &mut self,
        file: u32,
        module_file: u32,
        between: impl FnOnce(&mut OwnedStoppedChild),
    ) -> Result<
        (),
        crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingRefusal,
    > {
        let caller = self.scene.caller();
        let lane = self.scene.lane.as_mut().unwrap();
        let candidate = self
            .scene
            .coordinator
            .prepare_legacy_semantic_candidate(caller, lane.domain())
            .expect("the real catalog retains original caller custody");
        let slot = self.scene.h0.0.borrow().io.held.slot(file, "C_SignInit");
        let prepared = lane
            .prepare_caller_admission(
                candidate.pin(),
                slot,
                &self.modules[module_file as usize],
                |bytes| {
                    self.last_copy_charge = Some(bytes);
                    self.scene
                        .coordinator
                        .registry()
                        .reserve_semantic_storage(bytes)
                },
            )
            .expect("H0 accepts this original-custody file scan");
        between(&mut self.scene.child);
        let (receipt, result) = self
            .scene
            .coordinator
            .consume_semantic_admission(candidate, prepared, None);
        lane.deliver_admission_receipt(receipt);
        result
    }

    /// The original producer receipt is validated before the same owned
    /// receipt reaches its normal finalizer; no receipt is constructed here.
    pub(super) fn refresh_coverage(
        &mut self,
        file: u32,
    ) -> crate::inventory_semantics::LaneCoverage {
        let caller = self.scene.caller();
        let lane = self.scene.lane.as_mut().unwrap();
        let candidate = self
            .scene
            .coordinator
            .prepare_legacy_semantic_candidate(caller, lane.domain())
            .unwrap();
        let slot = self.scene.h0.0.borrow().io.held.slot(file, "C_SignInit");
        let prepared = lane
            .prepare_caller_admission(
                candidate.pin(),
                slot,
                &self.modules[file as usize],
                |bytes| {
                    self.scene
                        .coordinator
                        .registry()
                        .reserve_semantic_storage(bytes)
                },
            )
            .unwrap();
        let (receipt, result) = self
            .scene
            .coordinator
            .consume_semantic_admission(candidate, prepared, None);
        result.unwrap();
        let mut report = TickReport::default();
        let coverage = lane
            .validate_current(&receipt, &mut report)
            .expect("the original fresh H0 receipt validates");
        assert!(
            report.into_parts().0.is_empty(),
            "healthy validation produces no refusal"
        );
        lane.deliver_admission_receipt(receipt);
        coverage
    }

    pub(super) fn record_for(
        &self,
        file: u32,
    ) -> (
        crate::discovery::caller_registry::instance_input::RegistryInstanceId,
        crate::discovery::caller_registry::instance_input::InstanceLifecycle,
    ) {
        let registry = self.scene.coordinator.registry();
        let module = registry
            .module_id_for(&self.modules[file as usize])
            .unwrap();
        let records: Vec<_> = registry
            .instances()
            .filter(|record| record.module == module)
            .collect();
        assert_eq!(records.len(), 1);
        (records[0].id, records[0].state)
    }

    pub(super) fn apply_invalidations(
        &mut self,
        scope: InvalidationScope,
        fresh: &[crate::inventory_semantics::LaneCoverage],
    ) -> (usize, usize) {
        use crate::discovery::caller_registry::instance_input::finalize_invalidation;
        let caller = self.scene.caller();
        let domain = self.scene.lane.as_ref().unwrap().domain();
        let (losses, retirements) = finalize_invalidation(
            &scope,
            Some(1000),
            domain,
            self.scene.coordinator.semantic_bindings().get(caller),
            fresh,
        )
        .unwrap();
        let counts = (losses.len(), retirements.len());
        let registry = self.scene.coordinator.registry_mut();
        for loss in losses {
            registry.note_instance_semantic_loss(loss);
        }
        for retirement in retirements {
            registry.retire_instance(retirement);
        }
        registry.publish();
        counts
    }

    pub(super) fn pin(&self) -> Arc<PidPin> {
        self.scene
            .coordinator
            .semantic_bindings()
            .get(self.scene.caller())
            .unwrap()
            .pin()
    }

    pub(super) fn publish(&mut self) {
        let targets = self
            .scene
            .coordinator
            .semantic_bindings_mut()
            .bindings_for_tick();
        assert_eq!(
            targets.len(),
            1,
            "one process target, regardless of provider count"
        );
        let lane = self.scene.lane.as_mut().unwrap();
        let batch = lane.tick(targets).unwrap();
        self.scene.coordinator.stage_semantic_batch(batch);
        self.scene
            .coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
    }

    pub(super) fn enqueue(&mut self, file: u32, function: &str, mechanism: u64, rv: u64) {
        self.scene.h0.0.borrow_mut().io.held.enqueue(
            self.scene.child.id(),
            file,
            function,
            mechanism,
            rv,
        );
    }

    pub(super) fn summary(&self, file: usize) -> (u64, u64, u64, u64) {
        let registry = self.scene.coordinator.registry();
        let module = registry.module_id_for(&self.modules[file]).unwrap();
        let rows: Vec<_> = registry
            .instance_semantic_edges()
            .filter(|row| row.module == module)
            .collect();
        assert_eq!(rows.len(), 1, "one owned router instance for this provider");
        let semantics = rows[0]
            .semantics
            .as_ref()
            .expect("provider has its own reducer");
        (
            rows[0].api_returns.unwrap(),
            semantics.started(),
            semantics.completed(),
            semantics.failed(),
        )
    }
}
