//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks/io.rs

use super::*;

impl Session {
    /// A new private Session only, with its backend fixed before root loading.
    pub(crate) fn prepare_counter_banks_with_backend(
        scope: &Scope,
        object: &[u8],
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
    ) -> Result<Self> {
        match backend {
            crate::attach::AttachBackend::Singles => {
                Self::prepare_counter_banks(scope, object, reservation, reserve)
            }
            crate::attach::AttachBackend::Multi => {
                ensure!(
                    matches!(scope, Scope::Pid(pid) if *pid != 0),
                    "private bank proof requires one PID scope"
                );
                let preparation =
                    CounterPreparation::new_with_backend(object, reservation, reserve, backend)?;
                let selected = crate::attach::select_session_backend(
                    crate::attach::BackendSelection::Multi,
                    true,
                    crate::attach::multi_functional_probe,
                    crate::attach::kernel_multi_pid_filter,
                )?;
                preparation
                    .banks
                    .validate_backend(selected.backend)
                    .map_err(|_| anyhow::anyhow!("private counter preparation backend mismatch"))?;
                let counter_mode = preparation.banks.geometry_mode();
                let (mut session, prepared_instance) = Self::prepare_inner_unlinked_with_object(
                    scope,
                    CapturePolicy::Counter(counter_mode),
                    None,
                    None,
                    None,
                    backend,
                    None,
                    Some(preparation),
                    None,
                    false,
                    // Counter objects carry no count-only switch.
                    false,
                    // Counter objects keep their own fixed STATS: no resize.
                    None,
                )
                .map_err(map_counter_verifier_budget_refusal)?;
                let banks = session
                    .counter_banks
                    .as_ref()
                    .context("private counter owner")?;
                banks
                    .validate_unlinked_backend(session.setup.backend(), session.book.links())
                    .map_err(|_| {
                        anyhow::anyhow!("private counter backend or active registry mismatch")
                    })?;
                session
                    .setup
                    .chosen(crate::attach::BackendSelection::Multi, None);
                let lifecycle = crate::attach::activate_after_preparation_with(Ok(()), || {
                    crate::attach::attach_lifecycle_with(
                        &mut session.ebpf,
                        Self::attach_lifecycle_program,
                        |ebpf, _, link| crate::attach::detach_registered_link(ebpf, link),
                    )
                })?;
                session.book.adopt(lifecycle);
                session.instance = crate::attach::InstanceTracking::start(
                    &mut session.ebpf,
                    &session.image_coverage,
                    prepared_instance,
                );
                Ok(session)
            }
        }
    }

    /// Private, explicit proof constructor; no Engine/run/selector calls it.
    pub(crate) fn prepare_counter_banks(
        scope: &Scope,
        object: &[u8],
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self> {
        ensure!(
            matches!(scope, Scope::Pid(pid) if *pid != 0),
            "private bank proof requires one PID scope"
        );
        let preparation = CounterPreparation::new(object, reservation, reserve)?;
        let counter_mode = preparation.banks.geometry_mode();
        let (mut session, prepared_instance) = Self::prepare_inner_unlinked_with_object(
            scope,
            CapturePolicy::Counter(counter_mode),
            None,
            None,
            None,
            crate::attach::AttachBackend::Singles,
            None,
            Some(preparation),
            None,
            false,
            // Counter objects carry no count-only switch.
            false,
            // Counter objects keep their own fixed STATS: no resize.
            None,
        )
        .map_err(map_counter_verifier_budget_refusal)?;
        // The keepalive is already in Session before the first real producer.
        let lifecycle = crate::attach::activate_after_preparation_with(Ok(()), || {
            crate::attach::attach_lifecycle_with(
                &mut session.ebpf,
                Self::attach_lifecycle_program,
                |ebpf, _, link| crate::attach::detach_registered_link(ebpf, link),
            )
        })?;
        session.book.adopt(lifecycle);
        session.instance = crate::attach::InstanceTracking::start(
            &mut session.ebpf,
            &session.image_coverage,
            prepared_instance,
        );
        Ok(session)
    }

    /// Check name for the last staging call when it refused a bare
    /// `Topology`, `None` otherwise. Lets an Engine counter start say which
    /// check failed; refusal values are unchanged.
    pub(crate) fn last_counter_stage_check(&self) -> Option<&'static str> {
        self.counter_banks.as_ref()?.last_check
    }

    fn note_counter_stage_check(&mut self, check: Option<&'static str>) {
        if let Some(banks) = &mut self.counter_banks {
            banks.last_check = check;
        }
    }

    pub(crate) fn stage_counter_banks(
        &mut self,
        plan: &mut AttachPlan,
        objects: &PinnedObjects,
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        self.note_counter_stage_check(None);
        let Some(banks) = &self.counter_banks else {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedWithoutBanks,
            ));
        };
        let directory = Arc::clone(&banks.directory);
        let keepalive = Arc::clone(&banks.keepalive);
        let cpus = banks.cpus;
        let geometry = banks.geometry;
        let Ok(mut directory) = directory.lock() else {
            return BankPublication::Refused(BankRefusal::Quarantined);
        };
        if directory.geometry != geometry {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedGeometryChanged,
            ));
        }
        let Ok(mut custody) = keepalive.custody.lock() else {
            return BankPublication::Refused(BankRefusal::Quarantined);
        };
        let mut native = NativeIo {
            session: self,
            objects,
            custody: &mut custody,
            cpus,
            geometry,
            reservation,
            last_check: None,
        };
        let (publication, check) =
            directory.stage_with_detailed(&mut native, plan, reservation, reserve);
        self.note_counter_stage_check(check);
        publication
    }

    /// Engine-driven growth staging: size this extent's envelope from live
    /// directory, custody and link state (both new-bank counts, provider
    /// copies, Multi link facts) and publish through the standard
    /// transaction. Appends only; refusals leave the published prefix
    /// intact.
    pub(crate) fn stage_counter_growth(
        &mut self,
        plan: &mut AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        self.note_counter_stage_check(None);
        let Some(banks) = self.counter_banks.as_ref() else {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedWithoutBanks,
            ));
        };
        let geometry = banks.geometry;
        let cpus = banks.cpus;
        // Lock order matches stage_with (directory, then custody); both are
        // released before the delegation below re-acquires them.
        let directory = match banks.directory.lock() {
            Ok(directory) => directory,
            Err(_) => return BankPublication::Refused(BankRefusal::Quarantined),
        };
        if directory.geometry != geometry {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedGeometryChanged,
            ));
        };
        // Rebuilt candidate plans start unconsumed; restore the staged
        // prefix from the directory high-water before consuming the tail.
        if plan.counter_consumed_end() == 0 {
            let high_water = directory.allocated_high_water();
            if high_water != 0 && plan.adopt_counter_consumed(high_water as u32).is_err() {
                drop(directory);
                self.note_counter_stage_check(Some(COUNTER_CHECK_ADOPT));
                return BankPublication::Refused(BankRefusal::Topology);
            }
        }
        let first = directory.allocated_high_water();
        let end = plan.slots.len();
        if first == end {
            return BankPublication::Refused(BankRefusal::Allocated);
        }
        // The plan budget precedes the extent shape: growth past the
        // endpoint ceiling refuses with the budget (carrying the
        // requested and ceiling counts) instead of a shape error, so the
        // refusal names the honest cause. ExtentBounds stays for
        // genuinely misshapen extents within the ceiling.
        let crate::plan::AdmissionPolicy::Counters(budget) = plan.admission_policy() else {
            drop(directory);
            return BankPublication::Refused(BankRefusal::Shape(BankShapeCause::PlanNotCounters));
        };
        if let Some(refusal) = counter_growth_ceiling_refusal(plan.slots.len(), budget, geometry) {
            drop(directory);
            return BankPublication::Refused(refusal);
        }
        let extent = match BankExtent::checked(first as u32, end as u32, geometry.limit()) {
            Ok(extent) => extent,
            Err(reason) => return BankPublication::Refused(reason),
        };
        let old_capacity = directory.positions.capacity();
        let directory_new_banks = (0..geometry.banks as usize)
            .filter(|&bank| {
                directory.bank_ids.get(bank).copied().flatten().is_none()
                    && bank >= (extent.first / geometry.cells) as usize
                    && bank <= ((extent.end - 1) / geometry.cells) as usize
            })
            .count();
        let custody = match banks.keepalive.custody.lock() {
            Ok(custody) => custody,
            Err(_) => return BankPublication::Refused(BankRefusal::Quarantined),
        };
        let custody_new_banks = (extent.first / geometry.cells..=(extent.end - 1) / geometry.cells)
            .filter(|&bank| custody.banks[bank as usize].is_none())
            .count();
        let new_banks = directory_new_banks.max(custody_new_banks);
        let provider_copies = plan.slots[extent.first as usize..extent.end as usize]
            .iter()
            .try_fold(0usize, |bytes, slot| {
                if self.has_slot_link(slot.index)
                    || custody
                        .providers
                        .get(slot.index as usize)
                        .is_none_or(Option::is_some)
                {
                    return None;
                }
                bytes.checked_add(
                    objects
                        .retained_target_copy_allocation_charge(slot.object)?
                        .checked_mul(4)?,
                )
            });
        let Some(provider_copies) = provider_copies else {
            return BankPublication::Refused(BankRefusal::Budget);
        };
        let multi_links =
            (self.setup.backend() == crate::attach::AttachBackend::Multi).then(|| self.book.room());
        drop(custody);
        drop(directory);
        let reservation = match estimate_counter_stage_reservation(
            geometry.mode(),
            geometry.banks,
            geometry.cells,
            &plan.slots,
            extent.first,
            extent.end,
            old_capacity,
            cpus,
            new_banks,
            provider_copies,
            multi_links,
        ) {
            Ok(reservation) => reservation,
            Err(reason) => {
                // Only the zero-CPU arm yields Topology; Shape and Budget
                // refusals already name themselves.
                if reason == BankRefusal::Topology {
                    self.note_counter_stage_check(Some(COUNTER_CHECK_SIZING_CPUS));
                }
                return BankPublication::Refused(reason);
            }
        };
        self.stage_counter_banks(plan, objects, reservation, reserve)
    }
}
