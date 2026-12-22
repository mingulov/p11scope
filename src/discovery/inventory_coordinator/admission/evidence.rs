//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/admission.rs
//!
//! What scan and native evidence proves about a tracked caller.

use super::*;

impl Admission {
    /// Keep the caller's first observed call; the earliest one stands.
    pub(super) fn note_first_call(&mut self, caller: CallerId, first_call_ns: u64) {
        self.first_calls
            .entry(caller)
            .and_modify(|kept| *kept = (*kept).min(first_call_ns))
            .or_insert(first_call_ns);
    }

    /// Whether evidence whose collection started at `started_ns` may say
    /// that the caller does not map a module. `None` is an unmeasured
    /// start: such evidence is taken at its word, as before.
    pub(super) fn absent(
        &self,
        caller: CallerId,
        module: ModuleId,
        complete: bool,
        started_ns: Option<u64>,
    ) -> Option<ProvenAbsent> {
        let older = match (started_ns, self.first_calls.get(&caller)) {
            (Some(started), Some(first)) => started < *first,
            _ => false,
        };
        (!older).then_some(ProvenAbsent {
            caller,
            module,
            complete,
        })
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The tracked caller a scanned member proves: the member's collected
    /// generation must be the caller incarnation reconcile holds: equal start times, both present (both lanes); for a
    /// maps match also equal exe identities, both present; for a deep scan
    /// unequal exe identities refuse when both were read.
    pub(in super::super) fn admit_scanned(
        &self,
        caller: CallerId,
        process: &ProcessRecord,
    ) -> Result<Admitted, AttributionLoss> {
        let record = self
            .adapter
            .record(caller)
            .ok_or(AttributionLoss::GenerationChanged)?;
        let generation = process
            .generation
            .as_ref()
            .ok_or(AttributionLoss::GenerationChanged)?;
        match (generation.start_time, record.start_time) {
            (Some(collected), Some(admitted)) if collected == admitted => {}
            _ => return Err(AttributionLoss::GenerationChanged),
        }
        let admitted = Admitted {
            caller,
            pid: process.pid,
        };
        let matched = process.status == crate::inspect_system::MemberStatus::MapsMatched;
        match (&generation.exe, &record.exe) {
            (Some(collected), Some(admitted)) if collected != admitted => {
                Err(AttributionLoss::ExecChanged)
            }
            (Some(_), Some(_)) => Ok(admitted),
            _ if matched => Err(AttributionLoss::ConfirmUnreadable),
            _ => Ok(admitted),
        }
    }

    /// The tracked caller behind a native owner's committed scan: the
    /// owner was bound to the caller's own pin, so its record names the pid.
    pub(in super::super) fn admit_native_caller(&self, caller: CallerId) -> Option<Admitted> {
        self.adapter.record(caller).map(|record| Admitted {
            caller,
            pid: record.pid,
        })
    }

    /// Stage a mapping the evidence no longer shows. Returns whether the
    /// evidence may say so (see [`Admission::absent`]).
    pub(in super::super) fn note_absent_mapping(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        complete: bool,
        now_ns: u64,
        started_ns: Option<u64>,
    ) -> bool {
        let Some(absent) = self.admission.absent(caller, module, complete, started_ns) else {
            return false;
        };
        self.registry.note_absent(absent, now_ns);
        true
    }
}
