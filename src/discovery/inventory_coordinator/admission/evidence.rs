//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/admission.rs
//!
//! What scan and native evidence proves about a tracked caller.

use super::*;

impl Admission {
    /// Whether evidence whose collection started at `started_ns` may say
    /// that the caller does not map a module whose first known call by this
    /// caller was at `first_call_ns`.
    pub(super) fn absent(
        first_call_ns: Option<u64>,
        caller: CallerId,
        module: ModuleId,
        complete: bool,
        started_ns: u64,
    ) -> Option<ProvenAbsent> {
        let older = first_call_ns.is_some_and(|first| started_ns < first);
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
            start_time: record.start_time,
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

    /// The tracked caller behind a native owner's committed scan. The
    /// proof is the binding: `owner` was bound to the caller's own pin,
    /// so the caller's record names the pid. `None` when `owner` is not
    /// the owner bound to the caller, or the caller has no record.
    pub(in super::super) fn admit_native_caller(
        &self,
        caller: CallerId,
        owner: ProcessViewId,
    ) -> Option<Admitted> {
        if self.native_owners.owner_of(caller) != Some(owner) {
            return None;
        }
        self.adapter.record(caller).map(|record| Admitted {
            caller,
            pid: record.pid,
            start_time: record.start_time,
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
        started_ns: u64,
    ) -> bool {
        let first_call_ns = self
            .registry
            .edge(caller, module)
            .and_then(EdgeRecord::first_call_ns);
        let Some(absent) = Admission::absent(first_call_ns, caller, module, complete, started_ns)
        else {
            return false;
        };
        self.registry.note_absent(absent, now_ns);
        true
    }
}
