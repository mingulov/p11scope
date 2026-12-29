//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/admission.rs
//!
//! The named rows for calls the admission owner could not give key details.
//! They number detailed call records. Whether the calls are counted is the
//! kernel count's own matter: the rows and the refused-count gaps say that.

use super::*;
use crate::discovery::caller_registry::NoteKind;

/// Subject of the row that counts the calls without a row of their own.
pub(crate) const UNATTRIBUTED_CALLS_SUBJECT: &str = "calls not attributed to a process";

/// Subject of the loss row for calls that expired while their caller
/// waited in the demand queue and the caller then left it without a
/// loss outcome of its own.
pub(crate) const DEMAND_SHED_RESIDUE_SUBJECT: &str = "calls expired before demand admission";

const EXITED_SUBJECT: &str = "caller exited before it could be identified";
const MOVED_SUBJECT: &str = "caller image moved before demand admission";
const MAP_LOSS_SUBJECT: &str = "demand maps attribution failed";

/// Every row that names calls this owner could not attribute to a process.
#[cfg(test)]
pub(crate) const LOST_CALL_SUBJECTS: [&str; 5] = [
    EXITED_SUBJECT,
    MOVED_SUBJECT,
    MAP_LOSS_SUBJECT,
    DEMAND_SHED_RESIDUE_SUBJECT,
    UNATTRIBUTED_CALLS_SUBJECT,
];

/// Append the proven program, if any.
fn name_program(reason: &mut String, exe: Option<&DepartedExe>) {
    use std::fmt::Write as _;
    let Some(exe) = exe else { return };
    let (dev, ino) = exe.id.words();
    let _ = write!(reason, "; exe {dev}:{ino}");
    if let Some(path) = &exe.path {
        let _ = write!(reason, " ({path})");
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// A row below names the program that made these calls, so it is not
    /// counted as one that nobody read as well. Only clocks that can be
    /// compared tell it from a program that the process started later.
    fn has_row_for_its_calls(&mut self, entry: &DemandEntry) {
        if self.leader_exit.clocks_comparable() {
            self.note_start_has_own_row(entry.pid, entry.first_call_ns);
        }
    }

    /// The process ended before it could be admitted. Its calls keep their
    /// provider and their count, and get no caller row or key details.
    /// What is missing is evidence only a live process gives: a pin (pidfd
    /// and start time) taken while it ran, which ties the pid to one
    /// process, and a scan of its mappings bracketed by the kernel's epoch
    /// cells, which ties its calls to one loaded instance. The records kept
    /// from the time of the call (image ticket, exec number, pid, probed
    /// file, and the exec hook's file identity) prove which provider was
    /// called, not that nothing was remapped between two calls.
    pub(super) fn note_demand_exited(
        &mut self,
        entry: &DemandEntry,
        deadline: Instant,
    ) -> Option<DepartedExe> {
        let exe = self.program_at(entry.pid, entry.first_call_ns, deadline);
        let mut reason = format!(
            "pid {} exited before demand admission; {} of its calls have no key details",
            entry.pid, entry.calls,
        );
        name_program(&mut reason, exe.as_ref());
        self.has_row_for_its_calls(entry);
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: entry.provider,
            pid: Some(entry.pid),
            subject: EXITED_SUBJECT.into(),
            reason,
            budget: None,
            units: Some(entry.calls),
        });
        exe
    }

    /// The registry's module for a provider object the lane probes.
    pub(super) fn provider_module(
        &self,
        lane: &AttestedSemanticLane,
        object: PinnedObjectId,
    ) -> Option<ModuleId> {
        self.registry
            .modules()
            .find(|module| lane.subset().proves_provider_module(object, &module.key))
            .map(|module| module.id)
    }

    /// The process ran another program after these calls. They get no key
    /// details, and never the later program's name: the row carries the
    /// caller that made them when that is proven, else the file its exec
    /// record names, else neither.
    pub(super) fn note_demand_moved(&mut self, entry: &DemandEntry, deadline: Instant) {
        let caller = self.caller_before_exec(entry.pid, entry.first_call_ns);
        let mut reason = format!(
            "pid {} now proves another image (staged {}/{}); {} calls {}",
            entry.pid,
            entry.image.task_cookie,
            entry.image.exec_id,
            entry.calls,
            if caller.is_some() {
                "made by this caller before its exec have no key details"
            } else {
                "have no key details"
            },
        );
        if caller.is_none() {
            let exe = self.program_at(entry.pid, entry.first_call_ns, deadline);
            name_program(&mut reason, exe.as_ref());
        }
        self.has_row_for_its_calls(entry);
        self.registry.record_gap(RegistryGap {
            caller,
            module: entry.provider,
            pid: Some(entry.pid),
            subject: MOVED_SUBJECT.into(),
            reason,
            budget: None,
            units: Some(entry.calls),
        });
    }

    pub(super) fn note_demand_map_loss(
        &mut self,
        entry: &DemandEntry,
        loss: AttributionLoss,
        detail: &str,
    ) {
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: entry.provider,
            pid: Some(entry.pid),
            subject: MAP_LOSS_SUBJECT.into(),
            reason: format!(
                "pid {}: {}: {}; {} of its calls have no key details",
                entry.pid,
                loss.label(),
                detail,
                entry.calls,
            ),
            budget: None,
            units: Some(entry.calls),
        });
    }

    /// One aggregated note per Binding for queue overflows: a delay,
    /// nothing missed (the pass binds them through the ordinary
    /// rotation), so a note, never a loss row.
    pub(super) fn note_demand_overflow(&mut self, count: u64) {
        self.registry.record_note(
            RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "demand queue overflow".into(),
                reason: format!(
                    "{count} sources dropped at the {MAX_PENDING} bound; the pass binds them instead"
                ),
                budget: None,
                units: None,
            },
            NoteKind::DemandFallback,
        );
    }

    /// One aggregated note per Binding for pass fallbacks, same
    /// channel as overflows.
    pub(super) fn note_demand_fallback(&mut self, count: u64) {
        self.registry.record_note(
            RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "demand fallback to pass".into(),
                reason: format!("{count} sources handed to the pass path"),
                budget: None,
                units: None,
            },
            NoteKind::DemandFallback,
        );
    }

    /// One loss gap for the calls a queued entry saw expire before it
    /// left the queue without a loss outcome of its own (bound later,
    /// custody refused, handed to the pass). Nothing expired: no row.
    pub(super) fn note_demand_shed_residue(
        &mut self,
        provider: Option<ModuleId>,
        pid: u32,
        shed: u64,
        ending: &str,
    ) {
        if shed == 0 {
            return;
        }
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: provider,
            pid: Some(pid),
            subject: DEMAND_SHED_RESIDUE_SUBJECT.into(),
            reason: format!(
                "pid {pid}: {shed} calls expired before demand admission and have no key details; {ending}"
            ),
            budget: None,
            units: Some(shed),
        });
    }

    /// Name every call counted without a row of its own, in one row. Silent
    /// when there is none. Called where the capture ends, and safe to call
    /// again: each call is named once.
    pub(crate) fn name_unattributed_calls(&mut self) {
        let calls = self.admission.take_unattributed();
        if calls.total() == 0 {
            return;
        }
        let parts: Vec<String> = [
            (
                calls.waiting,
                "from programs not identified before the capture ended",
            ),
            (
                calls.handed_to_pass,
                "made before a scan identified the program",
            ),
            (
                calls.refused,
                "from programs whose identity could not be proven",
            ),
            (calls.queue_full, "made while the admission queue was full"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, text)| format!("{count} {text}"))
        .collect();
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: UNATTRIBUTED_CALLS_SUBJECT.into(),
            reason: format!("{} calls: {}", calls.total(), parts.join("; ")),
            budget: None,
            units: Some(calls.total()),
        });
    }
}
