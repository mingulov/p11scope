//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/admission.rs
//!
//! The named rows for calls the admission owner could not attribute.

use super::*;
use crate::discovery::caller_registry::NoteKind;
use crate::discovery::unbound_exe::real_maps_identity;

/// A departed caller's executable, best effort. The
/// stashed EXEC identity names the file; the learned path names it
/// readably when any tracked caller maps the same file. Neither is
/// guessed: unknown stays unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepartedExe {
    pub dev: u64,
    pub ino: u64,
    pub path: Option<String>,
}

/// Subject of the row that counts the calls without a row of their own.
pub(crate) const UNATTRIBUTED_CALLS_SUBJECT: &str = "calls not attributed to a process";

/// Subject of the loss row for calls that expired while their caller
/// waited in the demand queue and the caller then left it without a
/// loss outcome of its own.
pub(crate) const DEMAND_SHED_RESIDUE_SUBJECT: &str = "calls expired before demand admission";

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Name a departed caller from the stashed EXEC
    /// identity plus the learned path for that file. Neither the
    /// stash nor the learners may invent: no stash key, or no live
    /// maps proof for the path, leaves the name unknown.
    pub(super) fn departed_exe_for(
        &mut self,
        domain: NativeDomainId,
        cookie: u64,
    ) -> Option<DepartedExe> {
        let key = DomainCookie::new(domain, cookie);
        let stashed = self.exec_stash.exec_of(&key)?;
        let (dev, ino) = (stashed.dev, stashed.ino);
        // The path resolves from a fresh walk over what tracked
        // callers still prove: no cache hit may name a file the
        // filesystem has since replaced under the path.
        let mut scan_cache = HashMap::new();
        let (learned, _) =
            Self::scan_exe_candidates_cached(&self.adapter, &mut scan_cache, real_maps_identity);
        let path = learned.get(&(dev, ino)).cloned();
        Some(DepartedExe { dev, ino, path })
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
        domain: NativeDomainId,
        entry: &DemandEntry,
    ) -> Option<DepartedExe> {
        let exe = self.departed_exe_for(domain, entry.image.task_cookie);
        let mut reason = format!(
            "pid {} exited before demand admission; {} calls unattributed",
            entry.pid, entry.calls,
        );
        if let Some(exe) = &exe {
            use std::fmt::Write as _;
            let _ = write!(reason, "; exe {}:{}", exe.dev, exe.ino);
            if let Some(path) = &exe.path {
                let _ = write!(reason, " ({path})");
            }
        }
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: entry.provider,
            pid: Some(entry.pid),
            subject: "caller exited before it could be identified".into(),
            reason,
            budget: None,
            units: None,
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

    pub(super) fn note_demand_moved(&mut self, entry: &DemandEntry) {
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: entry.provider,
            pid: Some(entry.pid),
            subject: "caller image moved before demand admission".into(),
            reason: format!(
                "pid {} now proves another image (staged {}/{}); {} calls unattributed",
                entry.pid, entry.image.task_cookie, entry.image.exec_id, entry.calls,
            ),
            budget: None,
            units: None,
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
            subject: "demand maps attribution failed".into(),
            reason: format!(
                "pid {}: {}: {} ({} calls)",
                entry.pid,
                loss.label(),
                detail,
                entry.calls,
            ),
            budget: None,
            units: None,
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
    pub(super) fn note_demand_shed_residue(&mut self, pid: u32, shed: u64, ending: &str) {
        if shed == 0 {
            return;
        }
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(pid),
            subject: DEMAND_SHED_RESIDUE_SUBJECT.into(),
            reason: format!(
                "pid {pid}: {shed} calls expired unbound before demand admission; {ending}"
            ),
            budget: None,
            units: None,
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
            units: None,
        });
    }
}
