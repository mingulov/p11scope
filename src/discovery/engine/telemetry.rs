//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

mod capture_notes;
mod counter_start;
mod gap_notes;
mod loss_records;
mod run_reports;

#[cfg(test)]
impl Engine {
    pub(super) fn record_view_log(
        &mut self,
        kind: ViewLogKind,
        view: ProcessViewId,
        pid: Option<u32>,
    ) {
        let ordinal = self.view_table.view_log.len() + 1;
        let owner = self.view_log_owner(view);
        let armed = self.view_log_armed(view);
        self.view_table.view_log.push(ViewLogEntry {
            ordinal,
            kind,
            view,
            pid,
            owner,
            armed,
        });
    }

    pub(super) fn record_arm_outcome(
        &mut self,
        view: ProcessViewId,
        pid: Option<u32>,
        kind: ArmOutcomeKind,
    ) {
        let ordinal = self.apply_knobs.arm_outcomes.len() + 1;
        self.apply_knobs.arm_outcomes.push(ArmOutcomeRecord {
            ordinal,
            view,
            pid,
            kind,
        });
    }

    /// The filed object skips, for cross-module tests pinning named gaps.
    pub(crate) fn object_skips_for_test(&self) -> &[crate::discovery::scan::Skipped] {
        &self.publish.counters.object_skips
    }

    /// Charges the capture budget from cross-module tests: work charges
    /// are observed exactly through the ceiling itself.
    pub(crate) fn budget_charge_for_test(&mut self, units: u64) -> bool {
        self.budget.charge(units)
    }
}

/// One finalized witness proof input (WU-13 P-C phase 2, §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WitnessProof {
    pub(crate) verdict: crate::attach::prearm_witness::FileVerdict,
    pub(crate) active_ns: u64,
    /// The scope-start stamp the witness preceded, recorded by the engine
    /// right after `set_scope_start_ns` (§6.2). A later override (run)
    /// fails condition 3.
    pub(crate) scope_start_ns: Option<u64>,
    pub(crate) walk_started_ns: u64,
    /// The witness fd's open-time stamp, for the condition-4 baseline join.
    pub(crate) stamp: scopekit_identity::Stamp,
}

impl TableOccurrence {
    pub(super) fn module(&self) -> plan::ModuleId {
        match self {
            Self::Scan { module, .. } | Self::Manifest { module, .. } => *module,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SurfaceOccurrence {
    Scan {
        module: plan::ModuleId,
        version: (u8, u8),
        walk: String,
        functions: usize,
        occurrence: usize,
    },
    Interface {
        module: plan::ModuleId,
        index: usize,
        name_class: &'static str,
        version: (u8, u8),
        walk: String,
        functions: usize,
    },
    Manifest {
        module: plan::ModuleId,
        manifest: u32,
        surface: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum TableOccurrence {
    Scan {
        module: plan::ModuleId,
        version: (u8, u8),
        entries: usize,
        /// The place in the file, so that a table keeps its key when another
        /// one goes. A table that is in memory only has none.
        file_offset: Option<u64>,
        /// Counts the tables that are equal in all of this.
        occurrence: usize,
    },
    Manifest {
        module: plan::ModuleId,
        manifest: u32,
        surface: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum StandardExportFact {
    Present,
    Absent,
    Outside,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct InventorySurfaceKey {
    pub(super) base: InventorySurfaceBase,
    pub(super) duplicate: u16,
}

/// Frame-budget deferral (H-1) delays work, it does not drop it (F4): it is
/// counted in `scheduling.discovery_deferrals`. Only work the terminal drain
/// still left undone is a loss.
/// A process already running when the capture started never called its
/// hooked manifest getter while watched.
pub(crate) const GETTER_NO_RETURN: &str = "a process running before the capture never called its hooked manifest getter; calls through a function table it fetched before the capture, if any, were not counted";

/// The one published record for scope members discovery could not read.
/// Deduplication is per exact `(subject, reason)` pair, so the pid, the view
/// and the error text are diagnostics and must stay out of both: carrying them
/// there gave a `--cgroup` capture one public record per short-lived
/// subprocess, a count that tracks the workload's fork rate and no loss.
pub(super) const UNREADABLE_MEMBER_SUBJECT: &str = "process view";

pub(super) const UNREADABLE_MEMBER_REASON: &str = "a process in scope could not be retained or scanned before it changed; a provider \
     only that generation mapped was never discovered";

/// Pinned by `scan_pin_diagnostics_escape_target_controls`. Production stderr
/// now aggregates through `DiscoveryNoiseAggregator` (Task 3.2); this format
/// survives only as the oracle for the escaping contract.
#[cfg(test)]
pub(super) fn format_discovery_skip(subject: &str, reason: &str) -> String {
    format!(
        "p11scope: discovery skipped {} - {}",
        render::escape_controls(subject),
        render::escape_controls(reason)
    )
}

/// Pinned by `unreadable_member_diagnostics_escape_target_controls`.
/// Production no longer prints per-pid lines (Task 3.2 aggregates scrubbed).
#[cfg(test)]
pub(super) fn format_unreadable_member(pid: u32, detail: &str) -> String {
    format!(
        "p11scope: discovery skipped pid {pid}: {}",
        render::escape_controls(detail)
    )
}

pub(super) fn manifest_object_key(manifest: &Manifest, object: u32) -> Option<(ObjectKey, &str)> {
    let object = manifest.objects.iter().find(|record| record.id == object)?;
    let provenance = &manifest.provenance_objects[plan::provenance_of(manifest, object)?];
    Some((
        ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: provenance.device_major,
                minor: provenance.device_minor,
            },
            inode: provenance.inode,
        },
        provenance.path.as_str(),
    ))
}

/// The operator-facing message when a named `--pid` has no retained
/// process generation at attach time: either the process is gone (it
/// exited, or the PID never named one), or it is alive but unscannable
/// and its modules stay unknown rather than absent.
pub(super) fn missing_named_process_message(pid: u32) -> String {
    if crate::process::look(pid).is_free() {
        crate::process::MissingNamedProcess { pid }.to_string()
    } else {
        format!("process with PID {pid} could not be scanned; its modules are unknown, not absent")
    }
}

/// Shared counter bank refusal core: the endpoint-ceiling budget
/// refusal renders in plain words with its counts; every other
/// publication keeps the token plus the failing check when the refusal
/// named one. Unnamed refusals keep their exact historical token text.
/// Staging and growth share this arm so the two paths cannot diverge.
pub(super) fn counter_bank_refusal_core_text(
    publication: &BankPublication,
    check: Option<&str>,
) -> String {
    if let BankPublication::Refused(BankRefusal::BudgetExhausted {
        resource,
        needed,
        available,
    }) = publication
        && *resource == COUNTER_ENDPOINT_CEILING_RESOURCE
    {
        let text = format!("{needed} endpoints exceed the {available} counter ceiling");
        return match check {
            Some(check) => format!("{text} ({check})"),
            None => text,
        };
    }
    match check {
        Some(check) => format!("{publication:?} ({check})"),
        None => format!("{publication:?}"),
    }
}
