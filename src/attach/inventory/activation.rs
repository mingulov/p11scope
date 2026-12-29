//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Private static Inventory activation: entry-only Singles with retained pins,
//! discovery transport and monotonic positive evidence. No caller/count claim.
//! The capture facade additionally attaches entries as immutable uprobe-multi
//! groups (Task 6 C5.11): one link per attach group, closed whole.

use super::{AttachBackend, InventoryBudget, InventoryFlavor, PreparedInventory, Scope, callers};
use crate::bpf_maps::Ebpf;
#[cfg(test)]
use crate::discovery::identity::PinnedObjects;
use crate::discovery::identity::{FileAnswer, PinnedObjectId, RetainedInventoryTarget, answers_by};
use crate::events::{DiscoveryItem, OwnedDiscoveryDrain};
#[cfg(test)]
use crate::plan::{AdmissionPolicy, AttachPlan};
use crate::process::PidPin;
use anyhow::{Context as _, Result, bail, ensure};
use aya::maps::{Array, PerCpuArray};
use aya::programs::links::FdLink;
use aya::programs::uprobe::{UProbeAttachLocation, UProbeAttachPoint, UProbeLink, UProbeScope};
use aya::programs::{RawTracePoint, UProbe};
use p11scope_ebpf_common::{DiscoveryRecord, ThreadOwnerControl};
use scopekit_elf::ElfAbi;
use scopekit_uprobe_multi::BisectHalt;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::{fmt, time::Instant};

mod retirement;
use retirement::{
    RetirementFallbackEvidence, RetirementJob, RetirementLink, RetirementStartFailure,
    RetirementWork, abandon_and_reclaim_with,
};

#[cfg(not(feature = "stub-object-attributes"))]
pub(super) mod info_scrub_step;
#[cfg(not(feature = "stub-object-attributes"))]
use info_scrub_step::scrub_info_map_step_on;

pub(super) use self::drain_retirement::*;
pub(super) use self::info_drain::*;
pub(crate) use self::info_scrub::*;
pub(super) use self::link_attach::*;
pub(super) use self::read_windows::*;
pub(super) use self::state::*;

mod drain_retirement;
mod info_drain;
mod info_scrub;
mod link_attach;
mod read_windows;
mod state;

pub(super) struct InventoryTargets {
    budget: InventoryBudget,
    allocated: Vec<u32>,
    entries: Vec<InventoryEndpoint>,
    pins: BTreeMap<PinnedObjectId, RetainedInventoryTarget>,
    changed: Cell<bool>,
}

#[derive(Clone, Copy)]
pub(super) struct InventoryEndpoint {
    pub(super) id: u32,
    pub(super) object: PinnedObjectId,
    pub(super) file_offset: u64,
    pub(super) abi: ElfAbi,
    /// Keymeta Task 7 (spec §17.4): the endpoint's info kind (`None`
    /// = usage-only), carried from the attach set.
    pub(super) info_kind: Option<u8>,
}

/// One file and what is known about it.
pub(super) type CheckedFile = (PinnedObjectId, std::result::Result<FileAnswer, String>);

impl InventoryTargets {
    #[cfg(test)]
    fn from_plan(plan: &AttachPlan, objects: &PinnedObjects) -> Result<Self> {
        let AdmissionPolicy::Inventory(budget) = plan.admission_policy() else {
            bail!("Inventory activation requires an Inventory attach plan");
        };
        // Public slots may have changed since plan construction. Reuse the
        // complete validator, including its private exact-target index.
        plan.validate_slot_index().map_err(anyhow::Error::msg)?;
        let mut targets = Self {
            budget,
            allocated: Vec::with_capacity(plan.slots.len()),
            entries: vec![],
            pins: BTreeMap::new(),
            changed: Cell::new(false),
        };
        for slot in &plan.slots {
            targets.allocated.push(slot.index);
            if !plan.is_active(slot.index) {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(entry) =
                targets.pins.entry(slot.object)
            {
                entry.insert(
                    objects
                        .retain_inventory_target(slot.object)
                        .map_err(anyhow::Error::msg)?,
                );
            }
            let pin = &targets.pins[&slot.object];
            targets.entries.push(InventoryEndpoint {
                id: slot.index,
                object: slot.object,
                file_offset: slot.file_offset,
                abi: pin.abi(),
                // The plan path predates the attach set's kind rule;
                // the capture facade (which carries kinds) is the
                // only producer of info endpoints.
                info_kind: None,
            });
        }
        targets.check_unchanged()?;
        Ok(targets)
    }

    /// An empty table the capture facade grows one attach-set delta at a
    /// time. Its object keys are the attach set's capture-lifetime object
    /// indices (published as ENDPOINT_OBJECT object IDs); like every
    /// `PinnedObjectId` they mean nothing outside this table.
    pub(super) fn for_capture(budget: InventoryBudget) -> Self {
        Self {
            budget,
            allocated: Vec::new(),
            entries: Vec::new(),
            pins: BTreeMap::new(),
            changed: Cell::new(false),
        }
    }

    /// The file of a recorded endpoint.
    fn object_of(&self, endpoint: u32) -> Option<PinnedObjectId> {
        let at = self.entries.binary_search_by_key(&endpoint, |it| it.id);
        at.ok().map(|at| self.entries[at].object)
    }

    /// The hooked files.
    pub(super) fn files(&self) -> impl Iterator<Item = (PinnedObjectId, &RetainedInventoryTarget)> {
        self.pins.iter().map(|(object, pin)| (*object, pin))
    }

    /// Asks the held files after `after`, in object order, that are not as they
    /// were and not `told` yet. A file that is being read again gets one step
    /// further; `Err` means unreadable. Returns the cursor for the next call
    /// (`None` once the end was reached).
    pub(super) fn recheck(
        &self,
        after: Option<PinnedObjectId>,
        told: impl Fn(PinnedObjectId) -> bool,
        deadline: Instant,
    ) -> (Vec<CheckedFile>, Option<PinnedObjectId>) {
        use std::ops::Bound;
        let lower = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut checked: Vec<CheckedFile> = Vec::new();
        for (object, pin) in self.pins.range((lower, Bound::Unbounded)) {
            if told(*object) || pin.stands() {
                continue;
            }
            let left = deadline.saturating_duration_since(crate::clock::now());
            // One each time, however late: every pin gets its turn.
            if left.is_zero() && !checked.is_empty() {
                let last = checked.last().map(|(object, _)| *object);
                return (checked, last);
            }
            let answer = pin.file_answer_for(left);
            if answer == Ok(FileAnswer::Changed) {
                self.changed.set(true);
            }
            checked.push((*object, answer));
        }
        (checked, None)
    }

    pub(super) fn holds_object(&self, object: PinnedObjectId) -> bool {
        self.pins.contains_key(&object)
    }

    /// The held file to hook the object through now: never a reopened
    /// pathname.
    pub(super) fn hook_file(
        &self,
        object: PinnedObjectId,
    ) -> Option<crate::discovery::identity::HookFile> {
        let pin = self.pins.get(&object)?;
        Some(pin.renewed().hook_file().clone())
    }

    /// Takes custody of one object's retained pin (a shared clone of the
    /// attach set's opened file: no reopen, no new descriptor).
    pub(super) fn retain_object(&mut self, object: PinnedObjectId, pin: RetainedInventoryTarget) {
        self.pins.entry(object).or_insert(pin);
    }

    /// Records one attempted endpoint at its sorted position (the bounded
    /// per-ID pin lookups binary-search this table). IDs may arrive in any
    /// order — a deferred backlog after a newer delta — but never twice.
    pub(super) fn record_entry(&mut self, entry: InventoryEndpoint) -> Result<()> {
        let at = self
            .entries
            .partition_point(|recorded| recorded.id < entry.id);
        ensure!(
            self.entries
                .get(at)
                .is_none_or(|recorded| recorded.id != entry.id),
            "Inventory endpoint {} is already recorded",
            entry.id
        );
        self.allocated.push(entry.id);
        self.entries.insert(at, entry);
        Ok(())
    }

    /// The recorded entry IDs, in table order.
    #[cfg(test)]
    pub(super) fn entry_ids(&self) -> Vec<u32> {
        self.entries.iter().map(|entry| entry.id).collect()
    }

    pub(super) fn check_object(&self, object: PinnedObjectId) -> Result<()> {
        self.check_pin(object)
    }

    fn check_unchanged(&self) -> Result<()> {
        for id in self.pins.keys() {
            self.check_pin(*id)?;
        }
        Ok(())
    }

    fn check_pin(&self, id: PinnedObjectId) -> Result<()> {
        let pin = self.pins.get(&id).context("missing Inventory target pin")?;
        match pin.file_answer_soon().map_err(anyhow::Error::msg)? {
            FileAnswer::Proven => Ok(()),
            FileAnswer::Reading => bail!("Inventory provider {id:?} is still being read again"),
            FileAnswer::Changed => {
                self.changed.set(true);
                bail!("Inventory provider {id:?} changed")
            }
            FileAnswer::Unreadable => bail!("Inventory provider {id:?} could not be read again"),
        }
    }

    #[cfg(test)]
    fn provider_changed(&self) -> bool {
        self.changed.get()
    }
}

#[cfg(test)]
fn validate_activation(
    scope: &Scope,
    backend: AttachBackend,
    budget: InventoryBudget,
    targets: &InventoryTargets,
) -> Result<()> {
    ensure!(
        !matches!(scope, Scope::Pid(_)),
        "Inventory PID activation requires generation-safe I2c scope"
    );
    ensure!(
        backend == AttachBackend::Singles,
        "Inventory I3a activation supports Singles only"
    );
    validate_activation_common(budget, targets)
}

/// The capture facade's activation: the one path that admits PID scope
/// and the Multi backend (entries attach as immutable groups).
/// Its entries attach with `UProbeScope::OneProcess` and the retained
/// original pidfd must be live, so a reused PID can never be selected.
pub(super) fn validate_capture_activation(
    scope: &Scope,
    pin: Option<&PidPin>,
    backend: AttachBackend,
    budget: InventoryBudget,
    targets: &InventoryTargets,
) -> Result<()> {
    match scope {
        Scope::Pid(pid) => {
            let pin = pin.context("Inventory PID capture requires retained PID custody")?;
            ensure!(
                pin.pid() == *pid,
                "Inventory PID capture custody names pid {} instead of {pid}",
                pin.pid()
            );
            require_live_pid_custody(pin)?;
        }
        Scope::System | Scope::Cgroup { .. } => {}
    }
    // Both backends: Multi loads the entries for uprobe-multi and attaches
    // them only through `attach_entry_group`.
    let _ = backend;
    validate_activation_common(budget, targets)
}

/// PID custody the capture facade accepts: the original pidfd (never the
/// start-time fallback) whose process has not exited.
pub(super) fn require_live_pid_custody(pin: &PidPin) -> Result<()> {
    pin.pidfd()
        .context("Inventory PID capture requires the original pidfd, not a start-time pin")?;
    ensure!(
        !pin.original_exited().map_err(anyhow::Error::msg)?,
        "Inventory PID capture target {} exited; its PID may already name another process",
        pin.pid()
    );
    Ok(())
}

fn validate_activation_common(budget: InventoryBudget, targets: &InventoryTargets) -> Result<()> {
    ensure!(
        budget == targets.budget,
        "Inventory plan and prepared object budget differ"
    );
    targets.check_unchanged()
}

// Test-only INFO ring-open fault injection: while armed, the
// next `OwnedInfoDrain::for_session` fails before touching the
// ring, so privileged twins reproduce a true open failure
// (`EMFILE`-shaped) through the real activation path.
// Single-shot per arm; restored when the closure returns.
// Production builds carry no hook.
#[cfg(test)]
thread_local! {
    static INFO_OPEN_FAULT: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) struct InventoryActivationFailure {
    pub(super) error: anyhow::Error,
    pub(super) retiring: Box<RetiringInventory>,
}

impl fmt::Display for InventoryActivationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:#}; Inventory rollback capability retained",
            self.error,
        )
    }
}

impl fmt::Debug for InventoryActivationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryActivationFailure")
            .field("error", &self.error)
            .field("cleanup", &self.retiring.cleanup)
            .field("control_error", &self.retiring.control_error)
            .finish()
    }
}

impl PreparedInventory {
    #[cfg(test)]
    fn activate(
        self,
        targets: InventoryTargets,
    ) -> std::result::Result<ActiveInventory, InventoryActivationFailure> {
        self.activate_inner(
            targets,
            #[cfg(test)]
            |_| Ok(()),
        )
    }

    #[cfg(test)]
    fn activate_inner(
        self,
        targets: InventoryTargets,
        #[cfg(test)] mut before_attach: impl FnMut(&InventoryAttachRequest<'_>) -> Result<()>,
    ) -> std::result::Result<ActiveInventory, InventoryActivationFailure> {
        let info_gap = self.info_gap.clone();
        let mut state = InventoryState {
            history: InventoryUsageHistory::new(targets.allocated.clone()),
            links: vec![],
            discovery: None,
            info: None,
            info_gap,
            prepared: self,
            targets,
            malformed_discovery: 0,
            health_read_failures: 0,
            pin_check_failures: 0,
            fallback: RetirementFallbackEvidence::default(),
        };
        let ready = (|| -> Result<()> {
            validate_activation(
                &state.prepared.scope,
                state.prepared.backend,
                state.prepared.budget,
                &state.targets,
            )?;
            // Construct the real retained map reader before the first producer.
            state.discovery = Some(OwnedDiscoveryDrain::for_session(
                &state.prepared.ebpf,
                &state.prepared.discovery_domain,
            )?);
            // Keymeta Task 7 (spec §17.4): the retained INFO
            // consumer beside DISCOVERY, only for a requested,
            // fully loaded INFO lane; a failed open degrades that
            // lane alone instead of refusing the activation.
            open_info_drain(&mut state);
            Ok(())
        })();
        if let Err(error) = ready {
            return Err(InventoryActivationFailure {
                error,
                retiring: Box::new(RetiringInventory::begin(state)),
            });
        }
        let mut io = AyaInventoryLinkIo {
            ebpf: &mut state.prepared.ebpf,
            caller: matches!(state.prepared.flavor, InventoryFlavor::Callers(_)),
            // validate_activation refused PID scope: process-wide only.
            entry_scope: UProbeScope::AllProcesses,
            #[cfg(test)]
            before_attach: Some(&mut before_attach),
        };
        match attach_inventory_with(&mut io, &state.targets) {
            Ok(links) => {
                state.links = links;
                Ok(ActiveInventory { state })
            }
            Err(failure) => {
                state.links = failure.links;
                Err(InventoryActivationFailure {
                    error: failure.error,
                    retiring: Box::new(RetiringInventory::begin(state)),
                })
            }
        }
    }
}

impl PreparedInventory {
    /// The capture facade's one-time activation: validation (the PID-scope
    /// path), the retained DISCOVERY reader, and the two lifecycle roots.
    /// Entries attach later through `ActiveInventory::with_entry_io`. A
    /// failure keeps every acquired link with the retirement capability.
    pub(super) fn activate_roots(
        self,
        targets: InventoryTargets,
    ) -> std::result::Result<ActiveInventory, InventoryActivationFailure> {
        let info_gap = self.info_gap.clone();
        let mut state = InventoryState {
            history: InventoryUsageHistory::new(Vec::new()),
            links: vec![],
            discovery: None,
            info: None,
            info_gap,
            prepared: self,
            targets,
            malformed_discovery: 0,
            health_read_failures: 0,
            pin_check_failures: 0,
            fallback: RetirementFallbackEvidence::default(),
        };
        let ready = (|| -> Result<()> {
            validate_capture_activation(
                &state.prepared.scope,
                state.prepared.pid_pin.as_ref(),
                state.prepared.backend,
                state.prepared.budget,
                &state.targets,
            )?;
            state.discovery = Some(OwnedDiscoveryDrain::for_session(
                &state.prepared.ebpf,
                &state.prepared.discovery_domain,
            )?);
            // Keymeta Task 7 (spec §17.4): the retained INFO
            // consumer beside DISCOVERY, only for a requested,
            // fully loaded INFO lane; a failed open degrades that
            // lane alone instead of refusing the activation.
            open_info_drain(&mut state);
            Ok(())
        })();
        if let Err(error) = ready {
            return Err(InventoryActivationFailure {
                error,
                retiring: Box::new(RetiringInventory::begin(state)),
            });
        }
        let roots = {
            let mut io = AyaInventoryLinkIo {
                ebpf: &mut state.prepared.ebpf,
                caller: matches!(state.prepared.flavor, InventoryFlavor::Callers(_)),
                entry_scope: capture_entry_scope(&state.prepared.scope),
                #[cfg(test)]
                before_attach: None,
            };
            attach_roots_with(&mut io, &mut state.links)
        };
        match roots {
            Ok(()) => Ok(ActiveInventory { state }),
            Err(error) => Err(InventoryActivationFailure {
                error,
                retiring: Box::new(RetiringInventory::begin(state)),
            }),
        }
    }
}

/// The capture facade's entry scope: `OneProcess` for PID scope (the same
/// seam Detailed uses), so the kernel binds each entry to the original
/// task and a reused PID never fires it; process-wide otherwise.
pub(super) fn capture_entry_scope(scope: &Scope) -> UProbeScope {
    match scope {
        Scope::Pid(pid) => match std::num::NonZeroU32::new(*pid) {
            Some(pid) => UProbeScope::OneProcess(pid),
            // prepare refused a zero PID; never widen to every process.
            None => UProbeScope::CallingProcess,
        },
        Scope::Cgroup { .. } | Scope::System => UProbeScope::AllProcesses,
    }
}

#[cfg(test)]
pub(super) mod owned_ids;
#[cfg(test)]
pub(super) mod privileged_tests;
#[cfg(test)]
mod tests;
