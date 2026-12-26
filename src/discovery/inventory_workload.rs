//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The reusable inventory workload harness (Phase 4 breadth).
//!
//! ONE harness for every scale, churn, and failure workload. A workload
//! is a [`ScaleSpec`] (or churn/failure script) plus its exact [`Ledger`];
//! the JSON backend drives the REAL coordinator path — adapter
//! reconcile/admit, registry staging, [`InventoryCoordinator::commit_batch`],
//! [`render_json`](crate::inventory::render_json) — and the assertion API
//! checks the rendered document against the ledger.
//!
//! The spec/ledger/assertion API is public and stable: integration
//! tests drive it against real `p11scope inventory` output, and the
//! U-track (dashboard) and S-track (semantics) replay the SAME
//! workloads later through their own backends. The JSON backend here
//! depends on neither dashboard nor semantic code.
//!
//! E1 decision: replay is in-crate — the S-track
//! ([`crate::semantics`]) already lives in this crate and the U-track
//! dashboard lands here too — so the scripted execution backend
//! (`ScriptedSource`, `ChurnSpec`, `Harness`) is `#[cfg(test)]`-gated:
//! unit tests pin it, no external bench replays it, and no
//! `allow(dead_code)` carries it in production builds.
//!
//! Unit vocabulary (no conflation): attach *endpoints* project into
//! inventory as per-module `admission.endpoints`, summed into the
//! `endpoints` budget; inventory *edges* are (caller, module) pairs.
//! `owners` on the inventory side are caller incarnations — each owns
//! its usage evidence — with native engine owners 1:1 behind native
//! callers.

#[cfg(test)]
use crate::attach::Scope;
#[cfg(test)]
use crate::discovery::caller_registry::{
    AdmissionState, CallerEvent, CallerId, ExeIdentity, ImageAuthority, ModuleInfo, ModuleKey,
    ProcessSource, RegistryLimits,
};
#[cfg(test)]
use crate::discovery::engine::inventory::UnavailableImageGuard;
#[cfg(test)]
use crate::discovery::engine::inventory_coordinator::{
    BatchReceipt, InventoryCoordinator, PassReport,
};
#[cfg(test)]
use crate::discovery::hooks::HookRegistry;
#[cfg(test)]
use crate::semantics_edge::SemanticCall;
#[cfg(test)]
use anyhow::Result;
#[cfg(test)]
use std::cell::RefCell;
#[cfg(test)]
use std::collections::HashMap;
use std::collections::{BTreeMap, BTreeSet, HashSet};
#[cfg(test)]
use std::rc::Rc;

mod ledger;
mod resources;
pub use self::ledger::*;
pub use self::resources::*;

// ---------------------------------------------------------------------------
// Scripted JSON backend (in-crate, test-gated per the E1 decision
// above): the real coordinator path, programmed pids.
// ---------------------------------------------------------------------------

/// One programmed process: liveness, start-time, exe identity, and
/// whether identity reads succeed (a race or permission wall blinds
/// them while liveness still answers).
#[cfg(test)]
#[derive(Debug, Clone)]
struct ScriptedProcess {
    alive: bool,
    start_time: u64,
    exe: Option<ExeIdentity>,
    readable: bool,
}

/// Scripted process source: the pid/exit/reuse/exec/admission-failure
/// sequence is programmed, never observed from the host. Pins capture
/// the start-time they opened. Cloned handles share one script.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub(crate) struct ScriptedSource {
    state: Rc<RefCell<HashMap<u32, ScriptedProcess>>>,
    fail_open: Rc<RefCell<HashSet<u32>>>,
}

#[cfg(test)]
impl ScriptedSource {
    /// Spawn (or respawn, for reuse scripts) one programmed pid.
    pub(crate) fn spawn(&self, pid: u32, start_time: u64) {
        self.state.borrow_mut().insert(
            pid,
            ScriptedProcess {
                alive: true,
                start_time,
                exe: Some(ExeIdentity {
                    dev: 1,
                    ino: 100,
                    mtime_secs: 10,
                    mtime_nanos: 0,
                    path: Some("/bin/driver".into()),
                }),
                readable: true,
            },
        );
    }

    pub(crate) fn kill(&self, pid: u32) {
        if let Some(process) = self.state.borrow_mut().get_mut(&pid) {
            process.alive = false;
        }
    }

    #[allow(dead_code)] // E1: reserved scripted seam for exec scripts; churn respawns via `spawn` today.
    pub(crate) fn exec(&self, pid: u32, ino: u64, path: &str) {
        if let Some(process) = self.state.borrow_mut().get_mut(&pid) {
            process.exe = Some(ExeIdentity {
                dev: 1,
                ino,
                mtime_secs: 20,
                mtime_nanos: 0,
                path: Some(path.into()),
            });
        }
    }

    /// Blind one pid's identity reads (liveness still answers).
    #[allow(dead_code)] // E1: reserved scripted seam for blind-identity scripts; no workload blinds today.
    pub(crate) fn blind(&self, pid: u32) {
        if let Some(process) = self.state.borrow_mut().get_mut(&pid) {
            process.readable = false;
        }
    }

    /// Inject admission failure: `open` fails for this pid until cleared.
    pub(crate) fn set_fail_open(&self, pid: u32, fail: bool) {
        if fail {
            self.fail_open.borrow_mut().insert(pid);
        } else {
            self.fail_open.borrow_mut().remove(&pid);
        }
    }
}

#[cfg(test)]
impl ProcessSource for ScriptedSource {
    type Pin = (u32, u64);

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        if self.fail_open.borrow().contains(&pid) {
            return Err(format!("injected admission failure for pid {pid}"));
        }
        let state = self.state.borrow();
        let process = state
            .get(&pid)
            .filter(|process| process.alive)
            .ok_or_else(|| format!("no live scripted process {pid}"))?;
        Ok((pid, process.start_time))
    }

    fn life(&self, pin: &Self::Pin) -> crate::process::Life {
        crate::process::Life::for_test({
            self.state
                .borrow()
                .get(&pin.0)
                .is_some_and(|process| process.alive && process.start_time == pin.1)
        })
    }

    fn start_time(&self, pid: u32) -> Option<u64> {
        self.state
            .borrow()
            .get(&pid)
            .filter(|process| process.alive && process.readable)
            .map(|process| process.start_time)
    }

    fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
        self.state
            .borrow()
            .get(&pid)
            .filter(|process| process.alive && process.readable)
            .and_then(|process| process.exe.clone())
    }

    fn gone(&self, pid: u32) -> bool {
        !self
            .state
            .borrow()
            .get(&pid)
            .is_some_and(|process| process.alive)
    }

    fn proven_exited(&self, pid: u32) -> bool {
        // Liveness alone, never readability: this scripted source has
        // no zombies and its launcher walk is unexercised.
        !self
            .state
            .borrow()
            .get(&pid)
            .is_some_and(|process| process.alive)
    }

    fn leader_proven_live(&self, pid: u32, pin: &Self::Pin) -> bool {
        // Scenario truth: alive, readable (an affirmative live read),
        // and the pin names its start time. This harness models no
        // zombies and no refused pidfds.
        self.state
            .borrow()
            .get(&pid)
            .is_some_and(|process| process.alive && process.readable && process.start_time == pin.1)
    }
}

/// One churn workload: `pids` pids turning over `generations` times
/// (spawn, map one of `modules` modules, die), each death reconciled.
/// Exact ledger: `pids * generations` incarnations admitted, every one
/// retired, every edge retained with its end reason.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChurnSpec {
    pub pids: usize,
    pub generations: usize,
    pub modules: usize,
    pub first_pid: u32,
}

/// The JSON backend: a real [`InventoryCoordinator`] over a scripted
/// source, driven through staging → `commit_batch` → `render_json`.
/// Every workload here runs the production batch boundary — never a
/// mock registry.
#[cfg(test)]
pub(crate) struct Harness {
    coordinator: InventoryCoordinator<ScriptedSource>,
    source: ScriptedSource,
    started_ns: u64,
    now_ns: u64,
    passes: u64,
}

#[cfg(test)]
impl Harness {
    pub(crate) fn new(limits: RegistryLimits) -> Result<Self> {
        let source = ScriptedSource::default();
        let coordinator = InventoryCoordinator::new(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            source.clone(),
            limits,
        )?;
        let started_ns = crate::discovery::caller_registry::now_ns();
        Ok(Self {
            coordinator,
            source,
            started_ns,
            now_ns: started_ns,
            passes: 0,
        })
    }

    pub(crate) fn source(&self) -> &ScriptedSource {
        &self.source
    }

    pub(crate) fn coordinator(&self) -> &InventoryCoordinator<ScriptedSource> {
        &self.coordinator
    }

    pub(crate) fn coordinator_mut(&mut self) -> &mut InventoryCoordinator<ScriptedSource> {
        &mut self.coordinator
    }

    /// Move the harness clock forward (monotonic; deterministic scripts
    /// advance it explicitly between batches).
    pub(crate) fn advance(&mut self, delta_ns: u64) {
        self.now_ns = self.now_ns.saturating_add(delta_ns.max(1));
    }

    pub(crate) fn now_ns(&self) -> u64 {
        self.now_ns
    }

    /// Stage one scale workload: spawn its pids, reconcile them through
    /// the production admission path, and stage its exact edge layout.
    /// Returns the reconcile events (admissions, or failures under
    /// injection). Invisible until [`Harness::commit`].
    pub(crate) fn stage_scale(&mut self, spec: &ScaleSpec) -> Vec<CallerEvent> {
        for index in 0..spec.callers {
            let pid = spec.first_pid + index as u32;
            self.source.spawn(pid, 1000 + index as u64);
        }
        let observed: BTreeSet<u32> = (0..spec.callers)
            .map(|index| spec.first_pid + index as u32)
            .collect();
        let mut adapter_events = self.coordinator.adapter_mut().reconcile(
            &observed,
            &mut |_| ImageAuthority::ScanPinned,
            self.now_ns,
        );
        // Bind staged retirements and gap admission failures exactly as
        // a scanned pass would.
        let replay = std::mem::take(&mut adapter_events);
        self.coordinator
            .apply_reconcile_events(&replay, self.now_ns);
        let live: Vec<(u32, CallerId)> = observed
            .iter()
            .filter_map(|pid| {
                self.coordinator
                    .adapter()
                    .live_id(*pid)
                    .map(|id| (*pid, id))
            })
            .collect();
        let live_by_index: HashMap<u32, CallerId> = live.into_iter().collect();
        let infos: Vec<ModuleInfo> = (0..spec.modules)
            .map(|module| scale_module_info(module, spec.endpoints_per_module))
            .collect();
        for (caller_index, module_index) in spec.layout() {
            let pid = spec.first_pid + caller_index as u32;
            let Some(caller) = live_by_index.get(&pid).copied() else {
                continue;
            };
            self.coordinator.registry_mut().note_mapping(
                caller,
                pid,
                infos[module_index].clone(),
                self.now_ns,
            );
        }
        replay
    }

    /// Run one churn workload: every generation spawns, reconciles,
    /// maps one module per live caller, and commits; then every pid
    /// dies and the deaths reconcile and commit. Returns
    /// (incarnations admitted, reconcile events).
    pub(crate) fn run_churn(&mut self, spec: &ChurnSpec) -> (usize, Vec<CallerEvent>) {
        let mut admitted = 0;
        let mut events = Vec::new();
        let infos: Vec<ModuleInfo> = (0..spec.modules)
            .map(|module| scale_module_info(module, 4))
            .collect();
        for generation in 0..spec.generations {
            let observed: BTreeSet<u32> = (0..spec.pids)
                .map(|index| spec.first_pid + index as u32)
                .collect();
            for pid in &observed {
                self.source
                    .spawn(*pid, 1000 + (generation * spec.pids) as u64);
            }
            let mut batch = self.coordinator.adapter_mut().reconcile(
                &observed,
                &mut |_| ImageAuthority::ScanPinned,
                self.now_ns,
            );
            admitted += batch
                .iter()
                .filter(|event| {
                    matches!(
                        event,
                        CallerEvent::Admitted { .. }
                            | CallerEvent::Reused { .. }
                            | CallerEvent::ExecRetired { .. }
                    )
                })
                .count();
            self.coordinator.apply_reconcile_events(&batch, self.now_ns);
            events.append(&mut batch);
            for (index, pid) in observed.iter().enumerate() {
                let Some(caller) = self.coordinator.adapter().live_id(*pid) else {
                    continue;
                };
                self.coordinator.registry_mut().note_mapping(
                    caller,
                    *pid,
                    infos[(generation + index) % spec.modules].clone(),
                    self.now_ns,
                );
            }
            self.commit();
            self.advance(10);
            for pid in &observed {
                self.source.kill(*pid);
            }
            let batch = self.coordinator.adapter_mut().reconcile(
                &BTreeSet::new(),
                &mut |_| ImageAuthority::ScanPinned,
                self.now_ns,
            );
            self.coordinator.apply_reconcile_events(&batch, self.now_ns);
            events.extend(batch);
            self.commit();
            self.advance(10);
        }
        (admitted, events)
    }

    /// Stage one semantic call for an edge through the production
    /// batch boundary: the S-track reuses this SAME harness — no new
    /// seam. Invisible until [`Harness::commit`].
    pub(crate) fn observe_semantic(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        call: SemanticCall,
    ) {
        self.coordinator
            .registry_mut()
            .observe_semantic(caller, module, call);
    }

    /// Stage one pass-wide semantic capture-loss boundary (S1/C2):
    /// every live operation ends unknown and the loss is a gap.
    /// Invisible until [`Harness::commit`].
    pub(crate) fn note_semantic_loss(&mut self, reason: &str) {
        self.coordinator
            .registry_mut()
            .note_capture_loss(reason.to_string());
    }

    /// One pass over a scripted catalog through the production
    /// post-collection path (`apply_catalog`: attach-set absorb,
    /// reconcile over every attributable member, generation join,
    /// projection), then the batch commit. No native identity exists.
    pub(crate) fn apply_catalog(&mut self, catalog: crate::inspect_system::Catalog) -> PassReport {
        let mut guard = UnavailableImageGuard;
        let report = self.coordinator.apply_catalog(
            catalog,
            &mut guard,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            u64::MAX,
            self.now_ns,
        );
        self.commit();
        report
    }

    /// One pass with no observation behind it (discovery loss): the
    /// production empty-pass path, then the batch commit.
    pub(crate) fn observe_loss(&mut self, reason: &str) -> PassReport {
        let mut guard = UnavailableImageGuard;
        let report = self.coordinator.observe_empty_pass(
            &mut guard,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            reason,
            self.now_ns,
        );
        self.commit();
        report
    }

    /// The I4b batch: engine tail plus registry publish, counting one
    /// harness pass.
    pub(crate) fn commit(&mut self) -> BatchReceipt {
        self.passes += 1;
        self.coordinator
            .commit_batch(false)
            .expect("scripted batch commits")
    }

    /// Render the published snapshot through the real renderer.
    pub(crate) fn render(&self) -> serde_json::Value {
        crate::inventory::render_json(
            &self.coordinator,
            "workload",
            self.started_ns,
            self.now_ns,
            self.passes,
        )
    }
}

#[cfg(test)]
#[path = "inventory_workload_tests.rs"]
mod tests;

/// One scripted module: distinct physical identity per index, admitted
/// with its endpoint count.
#[cfg(test)]
pub(crate) fn scale_module_info(index: usize, endpoints: usize) -> ModuleInfo {
    let path = format!("/scale/m{index}.so");
    ModuleInfo {
        path: path.clone(),
        key: ModuleKey::physical(
            8,
            1,
            100_000 + index as u64,
            Some(format!("sha{index:06}")),
            &path,
        ),
        double_loaded: false,
        build_id: None,
        identity_source: Some("workload".into()),
        admission: AdmissionState::Admitted,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(endpoints),
        admission_reasons: Vec::new(),
    }
}
