//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! What the capture was asked for and what start-up loaded for it.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(in crate::discovery::engine) struct CaptureInputs {
    pub(in crate::discovery::engine) return_probe_admission:
        Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
    pub(in crate::discovery::engine) manifests: Vec<Manifest>,
    pub(in crate::discovery::engine) manifest_ordinals: Vec<u32>,
    pub(in crate::discovery::engine) manifest_inputs: Vec<ManifestInput>,
    pub(in crate::discovery::engine) prearm_input: Option<PrearmInput>,
    /// The pool an owner granted for parking this engine's retained
    /// views' mount-table reads across passes (the inventory registry's
    /// pool). `None` (a Detailed capture without a registry): views read
    /// their tables one-shot and park nothing.
    pub(in crate::discovery::engine) mount_park_reserver: Option<SemanticResourceReserver>,
    /// Dedicated accounting pool for counter captures (terminal hold,
    /// keepalive, stages, reads). One pool per Engine, so per capture;
    /// counter captures never charge the graph, registry or test pools.
    pub(in crate::discovery::engine) counter_pool: SemanticResourcePool,
    /// Test-only CPU count for the counter preflight seam. Production
    /// always reads the host topology.
    #[cfg(test)]
    pub(in crate::discovery::engine) counter_cpus_override: Option<usize>,
    /// The capture's operator-stop flag, checked between work items.
    pub(in crate::discovery::engine) cancel_flag:
        Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub(in crate::discovery::engine) scope: Scope,
    pub(in crate::discovery::engine) hooks: HookRegistry,
    pub(in crate::discovery::engine) module_hints: Vec<PathBuf>,
    /// `--module-only` provider files; empty ⇒ ordinary scanning. The
    /// stored list is the mode for every later gate (live ticks, file
    /// learning, verdict carve): set once in `discover_plan`, never
    /// mutated after.
    pub(in crate::discovery::engine) module_only: Vec<PathBuf>,
    /// Proc root the kernel-thread classifier reads (`/proc` in
    /// production; tests point it at a fixture dir).
    pub(in crate::discovery::engine) proc_root: PathBuf,
}

impl CaptureInputs {
    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            return_probe_admission: None,
            manifests: Vec::new(),
            manifest_ordinals: Vec::new(),
            manifest_inputs: Vec::new(),
            prearm_input: None,
            mount_park_reserver: None,
            counter_pool: SemanticResourcePool::with_limit(COUNTER_POOL_BYTES),
            #[cfg(test)]
            counter_cpus_override: None,
            // Ordinary tests exercise discovery semantics, not wall-clock
            // bounds, on loaded CI hosts; the H-1 tests opt in explicitly.
            cancel_flag: None,
            scope: Scope::Pid(std::process::id()),
            hooks: HookRegistry::builtin(),
            module_hints: Vec::new(),
            module_only: Vec::new(),
            proc_root: PathBuf::from("/proc"),
        }
    }
}
