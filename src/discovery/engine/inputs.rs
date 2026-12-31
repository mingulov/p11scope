//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs
//! What the capture was asked for and what start-up loaded for it.

// The moved state struct uses the engine's imports.
use super::*;
use crate::discovery::identity::kernel_key::{KernelFile, are_apart};
use crate::discovery::identity::{PrearmPinnedInput, look_at_named_paths};

owned_state! {
    pub(in crate::discovery::engine) struct CaptureInputs {
        return_probe_admission:
            Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
        manifests: Vec<Manifest>,
        manifest_ordinals: Vec<u32>,
        manifest_inputs: Vec<ManifestInput>,
        prearm_input: Option<PrearmInput>,
        /// The pool an owner granted for parking this engine's retained
        /// views' mount-table reads across passes (the inventory registry's
        /// pool). `None` (a Detailed capture without a registry): views read
        /// their tables one-shot and park nothing.
        mount_park_reserver: Option<SemanticResourceReserver>,
        /// Dedicated accounting pool for counter captures (terminal hold,
        /// keepalive, stages, reads). One pool per Engine, so per capture;
        /// counter captures never charge the graph, registry or test pools.
        counter_pool: SemanticResourcePool,
        /// Test-only CPU count for the counter preflight seam. Production
        /// always reads the host topology.
        #[cfg(test)]
        counter_cpus_override: Option<usize>,
        /// The capture's operator-stop flag, checked between work items.
        cancel_flag:
            Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        scope: Scope,
        hooks: HookRegistry,
        module_hints: Vec<PathBuf>,
        /// `--module-only` provider files; empty ⇒ ordinary scanning. The
        /// stored list is the mode for every later gate (live ticks, file
        /// learning, verdict carve): set once in `discover_plan`, never
        /// mutated after.
        module_only: Vec<PathBuf>,
        /// The staged files the operator listed (`--module-only`, or
        /// `--prearm-module` plus absolute `--module`): what every pass
        /// asks again while it has no hooks (R19, R24).
        staged_requested: Vec<PathBuf>,
        /// Those of them that a plain `--module` alone asked for.
        hint_staged: Vec<PathBuf>,
        /// The pin gaps of staged files that could not be hooked, once
        /// each; withdrawn when a later pass hooks them.
        staged_skips: Vec<Skipped>,
        released: BTreeSet<PathBuf>,
        named_paths_seen: Option<std::time::Instant>,
        /// Proc root the kernel-thread classifier reads (`/proc` in
        /// production; tests point it at a fixture dir).
        proc_root: PathBuf,
    }
}

fn is_forgotten(input: &PrearmPinnedInput) -> bool {
    input.proved.is_empty() && input.non_executable.is_empty()
}

impl CaptureInputs {
    /// The processes the capture covers.
    pub(in crate::discovery::engine) fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The functions discovery hooks, by name.
    pub(in crate::discovery::engine) fn hooks(&self) -> &HookRegistry {
        &self.hooks
    }

    /// The `--module` files.
    pub(in crate::discovery::engine) fn module_hints(&self) -> &[PathBuf] {
        &self.module_hints
    }

    /// The `--module-only` files; empty means ordinary scanning.
    pub(in crate::discovery::engine) fn module_only(&self) -> &[PathBuf] {
        &self.module_only
    }

    /// The staged files that only a plain `--module` asked for.
    pub(in crate::discovery::engine) fn hint_staged(&self) -> &[PathBuf] {
        &self.hint_staged
    }

    pub(in crate::discovery::engine) fn set_hint_staged(&mut self, files: Vec<PathBuf>) {
        self.hint_staged = files;
    }

    /// The staged files every pass asks again while they have no hooks.
    pub(in crate::discovery::engine) fn staged_requested(&self) -> &[PathBuf] {
        &self.staged_requested
    }

    /// The pin gaps of staged files that could not be hooked, once each.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn staged_skips(&self) -> &[Skipped] {
        &self.staged_skips
    }

    /// The manifests the first rebuild accepted.
    pub(in crate::discovery::engine) fn manifests(&self) -> &[Manifest] {
        &self.manifests
    }

    /// The position each accepted manifest had on the command line.
    pub(in crate::discovery::engine) fn manifest_ordinals(&self) -> &[u32] {
        &self.manifest_ordinals
    }

    /// Every manifest that was read, with its pins.
    pub(in crate::discovery::engine) fn manifest_inputs(&self) -> &[ManifestInput] {
        &self.manifest_inputs
    }

    /// The files watched before a process maps them, with their pins.
    pub(in crate::discovery::engine) fn prearm_input(&self) -> Option<&PrearmInput> {
        self.prearm_input.as_ref()
    }

    /// The files that were named in advance or learned, as far as their paths
    /// are to be looked at.
    pub(in crate::discovery::engine) fn named_inputs(&self) -> &[PrearmPinnedInput] {
        self.prearm_input.as_ref().map_or(&[], |it| &it.inputs[..])
    }

    /// Remembers which of the paths that the operator named lead to another file
    /// now, at most once a second.
    pub(in crate::discovery::engine) fn look_at_named_paths(&mut self) {
        const EVERY: std::time::Duration = std::time::Duration::from_secs(1);
        let now = crate::clock::now();
        if self.named_paths_seen.is_some_and(|seen| now < seen + EVERY) {
            return;
        }
        self.named_paths_seen = Some(now);
        if let Some(PrearmInput { pins, inputs }) = &mut self.prearm_input {
            look_at_named_paths(pins, inputs);
        }
    }

    /// The flag the operator stops the capture with.
    pub(in crate::discovery::engine) fn cancel_flag(
        &self,
    ) -> Option<&Arc<std::sync::atomic::AtomicBool>> {
        self.cancel_flag.as_ref()
    }

    /// Where process facts are read; `/proc` in a capture.
    pub(in crate::discovery::engine) fn proc_root(&self) -> &Path {
        &self.proc_root
    }

    /// The pool that pays for parked mount-table reads.
    pub(in crate::discovery::engine) fn mount_park_reserver(
        &self,
    ) -> Option<&SemanticResourceReserver> {
        self.mount_park_reserver.as_ref()
    }

    /// The permission for return probes, once it was granted.
    pub(in crate::discovery::engine) fn return_probe_admission(
        &self,
    ) -> Option<&crate::uretprobe_hazard::ReturnProbeAdmission> {
        self.return_probe_admission.as_ref()
    }

    /// The pool that pays for counter captures.
    pub(in crate::discovery::engine) fn counter_pool(&self) -> &SemanticResourcePool {
        &self.counter_pool
    }

    /// Takes the capture's scope and names from the command line, once.
    pub(in crate::discovery::engine) fn set_command_line(
        &mut self,
        scope: &Scope,
        args: &CaptureArgs,
    ) {
        self.scope = scope.clone();
        self.hooks = args.hooks.clone();
        self.module_hints = args.modules.clone();
    }

    /// Takes an inventory capture's scope and names, once.
    pub(in crate::discovery::engine) fn set_inventory_selection(
        &mut self,
        scope: Scope,
        hooks: HookRegistry,
        module_hints: Vec<PathBuf>,
    ) {
        self.scope = scope;
        self.hooks = hooks;
        self.module_hints = module_hints;
    }

    /// Only the listed files are observed: no process is scanned.
    pub(in crate::discovery::engine) fn set_module_only(&mut self, files: &[PathBuf]) {
        self.module_only = files.to_vec();
    }

    /// The staged files every pass asks again while they have no hooks.
    pub(in crate::discovery::engine) fn set_staged_requested(&mut self, files: &[PathBuf]) {
        self.staged_requested = files.to_vec();
    }

    /// A staged file could not be pinned; remembered once for withdrawal
    /// when a later pass hooks it.
    pub(in crate::discovery::engine) fn note_staged_skip(&mut self, skip: Skipped) {
        if !self.staged_skips.contains(&skip) {
            self.staged_skips.push(skip);
        }
    }

    /// Takes the pin gaps of this staged file; its hooks arrived.
    pub(in crate::discovery::engine) fn take_staged_skips_for(
        &mut self,
        subject: &str,
    ) -> Vec<Skipped> {
        let mut taken = Vec::new();
        self.staged_skips.retain(|skip| {
            if skip.subject == subject || target_paths_equal(&skip.subject, subject) {
                taken.push(skip.clone());
                false
            } else {
                true
            }
        });
        taken
    }

    /// The operator can stop the capture with this flag.
    pub(in crate::discovery::engine) fn set_cancel_flag(
        &mut self,
        flag: Arc<std::sync::atomic::AtomicBool>,
    ) {
        self.cancel_flag = Some(flag);
    }

    /// Retained views may park their mount-table reads, paid from this pool.
    pub(in crate::discovery::engine) fn grant_mount_parking(
        &mut self,
        reserver: SemanticResourceReserver,
    ) {
        self.mount_park_reserver = Some(reserver);
    }

    /// Return probes may be used on these terms.
    pub(in crate::discovery::engine) fn allow_return_probes(
        &mut self,
        admission: crate::uretprobe_hazard::ReturnProbeAdmission,
    ) {
        self.return_probe_admission = Some(admission);
    }

    /// One manifest was read and its objects pinned.
    pub(in crate::discovery::engine) fn add_manifest(&mut self, input: ManifestInput) {
        self.manifest_inputs.push(input);
    }

    /// The first rebuild accepted these manifests.
    pub(in crate::discovery::engine) fn accept_manifests(
        &mut self,
        manifests: Vec<Manifest>,
        ordinals: Vec<u32>,
    ) {
        self.manifests = manifests;
        self.manifest_ordinals = ordinals;
    }

    /// The files the operator listed for watching before any mapping.
    pub(in crate::discovery::engine) fn set_prearm(&mut self, input: PrearmInput) {
        self.prearm_input = Some(input);
    }

    /// The pins of the manifests and of the watched and learned files.
    pub(in crate::discovery::engine) fn pin_sets(&self) -> impl Iterator<Item = &PinnedObjects> {
        self.manifest_inputs
            .iter()
            .map(|input| &input.pins)
            .chain(self.prearm_input.iter().map(|input| &input.pins))
    }

    /// Objects and bytes the manifests and the watched files pin.
    pub(in crate::discovery::engine) fn pinned_totals(&self) -> (usize, u64) {
        self.pin_sets().fold((0, 0), |(objects, bytes), pins| {
            (
                objects.saturating_add(pins.pinned().count()),
                bytes.saturating_add(pins.pinned_object_bytes()),
            )
        })
    }

    /// Joins the pins of files learned while the capture runs, returning the
    /// skips of what did not fit.
    pub(in crate::discovery::engine) fn absorb_learned_pins(
        &mut self,
        pins: PinnedObjects,
    ) -> Vec<Skipped> {
        self.prearm_input
            .get_or_insert_with(|| PrearmInput {
                pins: PinnedObjects::empty(),
                inputs: Vec::new(),
            })
            .pins
            .absorb(pins)
    }

    /// The kernel's own file behind a staged path.
    pub(in crate::discovery::engine) fn kernel_file(
        &self,
        key: ObjectKey,
        path: &str,
    ) -> Option<KernelFile> {
        let pins = &self.prearm_input.as_ref()?.pins;
        pins.kernel_file(pins.id_for_prearm(key, path)?)
    }

    /// The paths of the staged files with this key.
    pub(in crate::discovery::engine) fn staged_paths(
        &self,
        key: ObjectKey,
    ) -> impl Iterator<Item = &str> {
        let staged = self.prearm_input.iter().flat_map(|input| &input.inputs);
        staged
            .filter(move |entry| !is_forgotten(entry) && entry.key == key)
            .map(|entry| entry.path.as_str())
    }

    /// Whether this file is staged already. `any_path` ignores the spelling of
    /// its path. A changed copy is another file under the same key.
    pub(in crate::discovery::engine) fn is_staged(
        &self,
        input: &PrearmPinnedInput,
        any_path: bool,
    ) -> bool {
        let own = self.kernel_file(input.key, &input.path);
        self.prearm_input.as_ref().is_some_and(|staged| {
            staged
                .inputs
                .iter()
                .filter(|entry| !is_forgotten(entry) && entry.key == input.key)
                .filter(|entry| any_path || entry.path == input.path)
                .any(|entry| !are_apart(self.kernel_file(entry.key, &entry.path), own))
        })
    }

    /// Stages one learned file for every later process that maps it. Its pins
    /// were joined before ([`Self::absorb_learned_pins`]).
    pub(in crate::discovery::engine) fn stage_learned(&mut self, input: PrearmPinnedInput) {
        if let Some(staged) = self.prearm_input.as_mut() {
            let mut known = staged.inputs.iter_mut();
            match known.find(|entry| entry.key == input.key && entry.path == input.path) {
                Some(entry) => {
                    let opened_at = entry.opened_at.take();
                    let led_elsewhere = entry.led_elsewhere;
                    *entry = PrearmPinnedInput {
                        opened_at,
                        led_elsewhere,
                        ..input
                    };
                }
                None => staged.inputs.push(input),
            }
        }
    }

    /// A rewritten listed file gives up its pin, so that the passes that ask
    /// for listed files without hooks pin, read and hook it anew.
    pub(in crate::discovery::engine) fn release_staged(&mut self, key: ObjectKey) {
        let Some(PrearmInput { pins, inputs }) = &mut self.prearm_input else {
            return;
        };
        inputs.retain(|input| {
            let gone = input.key == key;
            if gone {
                self.released.insert(PathBuf::from(&input.path));
            }
            !gone
        });
        pins.give_up_rewritten(key);
    }

    /// Whether the last released file has hooks again, as `hooked` says of
    /// its path. True once.
    pub(in crate::discovery::engine) fn released_are_hooked(
        &mut self,
        hooked: impl Fn(&Path) -> bool,
    ) -> bool {
        let had = !self.released.is_empty();
        self.released.retain(|path| !hooked(path));
        had && self.released.is_empty()
    }

    /// The functions known from the old bytes of a rewritten file are where
    /// they were no more. The file keeps its place in the list.
    pub(in crate::discovery::engine) fn forget_functions_of(&mut self, key: ObjectKey) {
        if let Some(PrearmInput { pins, inputs }) = &mut self.prearm_input {
            for input in inputs.iter_mut().filter(|input| input.key == key) {
                input.proved.clear();
                input.non_executable.clear();
            }
            pins.admit_rewritten(key);
        }
    }

    /// The changed files leave what the user named. A manifest object becomes
    /// stale; the paths of the other files come back.
    pub(in crate::discovery::engine) fn drop_changed(
        &mut self,
        manifests: &[BTreeSet<PinnedObjectId>],
        prearm: &BTreeSet<PinnedObjectId>,
    ) -> Vec<String> {
        for (input, changed) in self.manifest_inputs.iter_mut().zip(manifests) {
            for object in &input.manifest.objects {
                let id = capture_manifest_object_key(&input.manifest, object.id)
                    .and_then(|(key, path)| input.pins.id_for_manifest(key, path));
                if id.is_some_and(|id| changed.contains(&id)) {
                    input
                        .stale
                        .push(StaleManifestObject::changed(object.id, object.path.clone()));
                }
            }
            for id in changed {
                input.pins.remove_unowned_object(*id);
            }
        }
        let mut left_out = Vec::new();
        if let Some(PrearmInput { pins, inputs }) = &mut self.prearm_input {
            inputs.retain(|file| {
                let id = pins.id_for_prearm(file.key, &file.path);
                let kept = id.is_none_or(|id| !prearm.contains(&id));
                if !kept {
                    left_out.push(file.path.clone());
                }
                kept
            });
            for id in prearm {
                pins.remove_unowned_object(*id);
            }
        }
        left_out
    }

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
            staged_requested: Vec::new(),
            hint_staged: Vec::new(),
            staged_skips: Vec::new(),
            released: BTreeSet::new(),
            named_paths_seen: None,
            proc_root: PathBuf::from("/proc"),
        }
    }
}
