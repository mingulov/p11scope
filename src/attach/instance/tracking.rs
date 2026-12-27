//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/instance.rs

use super::*;
use crate::bpf_maps::map_key;

/// Why instance continuity tracking is unavailable for a session: one
/// finite cause per refusing site, carried beside its detail so a consumer
/// (the attested key-operations start) decides from the cause, never from
/// the detail text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstanceHooksCause {
    /// `P11SCOPE_DISABLE_INSTANCE_HOOKS=1` (overhead measurement).
    DisabledByEnv,
    /// Aggregate-only (metrics) sessions never load the hooks.
    AggregateOnly,
    /// The image continuity query is unavailable.
    ImageQueryUnavailable,
    /// The running kernel release could not be read.
    ReleaseUnreadable,
    /// The running kernel's config enables LTO.
    LtoKernel,
    /// No readable kernel config proves the running kernel's LTO status.
    KernelConfigUnreadable,
    /// The hook programs failed to load.
    HookLoad,
    /// The loaded hooks failed to attach or validate.
    HookActivation,
    /// Publishing a slot's watched file failed.
    SlotPublication,
}

impl InstanceHooksCause {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DisabledByEnv => "disabled_by_env",
            Self::AggregateOnly => "aggregate_only",
            Self::ImageQueryUnavailable => "image_query_unavailable",
            Self::ReleaseUnreadable => "kernel_release_unreadable",
            Self::LtoKernel => "lto_kernel",
            Self::KernelConfigUnreadable => "kernel_config_unreadable",
            Self::HookLoad => "hook_load_failed",
            Self::HookActivation => "hook_activation_failed",
            Self::SlotPublication => "slot_publication_failed",
        }
    }
}

/// A refused instance tracking: the finite cause and its detail, set
/// together so neither exists without the other.
#[derive(Debug, Clone)]
pub(super) struct InstanceRefusal {
    pub(super) cause: InstanceHooksCause,
    pub(super) reason: String,
}

/// The ordered preparation gates before any hook load, each with its own
/// typed cause: the measurement toggle, the aggregate-only policy, the image
/// continuity query, then the LTO preflight (evaluated only when every
/// earlier gate passed). `None` lets the hooks load.
pub(super) fn preparation_refusal(
    disabled_by_env: bool,
    wants_instance_hooks: bool,
    image_query_refusal: Option<String>,
    lto: impl FnOnce() -> Option<LtoRefusal>,
) -> Option<HookPreparationRefusal> {
    if disabled_by_env {
        return Some(HookPreparationRefusal {
            cause: InstanceHooksCause::DisabledByEnv,
            reason: format!(
                "instance continuity hooks refused: disabled by {DISABLE_HOOKS_ENV}=1 (Stage A overhead measurement)"
            ),
        });
    }
    if !wants_instance_hooks {
        return Some(HookPreparationRefusal {
            cause: InstanceHooksCause::AggregateOnly,
            reason: "instance continuity hooks refused: aggregate-only (metrics) sessions never join per-call records to load instances (Task 1d overhead gate)"
                .to_string(),
        });
    }
    if let Some(reason) = image_query_refusal {
        return Some(HookPreparationRefusal {
            cause: InstanceHooksCause::ImageQueryUnavailable,
            reason: format!(
                "instance continuity hooks unavailable: image continuity query unavailable: {reason}"
            ),
        });
    }
    lto().map(|refusal| HookPreparationRefusal {
        cause: refusal.cause,
        reason: format!("instance continuity hooks unavailable: {}", refusal.reason),
    })
}

/// Records a prepare refusal. Coverage is intentionally untouched: the
/// hooks never started, so continuity is never-active (disabled), not
/// failed. Only a mid-run failure (audit, BPF image fault) or teardown
/// fails coverage. The BPF join gate consults exactly this distinction,
/// so refused-before-start systems never count unstamped returns as
/// unmatched. Takes coverage so the twin pins the no-fail contract.
pub(super) fn apply_prepare_refusal(
    _coverage: &super::super::image_query::CoverageControl,
    tracking: &mut InstanceTracking,
    cause: InstanceHooksCause,
    reason: String,
) {
    tracking.refused = Some(InstanceRefusal { cause, reason });
}

/// One watched provider file.
#[derive(Debug)]
pub(crate) struct WatchedFile {
    pub(crate) file_slot: u32,
    /// The keys this pinned object is known under in `/proc/PID/maps`;
    /// the scan selects the file's ranges by these. The pin's raw keys
    /// are maps-visible on every kernel; the appended calibration key
    /// is maps-visible only before 6.8 (from then on maps renders the
    /// user-visible overlay identity instead).
    pub(crate) maps_keys: Vec<ObjectKey>,
    /// The file's map_files `stat()` identity, recorded at calibration; a
    /// scan keeps only ranges with exactly this identity.
    pub(crate) identity: MappedFileIdentity,
    /// Original opened file and metadata pin, retained independently of the
    /// discovery store. The calibration and every later scan use this object.
    pub(super) target: RetainedInventoryTarget,
}

impl Clone for WatchedFile {
    fn clone(&self) -> Self {
        Self {
            file_slot: self.file_slot,
            maps_keys: self.maps_keys.clone(),
            identity: self.identity,
            target: self.target.share(),
        }
    }
}

impl WatchedFile {
    /// The only production way to build a watched file: the scan
    /// selects ranges by the pin's raw keys plus the calibration
    /// kernel key (pre-6.8 overlay maps show the backing identity;
    /// see [`maps_keys_for_watch`]). `watch()` delegates here, so the
    /// key-joining rule is pinned by the default-run
    /// `watched_file_constructor_keeps_raw_and_calibration_keys`
    /// test; `watch()` itself needs a loaded hook (calibration
    /// requires exactly one `INSTANCE_CALIB` hit) and so cannot run
    /// unprivileged.
    pub(super) fn for_watch(
        file_slot: u32,
        raw_keys: Vec<ObjectKey>,
        calib: InstanceFileKey,
        identity: MappedFileIdentity,
        target: RetainedInventoryTarget,
    ) -> Self {
        Self {
            file_slot,
            maps_keys: maps_keys_for_watch(raw_keys, calib),
            identity,
            target,
        }
    }

    /// Every key of the file: containers of one image have their own each, and
    /// more of them may have come since the file was calibrated.
    pub(in crate::attach) fn all_maps_keys(&self) -> Vec<ObjectKey> {
        let mut keys = self.maps_keys.clone();
        keys.extend(self.target.names().maps_keys());
        keys.sort();
        keys.dedup();
        keys
    }

    /// What `stat` shows for the file where a program has it mapped: kernels
    /// before 6.8 the file below the overlay, which is what was calibrated,
    /// later ones each name. See `Names::mapped_as` for `changed` ones.
    pub(in crate::attach) fn mapped_as(&self, changed: bool) -> Vec<MappedFileIdentity> {
        let names = self.target.names();
        if !names.are_several() {
            return vec![self.identity];
        }
        let mut shown = names.mapped_as(changed);
        if !names.mapped_as(true).contains(&self.identity) {
            shown.push(self.identity);
        }
        shown
    }

    pub(in crate::attach) fn check_unchanged(&self) -> Result<bool, String> {
        self.target.check_unchanged()
    }

    pub(in crate::attach) fn retained_target(&self) -> RetainedInventoryTarget {
        self.target.share()
    }
}

/// Hook statistics for one fentry program (`BPF_OBJ_GET_INFO_BY_FD`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HookStats {
    pub(crate) program_id: u32,
    pub(crate) run_time_ns: u64,
    pub(crate) run_cnt: u64,
    pub(crate) recursion_misses: u64,
}

#[derive(Debug, Default)]
pub(crate) struct InstanceTracking {
    /// `None` while active; the refusal reason otherwise.
    pub(super) refused: Option<InstanceRefusal>,
    /// The resolved hook targets; `None` until hooks attach.
    pub(super) active_targets: Option<HookTargets>,
    pub(super) links: Vec<(&'static str, HookLink)>,
    pub(super) watched: BTreeMap<PinnedObjectId, Result<WatchedFile, String>>,
    pub(super) keys: BTreeMap<InstanceFileKey, u32>,
    pub(super) next_slot: u32,
    pub(super) program_ids: BTreeMap<&'static str, u32>,
    /// Each hook's recursion-miss count at the last audit (zero before
    /// the first): growth raises the fault era, see
    /// [`audit_image_hooks_with`].
    pub(super) hook_misses: std::sync::Mutex<BTreeMap<&'static str, u64>>,
    /// Fault raises made for recursion-miss growth (counts only).
    pub(super) miss_raises: std::sync::atomic::AtomicU64,
    /// Which part of the event ring these checks cover.
    pub(super) checked_events: std::sync::Mutex<CheckedEvents>,
}

impl InstanceTracking {
    /// Number of owned hook links currently attached (0 when refused).
    /// The privileged link-inventory gates add this to `Session.links`
    /// when reconciling kernel-owned link IDs: continuity hooks are
    /// attached to the session's programs but retained here, not in
    /// `Session.links`.
    pub(crate) fn hook_link_count(&self) -> usize {
        self.links.len()
    }

    /// Transfer every original hook owner out of this Session's Aya registry.
    /// FEntry/FExit wrappers are exactly FdLink-backed; conversion is infallible
    /// and does not close/reopen the link. A failed take leaves the residual
    /// owner in Aya, and terminal cleanup must retain the complete Session.
    pub(in crate::attach) fn take_owned_hooks(
        &mut self,
        ebpf: &mut Ebpf,
    ) -> Vec<Result<(super::super::OwnedLink, super::super::ProducerProgram)>> {
        std::mem::take(&mut self.links)
            .into_iter()
            .map(|(program, link)| {
                let hook = ebpf.program_mut(program).with_context(|| {
                    format!("program {program} missing during instance hook retirement")
                })?;
                let owned = match link {
                    HookLink::Entry(id) => super::super::OwnedLink::Fd(
                        <&mut FEntry>::try_from(hook)?
                            .take_link(id)
                            .with_context(|| format!("taking original fentry {program}"))?
                            .into(),
                    ),
                    HookLink::Exit(id) => super::super::OwnedLink::Fd(
                        <&mut FExit>::try_from(hook)?
                            .take_link(id)
                            .with_context(|| format!("taking original fexit {program}"))?
                            .into(),
                    ),
                };
                Ok((owned, super::super::ProducerProgram::InstanceHook(program)))
            })
            .collect()
    }

    /// Loads hooks only. Never fails ordinary capture: the retained result
    /// names the first refusal and cannot authorize attachment or coverage.
    /// Refusal order is measurement toggle, then policy (Task 1d: metrics
    /// never joins per-call records, so it never pays the hooks), then LTO.
    pub(in crate::attach) fn prepare(
        ebpf: &mut Ebpf,
        btf: &Btf,
        policy: super::super::CapturePolicy,
        image_query_refusal: Option<String>,
    ) -> PreparedInstanceTracking {
        if let Some(refusal) = preparation_refusal(
            hooks_disabled_by_env(),
            policy.wants_instance_hooks(),
            image_query_refusal,
            lto_verdict,
        ) {
            return PreparedInstanceTracking {
                programs: Err(refusal),
            };
        }
        PreparedInstanceTracking {
            programs: Self::load_hooks(ebpf, btf).map_err(|error| HookPreparationRefusal {
                cause: InstanceHooksCause::HookLoad,
                reason: format!("instance continuity hooks unavailable: {error:#}"),
            }),
        }
    }

    /// Consumes the same-object load result. Performs no program loads;
    /// attachment, exact ID/health validation and enable happen only here.
    pub(in crate::attach) fn start(
        ebpf: &mut Ebpf,
        coverage: &super::super::image_query::CoverageControl,
        prepared: PreparedInstanceTracking,
    ) -> Self {
        Self::start_with_failure_ownership(ebpf, coverage, prepared, false)
    }

    /// Selected preparation owns every partial hook acquisition through the
    /// actual terminal cleanup worker. A refused hook never detaches inline.
    pub(in crate::attach) fn start_selected(
        ebpf: &mut Ebpf,
        coverage: &super::super::image_query::CoverageControl,
        prepared: PreparedInstanceTracking,
    ) -> Self {
        Self::start_with_failure_ownership(ebpf, coverage, prepared, true)
    }

    pub(super) fn start_with_failure_ownership(
        ebpf: &mut Ebpf,
        coverage: &super::super::image_query::CoverageControl,
        prepared: PreparedInstanceTracking,
        retain_failed_hooks: bool,
    ) -> Self {
        let mut tracking = Self::default();
        let loaded = match prepared.programs {
            Ok(loaded) => loaded,
            Err(refusal) => {
                apply_prepare_refusal(coverage, &mut tracking, refusal.cause, refusal.reason);
                return tracking;
            }
        };
        let expected = loaded.program_ids.clone();
        // Without the mark the observer counts as any other process: its own
        // mappings can add a reload note, never a wrong attribution.
        let _ = mark_observer(ebpf);
        let activation = activate_image_coverage_with(coverage, None, || {
            tracking.attach_hooks(ebpf, loaded)?;
            validate_hook_health_with(
                tracking.links.len(),
                Some(&expected),
                || Ok(scopekit_hostenv::kernel::ftrace_enabled()?),
                || tracking.hook_stats(ebpf),
            )
        });
        if let Ok(ids) = &activation {
            tracking.program_ids = ids.clone();
        }
        if let Err(error) = activation {
            coverage.fail();
            tracking.refused = Some(InstanceRefusal {
                cause: InstanceHooksCause::HookActivation,
                reason: format!("instance continuity hooks unavailable: {error:#}"),
            });
            if retain_failed_hooks {
                return tracking;
            }
            for (program, link) in std::mem::take(&mut tracking.links) {
                let Some(hook) = ebpf.program_mut(program) else {
                    continue;
                };
                match link {
                    HookLink::Entry(id) => {
                        if let Ok(hook) = <&mut FEntry>::try_from(hook) {
                            let _ = hook.detach(id);
                        }
                    }
                    HookLink::Exit(id) => {
                        if let Ok(hook) = <&mut FExit>::try_from(hook) {
                            let _ = hook.detach(id);
                        }
                    }
                }
            }
        }
        tracking
    }

    /// The hook recursion-miss total at the last audit and the number of
    /// fault raises those misses caused. Counts only, for the stop line
    /// and the router's miss-era carry.
    pub(in crate::attach) fn miss_totals(&self) -> (u64, u64) {
        let misses = self
            .hook_misses
            .lock()
            .map(|baseline| {
                baseline
                    .values()
                    .fold(0u64, |sum, n| sum.saturating_add(*n))
            })
            .unwrap_or(0);
        (
            misses,
            self.miss_raises.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// The ring positions these checks cover. A poisoned lock covers nothing.
    pub(in crate::attach) fn checked_events<T>(
        &self,
        read: impl FnOnce(&mut CheckedEvents) -> T,
    ) -> Option<T> {
        self.checked_events
            .lock()
            .ok()
            .map(|mut ring| read(&mut ring))
    }

    /// Returns whether this audit raised the fault era for new misses.
    pub(in crate::attach) fn audit(
        &self,
        ebpf: &Ebpf,
        coverage: &super::super::image_query::CoverageControl,
    ) -> Result<bool> {
        let Ok(mut misses) = self.hook_misses.lock() else {
            coverage.fail();
            bail!("image hook miss baseline poisoned");
        };
        audit_image_hooks_with(
            coverage,
            self.refused.is_none(),
            self.links.len(),
            &self.program_ids,
            || Ok(scopekit_hostenv::kernel::ftrace_enabled()?),
            || self.hook_stats(ebpf),
            || {
                let maps = InstanceMaps { ebpf };
                Ok((maps.sticky()?, maps.fault()?))
            },
            &mut misses,
            || {
                let (raised, won) = InstanceMaps { ebpf }.raise_fault_won()?;
                // Only a raise that moved the cell itself counts: the capture
                // names a miss era only when the fault moved by exactly the
                // raises the misses won.
                if won {
                    self.miss_raises
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                Ok(raised)
            },
        )
    }

    /// One step of the cadence's stepped health read: at most one
    /// native read per call (the ftrace switch, one hook program's
    /// statistics, the sticky cell, the fault cell), with the audit's
    /// checks. Read-only: it never raises the fault era or moves the
    /// miss baseline, so a grown miss is `Moved` and the tick's next
    /// audit (which re-reads the monotonic counters) raises it. A
    /// failed check latches coverage, exactly as the audit does.
    pub(in crate::attach) fn audit_step(
        &self,
        ebpf: &Ebpf,
        coverage: &super::super::image_query::CoverageControl,
        walk: &mut crate::semantic_capture::HealthWalk,
    ) -> crate::semantic_capture::HealthStep {
        audit_image_hooks_step_with(
            coverage,
            self.refused.is_none(),
            self.links.len(),
            &self.program_ids,
            &self.active_program_names(),
            walk,
            || Ok(scopekit_hostenv::kernel::ftrace_enabled()?),
            |name| {
                let fd = ebpf
                    .program(name)
                    .with_context(|| format!("program {name}"))?
                    .fd()
                    .with_context(|| format!("program {name} fd"))?;
                prog_stats(fd.as_fd())
            },
            |name| {
                Ok(self
                    .hook_misses
                    .lock()
                    .map_err(|_| anyhow!("image hook miss baseline poisoned"))?
                    .get(name)
                    .copied()
                    .unwrap_or(0))
            },
            || InstanceMaps { ebpf }.sticky(),
            || InstanceMaps { ebpf }.fault(),
        )
    }

    pub(super) fn load_hooks(ebpf: &mut Ebpf, btf: &Btf) -> Result<LoadedInstancePrograms> {
        let host = super::super::host_btf::shared()
            .context("loading required vmlinux BTF for instance hooks")?;
        let exec = resolve_exec_release_target(host, btf)?;
        let copy = resolve_copy_vma_target(host, btf)?;
        let targets = HookTargets { copy, exec };
        load_instance_programs_with(ebpf, targets, |ebpf, program, target| {
            let hook = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing from object"))?;
            crate::run::load_held(|| -> anyhow::Result<()> {
                if EXIT_PROGRAMS.contains(&program) {
                    <&mut FExit>::try_from(hook)?
                        .load(target, btf)
                        .with_context(|| format!("loading fexit {program} on {target}"))?;
                } else {
                    <&mut FEntry>::try_from(hook)?
                        .load(target, btf)
                        .with_context(|| format!("loading fentry {program} on {target}"))?;
                }
                Ok(())
            })?;
            let fd = ebpf
                .program(program)
                .context("loaded image hook program")?
                .fd()?;
            Ok(prog_stats(fd.as_fd())?.program_id)
        })
    }

    pub(super) fn attach_hooks(
        &mut self,
        ebpf: &mut Ebpf,
        loaded: LoadedInstancePrograms,
    ) -> Result<()> {
        self.active_targets = Some(loaded.targets);
        attach_loaded_instance_programs_with(loaded, ebpf, |ebpf, program, target| {
            let hook = ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing from object"))?;
            let link = if EXIT_PROGRAMS.contains(&program) {
                HookLink::Exit(
                    <&mut FExit>::try_from(hook)?
                        .attach()
                        .with_context(|| format!("attaching fexit {program} on {target}"))?,
                )
            } else {
                HookLink::Entry(
                    <&mut FEntry>::try_from(hook)?
                        .attach()
                        .with_context(|| format!("attaching fentry {program} on {target}"))?,
                )
            };
            self.links.push((program, link));
            Ok(())
        })
    }

    /// The refusal reason, when instance routing is unavailable.
    pub(crate) fn refused(&self) -> Option<&str> {
        self.refused.as_ref().map(|refused| refused.reason.as_str())
    }

    /// The finite cause of a refused instance tracking, when refused.
    pub(crate) fn refused_cause(&self) -> Option<InstanceHooksCause> {
        self.refused.as_ref().map(|refused| refused.cause)
    }

    pub(crate) fn watched(&self, object: PinnedObjectId) -> Option<&WatchedFile> {
        self.watched
            .get(&object)
            .and_then(|state| state.as_ref().ok())
    }

    /// The per-object refusal, when calibration or slot allocation failed.
    #[cfg(test)]
    pub(crate) fn watch_refusal(&self, object: PinnedObjectId) -> Option<&str> {
        self.watched
            .get(&object)
            .and_then(|state| state.as_ref().err())
            .map(String::as_str)
    }

    /// Ordering I1 for the endpoints about to be linked: calibrate and watch
    /// each new object, then publish every slot's file. Must run before the
    /// endpoint links. Never fails the attach: per-object refusals leave the
    /// slots unmapped (`NO_FILE`).
    pub(crate) fn prepare_targets(
        &mut self,
        ebpf: &mut Ebpf,
        targets: &[Slot],
        objects: &PinnedObjects,
    ) {
        if let Err(error) = self.publish_targets(ebpf, targets, objects) {
            // A SLOT_FILE write failure could leave a stale slot mapping:
            // refuse routing for the whole capture rather than guess.
            self.refused = Some(InstanceRefusal {
                cause: InstanceHooksCause::SlotPublication,
                reason: format!("instance slot publication failed: {error:#}"),
            });
        }
    }

    pub(super) fn publish_targets(
        &mut self,
        ebpf: &mut Ebpf,
        targets: &[Slot],
        objects: &PinnedObjects,
    ) -> Result<()> {
        for slot in targets {
            let file_slot = if self.refused.is_some() {
                None
            } else {
                if !self.watched.contains_key(&slot.object) {
                    let state = self.watch(ebpf, slot.object, objects);
                    self.watched.insert(slot.object, state);
                }
                self.watched(slot.object).map(|watched| watched.file_slot)
            };
            let mut slot_file: Array<_, u32> = Array::try_from(
                ebpf.map_mut(map_key!("SLOT_FILE"))
                    .context("SLOT_FILE map")?,
            )?;
            slot_file
                .set(slot.index, file_slot.map_or(0, |file| file + 1), 0)
                .with_context(|| format!("publishing SLOT_FILE[{}]", slot.index))?;
        }
        Ok(())
    }

    pub(super) fn watch(
        &mut self,
        ebpf: &mut Ebpf,
        object: PinnedObjectId,
        objects: &PinnedObjects,
    ) -> Result<WatchedFile, String> {
        let target = objects.retain_inventory_target(object)?;
        let (file, _) = target.borrowed_file_and_digest();
        let (key, identity) = calibrate(ebpf, &file).map_err(|error| format!("{error:#}"))?;
        if !target.check_unchanged()? {
            return Err("watched object changed during calibration".into());
        }
        let file_slot = match self.keys.get(&key) {
            Some(slot) => *slot,
            None => {
                if self.next_slot >= instance::FILE_SLOTS {
                    return Err(format!(
                        "watched-file ceiling {} reached",
                        instance::FILE_SLOTS
                    ));
                }
                let slot = self.next_slot;
                let mut watched: HashMap<_, InstanceFileKey, u32> = HashMap::try_from(
                    ebpf.map_mut(map_key!("WATCHED_FILES"))
                        .ok_or_else(|| "WATCHED_FILES map".to_string())?,
                )
                .map_err(|error| error.to_string())?;
                watched
                    .insert(key, slot, 0)
                    .map_err(|error| format!("inserting WATCHED_FILES: {error}"))?;
                self.next_slot += 1;
                self.keys.insert(key, slot);
                slot
            }
        };
        Ok(WatchedFile::for_watch(
            file_slot,
            objects.raw_keys_for(object),
            key,
            identity,
            target,
        ))
    }

    /// The active instance-hook program names: the legacy set until hooks
    /// attach, the resolved set after.
    pub(crate) fn active_program_names(&self) -> [&'static str; 4] {
        let triples = active_instance_programs(self.active_targets.unwrap_or(HookTargets {
            copy: CopyVmaTarget::Legacy,
            exec: ExecReleaseTarget::ExecMmRelease,
        }));
        [triples[0].0, triples[1].0, triples[2].0, triples[3].0]
    }

    /// The hook programs' statistics, summed. `run_time_ns`/`run_cnt` need
    /// `kernel.bpf_stats_enabled`; `recursion_misses` is always counted.
    pub(crate) fn hook_stats(&self, ebpf: &Ebpf) -> Result<Vec<(&'static str, HookStats)>> {
        self.active_program_names()
            .into_iter()
            .map(|program| {
                let fd = ebpf
                    .program(program)
                    .with_context(|| format!("program {program}"))?
                    .fd()
                    .with_context(|| format!("program {program} fd"))?;
                Ok((program, prog_stats(fd.as_fd())?))
            })
            .collect()
    }
}
