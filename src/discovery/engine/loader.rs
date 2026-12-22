//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::broad_pool::*;
pub(super) use self::elf_facts::*;
pub(super) use self::loader_arm::*;

mod broad_pool;
mod elf_facts;
pub(super) mod loader_arm;
mod loader_records;
mod pending_loader;
#[cfg(test)]
mod pin_probe;
mod retained_scan;
#[cfg(test)]
pub(crate) use pin_probe::PinProbeAnswer;

impl Engine {
    /// Whether any loader context for `view` is still live (present and not
    /// tombstoned): `record_loader_arm` below stays bound exactly then.
    pub(super) fn loader_view_has_live_context(&self, view: ProcessViewId) -> bool {
        self.loader_registry
            .ids_for_view(view)
            .into_iter()
            .any(|id| !self.loader_registry.is_tombstoned(id))
    }

    /// The always-present finite live-loader aggregate (design §9.2). The two
    /// BPF-owned counters come only from the producer counter snapshot; the
    /// classification groups come only from the deduplicated context set.
    /// Received-record counts feed neither.
    pub fn loader_discovery(&self) -> render::LoaderDiscovery {
        let mut aggregate = render::LoaderDiscovery {
            hits: self.publish.counter_snapshot.loader_hits,
            benign_hits: self.loader.loader_benign_hits,
            state_read_failures: self.publish.counter_snapshot.loader_state_read_failures,
            ..render::LoaderDiscovery::default()
        };
        for ((view, _, _), class) in &self.getter.loader_contexts {
            // Pause-protected: every loader hit of this view was held by a
            // pause stop, nothing it published was scanned or attached while
            // the child ran, and every cycle confirmed. That needs no loader
            // timing catalog: the child was stopped at each hit and at each
            // table publication until its probes were attached.
            let protected = class.bound
                && self.loader.paused_loader_views.contains(view)
                && !self.loader.unpaused_loader_views.contains(view);
            let timing = if class.initial_set {
                // Exactly one initial-set context per owned run, and the empty
                // catalog can never make it eligible (D3 amendment §3).
                if protected {
                    aggregate.initial_set_capture.pause_protected = aggregate
                        .initial_set_capture
                        .pause_protected
                        .saturating_add(1);
                } else {
                    aggregate.initial_set_capture.none =
                        aggregate.initial_set_capture.none.saturating_add(1);
                }
                &mut aggregate.initial_set_timing
            } else {
                &mut aggregate.dlopen_timing
            };
            if class.bound {
                if protected {
                    timing.pause_protected = timing.pause_protected.saturating_add(1);
                } else {
                    timing.unproven = timing.unproven.saturating_add(1);
                }
                aggregate.strategies.debug_state_every_hit =
                    aggregate.strategies.debug_state_every_hit.saturating_add(1);
            } else {
                timing.none = timing.none.saturating_add(1);
                aggregate.strategies.unavailable =
                    aggregate.strategies.unavailable.saturating_add(1);
            }
        }
        aggregate
    }

    pub(crate) fn gap_exe_hints(&self) -> Option<&elf_needed::GapExeHints> {
        self.extensive
            .gap_active()
            .then_some(self.extensive.hints())
    }

    /// 7.10b PID-scope target-exec split, present only when the PID
    /// consumer armed. Like the gap counter it never moves calls or
    /// attribution; unlike it, the subpopulation is validated target
    /// execs, and the split is `None` (key omitted) unless armed
    /// under exact-`--pid` scope.
    pub(crate) fn target_exec_hints(&self) -> Option<elf_needed::GapExeHints> {
        self.extensive
            .pid_active()
            .then_some(*self.extensive.target_hints())
    }

    /// 7.10b: classify one validated target EXEC under exact-PID
    /// scope (profile `--pid`) or for the owned direct child (`run`,
    /// including under the run-tree cgroup scope). Validation is the
    /// existing lifecycle match (record to retained view) plus a
    /// live-generation check, since PID-scope EXEC records carry no
    /// kernel ticket; an owned run classifies only its direct child's
    /// EXECs, never descendants'. At validation the observer learns
    /// the target's exe path with the same bracketed read the scans
    /// use, then runs the shared analysis on the recorded pair.
    /// Unvalidated EXECs carry no hint — not even `unknown`.
    pub(super) fn classify_pid_target_exec(
        &mut self,
        record: &DiscoveryRecord,
        view: ProcessViewId,
    ) {
        if !self.extensive.pid_active() {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        match (self.extensive_owned, &self.scope) {
            (Some(owned), _) if pid != owned => return,
            (None, Scope::Pid(_)) => {}
            (Some(_), _) => {}
            (None, _) => return,
        }
        let Some(retained) = self.views.iter().find(|candidate| candidate.id() == view) else {
            return;
        };
        if !retained.still_the_same() {
            return;
        }
        elf_needed::learn_view_exe(&mut self.extensive, retained);
        self.extensive
            .classify_target_exec(record.pointers[0], record.pointers[1]);
    }

    /// Whether an `exec` explains why this armed context can no longer resolve
    /// a hit. Any of three proofs, all of them "the image this context was
    /// armed on is gone and a rescan of the same live generation is already
    /// owed": the refresh is queued for this exact view; an exec record for
    /// this pid has already asked for one; or the mapping the context was
    /// armed on is absent from the current image, which only `exec` does — and
    /// `sched_process_exec` is attached unconditionally, so the refresh is on
    /// its way even when its record sits behind this hit in the same ring
    /// batch. The hit is still rejected — it cannot be resolved against a
    /// context that no longer describes anything — but the refresh rescans
    /// that view whole and re-arms it, so nothing goes unobserved. Another
    /// view's context, or a live image that still holds the armed mapping, is
    /// loss, unchanged.
    pub(super) fn exec_replaced_the_armed_image(
        &self,
        context: &LoaderContextSpec,
        view: ProcessViewId,
        pid: u32,
        maps: &[MapEntry],
        pending_views: &PendingViewRetirements,
    ) -> bool {
        if context.view != view {
            return false;
        }
        if pending_views.get(&view) == Some(&RetirementCause::ExecRefresh) {
            return true;
        }
        match &context.mapping {
            // The mapping the context was armed on is gone from a live image.
            // Only `exec` replaces an address space wholesale, so this is the
            // proof; an image that still holds it is loss.
            Some(armed) => !maps.iter().any(|mapping| mapping == armed),
            // The owned pre-exec prearm is armed on the interpreter of an
            // executable the child has not exec'd yet, so it has no mapping to
            // judge by and the only signal left is a refresh this capture
            // already owes for this pid. That is weaker — `refresh_requested`
            // is also set by `GenerationLost` and is retained for pids whose
            // refresh failed — so it is confined to the one context shape that
            // has no alternative, never used for a context that carries a
            // mapping of its own.
            None => self.refresh_queue.contains_key(&pid),
        }
    }

    pub(super) fn loader_locator(
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Option<LoaderLocator>> {
        // One mount-table read serves every identity below (H-3).
        let mut mounts = crate::process::MountTableCache::default();
        let before_maps = Self::read_maps(view, budget)?;
        let (executable, before_executable) =
            open_view_executable_cached(view, &mut mounts, budget).map_err(anyhow::Error::msg)?;
        let before_file = FileSnapshot::read(&executable).map_err(anyhow::Error::msg)?;
        let (interpreter, executable_abi) =
            read_bounded_interpreter(&executable, before_file.size).map_err(anyhow::Error::msg)?;
        let after_file = FileSnapshot::read(&executable).map_err(anyhow::Error::msg)?;
        if before_file != after_file {
            bail!("retained executable changed during bounded PT_INTERP discovery");
        }
        let retained_executable =
            retained_object_key_cached(view, &executable, &mut mounts, budget)
                .map_err(anyhow::Error::msg)?;

        let interpreter_file = if let Some(interpreter) = &interpreter {
            let (file, key) =
                open_view_rooted_object_cached(view, Path::new(interpreter), &mut mounts, budget)
                    .map_err(anyhow::Error::msg)?;
            let (object, _) = loader_elf_facts(&file, budget).map_err(anyhow::Error::msg)?;
            if object.abi != executable_abi {
                bail!("retained executable and PT_INTERP have different target ABIs");
            }
            let snapshot = FileSnapshot::read(&file).map_err(anyhow::Error::msg)?;
            Some((snapshot, key, file))
        } else {
            None
        };

        let after_maps = Self::read_maps(view, budget)?;
        let after_executable = open_view_executable_cached(view, &mut mounts, budget)
            .map_err(anyhow::Error::msg)?
            .1;
        if before_executable != retained_executable || retained_executable != after_executable {
            bail!("retained executable identity changed during PT_INTERP discovery");
        }
        let before_index =
            index_maps_or_refuse(&before_maps, budget).map_err(anyhow::Error::msg)?;
        let after_index = index_maps_or_refuse(&after_maps, budget).map_err(anyhow::Error::msg)?;
        let before_executable_maps = executable_snapshot_for_fd(
            &before_index,
            &executable,
            retained_executable,
            budget,
            &KernelSelfMappingProbe,
        )
        .map_err(anyhow::Error::msg)?;
        let after_executable_maps = executable_snapshot_for_fd(
            &after_index,
            &executable,
            retained_executable,
            budget,
            &KernelSelfMappingProbe,
        )
        .map_err(anyhow::Error::msg)?;
        if before_executable_maps != after_executable_maps {
            bail!("retained executable mappings changed during PT_INTERP discovery");
        }
        let Some(interpreter) = interpreter else {
            return Ok(None);
        };
        let (interpreter_file, loader_key, loader_file) =
            interpreter_file.expect("a PT_INTERP snapshot has its retained file identity");
        let (before_loader_path, before_loader_maps) = loader_snapshot_for_fd(
            &before_index,
            &loader_file,
            loader_key,
            budget,
            &KernelSelfMappingProbe,
        )
        .map_err(anyhow::Error::msg)?;
        let (loader_path, loader_maps) = loader_snapshot_for_fd(
            &after_index,
            &loader_file,
            loader_key,
            budget,
            &KernelSelfMappingProbe,
        )
        .map_err(anyhow::Error::msg)?;
        if before_loader_path != loader_path || before_loader_maps != loader_maps {
            bail!("retained loader mappings changed during PT_INTERP discovery");
        }
        Ok(Some(LoaderLocator {
            authority: LoaderAuthority {
                executable_file: before_file,
                executable_key: retained_executable,
                executable_maps: after_executable_maps,
                executable_abi,
                interpreter,
                interpreter_file,
                loader_key,
                loader_path,
                loader_maps,
            },
            maps: after_maps,
        }))
    }

    /// Prove only the admitted loader's pin ownership may change. Existing
    /// proof/table history is permitted; inputs requiring fresh admission or
    /// retirement stay on the original planner path.
    pub(super) fn loader_inputs_are_stationary(
        &self,
        view: ProcessViewId,
        loader_module: &ScannedModule,
        pinned: &PinnedObjects,
        loader: PinnedObjectId,
    ) -> bool {
        // The merge renders pre-arm watches, but watch transitions
        // re-render discovery directly without dirtying the facts
        // revision — so a proved commit could defer and leave the stored
        // history watch stale. Deny the proof while any watch exists:
        // pre-arm captures merge per commit, exactly as before deferral.
        self.capture_facts.staged.is_none()
            && self.publish.facts_revision == self.publish.published_facts_revision
            && self.prearm_watch.prearm.is_empty()
            && self.inventory.is_none()
            && self.manifests.is_empty()
            && self.manifest_ordinals.is_empty()
            && self.manifest_inputs.is_empty()
            && self.counters.manifest_fallbacks.is_empty()
            && self.selection.selection_claims.is_empty()
            && self.retire.pending_retirements.is_empty()
            && self.retire.retirement_intents.is_empty()
            && self.retire.pending_rejected_keys.is_empty()
            && self.leader_exit.pending_leader_exit_views.is_empty()
            && self.retire.ready_expected_removals.is_empty()
            && self.expected_exit.expected_target_exit_pending.is_none()
            && self.plan.active_slot_count() == self.plan.slots.len()
            && loader_module.view == view
            && loader_module.tables.is_empty()
            && loader_module.interfaces.is_empty()
            && self.modules.iter().all(|module| {
                module.object != loader
                    && !module
                        .entry_objects
                        .iter()
                        .flatten()
                        .any(|id| *id == loader)
            })
            && pinned
                .view_claims(view)
                .is_some_and(|claims| claims.pins.contains(&loader))
            && self
                .pinned
                .preserves_provider_inputs_for_loader(pinned, loader)
    }

    pub(super) fn loader_candidate(
        &mut self,
        view: ProcessViewId,
        loader_module: &ScannedModule,
        loader_pins: &PinnedObjects,
        local_loader: PinnedObjectId,
        mut skipped: Vec<Skipped>,
    ) -> Result<(LiveCandidate, Option<PinnedObjectId>)> {
        let mut candidate_pins = self.pinned.clone();
        skipped.extend(candidate_pins.absorb(loader_pins.clone()));
        let had_exact_loader = candidate_pins
            .id_for_scanned(loader_module, loader_module.key, &loader_module.path)
            .is_some_and(|candidate_loader| {
                loader_pins.exactly_matches(local_loader, &candidate_pins, candidate_loader)
            });
        // Canonicalize the candidate pins directly instead of a probe
        // clone. With no folds the canonicalizer is the identity (empty
        // remaps mutate nothing), so the stationary path below commits
        // exactly what the probe would have approved; with folds the miss
        // path re-canonicalizes idempotently, and the lost skips join the
        // derivation inputs so the same skips record in the same order.
        let stationary = if skipped.is_empty() && had_exact_loader {
            let (folds, lost) = canonicalize_scanned_overlays(&mut candidate_pins);
            let clean = folds == 0 && lost.is_empty();
            skipped.extend(lost);
            candidate_pins
                .id_for_scanned(loader_module, loader_module.key, &loader_module.path)
                .is_some_and(|loader| {
                    clean
                        && self.loader_inputs_are_stationary(
                            view,
                            loader_module,
                            &candidate_pins,
                            loader,
                        )
                })
        } else {
            false
        };
        let proof = stationary.then(|| LoaderPlanProof {
            revision: self.publish.facts_revision,
            published_plan: self.plan.clone(),
            discovery: self.discovery.clone(),
        });
        let cached_plan = stationary
            .then_some(self.publish.loader_plan_cache.as_ref())
            .flatten()
            .filter(|cache| {
                cache.revision == self.publish.published_facts_revision
                    && cache.broad_admit == self.selection.broad_admit
                    && cache.counter_hint == self.selection.counter_hint
            })
            .map(|cache| cache.plan.clone());
        let mut candidate = if let Some(plan) = cached_plan {
            LiveCandidate {
                pinned: candidate_pins,
                modules: self.modules.clone(),
                plan,
                delta: plan::AttachDelta {
                    new: Vec::new(),
                    replace: Vec::new(),
                    retire: Vec::new(),
                },
                views: self
                    .modules
                    .iter()
                    .map(|module| module.scanned.view)
                    .collect(),
                corroboration: self.counters.corroboration.clone(),
                manifest_fallbacks: Vec::new(),
                selection_claims: BTreeMap::new(),
                selection_tables: self.selection.selection_tables.clone(),
                selection_admission: None,
                manifest_selection_admissions: Vec::new(),
                // No manifest/selection admission can use rollback inventory.
                manifest_inventory_slots: BTreeMap::new(),
                // The cache hit implies stationary, and this literal
                // constructs every proof conjunct: the delta is built
                // empty, modules/corroboration/tables are clones of `Eq`
                // types (reflexive), and stationary's empty
                // manifest-fallback and selection-claim requirements match
                // the empty constructed maps. Attach the proof (always
                // `Some` here) without re-walking the structures.
                loader_plan_proof: proof,
                exec_preservations: Vec::new(),
                exec_completions: Vec::new(),
                built_by_full_rebuild: false,
                modules_unchanged: true,
            }
        } else {
            self.publish.loader_plan_cache = None;
            let raw_modules: Vec<_> = self
                .modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect();
            // The scanned view is this rebuild's fresh view; committed
            // carried views ride through it. The choke authorizes the
            // former and denies the latter (spec §3). No normalize
            // runs here: the rebuild snapshots its riding carriers
            // itself for the post-bind prune.
            let fresh = BTreeSet::from([view]);
            let mut candidate = self.live_candidate_with_events(
                candidate_pins,
                raw_modules,
                skipped,
                &BTreeSet::new(),
                &fresh,
                &BTreeSet::new(),
                None,
            )?;
            if candidate.delta.new.is_empty()
                && candidate.delta.replace.is_empty()
                && candidate.delta.retire.is_empty()
                && candidate.modules == self.modules
                && candidate.corroboration == self.counters.corroboration
                && candidate.manifest_fallbacks == self.counters.manifest_fallbacks
                && candidate.selection_claims == self.selection.selection_claims
                && candidate.selection_tables == self.selection.selection_tables
            {
                candidate.loader_plan_proof = proof;
            }
            candidate
        };
        candidate.views.insert(view);
        let loader = candidate
            .pinned
            .id_for_scanned(loader_module, loader_module.key, &loader_module.path)
            .filter(|candidate_loader| {
                loader_pins.exactly_matches(local_loader, &candidate.pinned, *candidate_loader)
            });
        let loader = if loader.is_none() && had_exact_loader {
            let restored_skips = candidate.pinned.absorb(loader_pins.clone());
            if !restored_skips.is_empty() {
                bail!("loader identity restoration produced an unexpected skip");
            }
            if candidate.pinned.rejects(loader_module.key) {
                bail!("loader identity restoration rejected its object key");
            }
            let restored = candidate
                .pinned
                .id_for_scanned(loader_module, loader_module.key, &loader_module.path)
                .filter(|candidate_loader| {
                    loader_pins.exactly_matches(local_loader, &candidate.pinned, *candidate_loader)
                });
            let Some(restored) = restored else {
                bail!("loader identity restoration could not resolve an exact pin");
            };
            if !candidate_identity_is_complete(
                &candidate.plan,
                &candidate.modules,
                &candidate.pinned,
            ) {
                bail!("loader identity restoration left an incomplete candidate");
            }
            Some(restored)
        } else {
            loader
        };
        Ok((candidate, loader))
    }

    /// Loader-assembly resolve set: the loader id plus committed provider
    /// objects in cgroup scope. A validated loader scan assembles a global
    /// candidate, so its pin purge must not drop the identity the
    /// assembled modules need to bind; pins without modules are inert, so
    /// this carries resolvability only, never coverage. Other scopes keep
    /// loader-only behavior.
    pub(super) fn loader_resolve_set(&self, loader: PinnedObjectId) -> Vec<PinnedObjectId> {
        let mut preserve = vec![loader];
        if matches!(self.scope, Scope::Cgroup { .. }) {
            for module in &self.modules {
                if module.object != loader && !preserve.contains(&module.object) {
                    preserve.push(module.object);
                }
            }
        }
        preserve
    }

    pub(super) fn lower_registered_retries(
        &self,
        session: &dyn EngineSession,
        candidate: &mut LiveCandidate,
    ) {
        let held: Vec<_> = candidate
            .delta
            .new
            .extract_if(.., |slot| session.has_slot_link(slot.index))
            .collect();
        candidate.delta.replace.extend(held);
        // A detach preflight can leave the native handles untouched while the
        // failed candidate deactivates their cookies. The planner never reuses
        // those cookies: retire their actual handles before attaching retries.
        for slot in &self.plan.slots {
            if !self.plan.is_active(slot.index)
                && session.has_slot_link(slot.index)
                && !candidate
                    .delta
                    .retire
                    .iter()
                    .chain(&candidate.delta.replace)
                    .any(|selected| selected.index == slot.index)
            {
                candidate.delta.retire.push(slot.clone());
            }
        }
    }

    /// The view's accepted static targets that survived the rescan unchanged:
    /// active, attributable to the view's reconciled modules, and absent
    /// from every delta list. Anything the ordinary delta already churns is
    /// excluded, so forcing never double-covers a target.
    pub(super) fn unchanged_exec_targets(
        view: ProcessViewId,
        candidate: &LiveCandidate,
    ) -> Vec<plan::Slot> {
        let owned: BTreeSet<PinnedObjectId> = candidate
            .modules
            .iter()
            .filter(|module| module.scanned.view == view)
            .map(|module| module.object)
            .collect();
        let covered: BTreeSet<u32> = candidate
            .delta
            .new
            .iter()
            .chain(&candidate.delta.replace)
            .chain(&candidate.delta.retire)
            .map(|slot| slot.index)
            .collect();
        candidate
            .plan
            .slots
            .iter()
            .filter(|slot| {
                candidate.plan.is_active(slot.index)
                    && !covered.contains(&slot.index)
                    && slot.module_ids.iter().any(|id| {
                        candidate
                            .plan
                            .modules
                            .iter()
                            .any(|module| module.id == *id && owned.contains(&module.object))
                    })
            })
            .cloned()
            .collect()
    }

    /// Whether candidate pins reproduce committed pins for the stability
    /// comparison: same inventory, identities, sources, overlay flag and
    /// rejection sets. The rebuild filters and walks by exactly these.
    pub(super) fn pins_match_for_stability(
        candidate: &PinnedObjects,
        committed: &PinnedObjects,
    ) -> bool {
        candidate.pinned().count() == committed.pinned().count()
            && candidate.has_overlay_uncertainty() == committed.has_overlay_uncertainty()
            && candidate.newly_rejected_keys(committed).is_empty()
            && committed.newly_rejected_keys(candidate).is_empty()
            && candidate.pinned().all(|pin| {
                candidate.exactly_matches(pin.id, committed, pin.id)
                    && candidate.sources(pin.id) == committed.sources(pin.id)
            })
    }

    /// Deferral pin identity: every committed pin must be present and
    /// identical (identity plus sources) in the candidate. Candidate
    /// extras are ignored: the loader derivation retains pins the
    /// committed store never holds (its loader pin), and extras are
    /// merge-invisible — the merge folds only plan-referenced pins,
    /// every one of which the last merge read from the committed
    /// store, and the plan itself is compared identical separately.
    /// Store-level flags stay whole-store: an extra that flips
    /// overlay uncertainty or rejects a key still publishes.
    pub(super) fn pins_match_for_deferral(
        candidate: &PinnedObjects,
        committed: &PinnedObjects,
    ) -> bool {
        candidate.has_overlay_uncertainty() == committed.has_overlay_uncertainty()
            && candidate.newly_rejected_keys(committed).is_empty()
            && committed.newly_rejected_keys(candidate).is_empty()
            && committed.pinned().all(|pin| {
                candidate.exactly_matches(pin.id, committed, pin.id)
                    && candidate.sources(pin.id) == committed.sources(pin.id)
            })
    }

    /// Deferral module-table flag identity: `ScannedTable::eq` deliberately
    /// ignores `live_return`/`manifest_supported` (admission-union
    /// semantics), but the merge reads them, so leg 2 compares them
    /// separately. Stability needs no such conjunct: flags only grow by
    /// union over the same raw modules, which is already a rebuild
    /// fixpoint, and stability gates the rebuild, never the merge.
    pub(super) fn table_flags_match_for_deferral(
        candidate: &[ReconciledModule],
        committed: &[ReconciledModule],
    ) -> bool {
        candidate.len() == committed.len()
            && candidate.iter().zip(committed.iter()).all(|(left, right)| {
                left.scanned.tables.len() == right.scanned.tables.len()
                    && left
                        .scanned
                        .tables
                        .iter()
                        .zip(right.scanned.tables.iter())
                        .all(|(left, right)| {
                            left.live_return == right.live_return
                                && left.manifest_supported == right.manifest_supported
                        })
            })
    }

    #[allow(clippy::too_many_arguments)]
    /// Test-only kill-hook workhorse: SIGKILL `pid` and reap it (bounded
    /// wait), modelling a member exit at an exact seam. The caller takes
    /// the one-shot field; the test's `Child` handle tolerates the taken
    /// wait status.
    #[cfg(test)]
    pub(super) fn reap_pid_for_test_hook(pid: u32) {
        // SAFETY: pid names the test's own fixture child, alive until
        // this kill; the reap below owns its wait status.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let mut status = 0;
        for _ in 0..500 {
            // SAFETY: pid is the killed fixture child; WNOHANG never
            // blocks and the status slot is a valid output.
            let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
            if waited == pid as libc::pid_t {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    /// Records the capture's scope start (the `run` path overrides the
    /// discover-entry instant with its pre-spawn instant).
    pub(crate) fn set_scope_start_ns(&mut self, scope_start_ns: Option<u64>) {
        self.prearm_watch.prearm.set_scope_start_ns(scope_start_ns);
    }

    /// Current link facts for one watch's declared set: a key counts as
    /// linked only through an active plan slot with a live session link.
    pub(super) fn declared_links(
        &self,
        id: PinnedObjectId,
        session: &impl EngineSession,
    ) -> Vec<crate::prearm_module::DeclaredLink> {
        self.prearm_watch
            .prearm
            .get(id)
            .map(|watch| {
                watch
                    .declared()
                    .iter()
                    .map(|key| {
                        let index = self.plan.slot_index_for_key(*key);
                        let active = index.is_some_and(|index| self.plan.is_active(index));
                        let linked =
                            active && index.is_some_and(|index| session.has_slot_link(index));
                        let stamped_at = if active {
                            index.and_then(|index| session.slot_attached_at(index))
                        } else {
                            None
                        };
                        crate::prearm_module::DeclaredLink {
                            key: *key,
                            linked,
                            stamped_at,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
impl Engine {
    pub(crate) fn arm_outcomes(&self) -> &[ArmOutcomeRecord] {
        &self.arm_outcomes
    }

    /// Maps a decided arm outcome to its trace kind. Exhaustive: a new
    /// outcome variant fails compilation here until it is classified.
    pub(super) fn arm_outcome_kind(outcome: &LoaderArmOutcome) -> ArmOutcomeKind {
        match outcome {
            LoaderArmOutcome::Changed(_) => ArmOutcomeKind::Changed,
            LoaderArmOutcome::Deferred { site, .. } => ArmOutcomeKind::Deferred { site: *site },
            LoaderArmOutcome::NotArmable => ArmOutcomeKind::NotArmable,
            LoaderArmOutcome::OrdinaryFailure(_) => ArmOutcomeKind::OrdinaryFailure,
            LoaderArmOutcome::GenerationLost { .. } => ArmOutcomeKind::GenerationLost,
            LoaderArmOutcome::Invariant(_) => ArmOutcomeKind::Invariant,
        }
    }

    /// Loader records that passed the real producer-counter gate, i.e. the
    /// number of records the Engine actually dispatched.
    pub(crate) fn dispatched_loader_records(&self) -> u64 {
        self.loader.loader_records_accepted
    }

    pub(crate) fn loader_context_state_for_test(
        &self,
        context: LoaderContextId,
    ) -> Option<&'static str> {
        self.loader_registry.context(context).map(|_| {
            if self.loader_registry.is_tombstoned(context) {
                "tombstoned"
            } else {
                "live"
            }
        })
    }
}

/// Shared floor for synthetic test PIDs: above the 64-bit PID_MAX_LIMIT
/// (4,194,304), so no real process ID can ever collide with the fake
/// range no matter where the host PID allocator sits.
#[cfg(test)]
pub(crate) const FAKE_PID_FLOOR: u32 = 5_000_000;

#[cfg(test)]
pub(super) fn exact_executable_mapping<'a>(
    maps: &MapIndex<'a>,
    identity: ObjectKey,
) -> Option<(&'a MapEntry, PathBuf)> {
    maps.entries()
        .iter()
        .filter(|mapping| mapping.permissions[2] == b'x' && ObjectKey::of(mapping) == identity)
        .find_map(|mapping| usable_path(maps, mapping).map(|path| (mapping, path)))
}

#[cfg(test)]
pub(super) const ELF_HEADER_BYTES: usize = 64;

#[cfg(test)]
pub(super) const ELF_PROGRAM_HEADER_BYTES: usize = 56;

pub(super) struct LoaderState {
    /// Views with at least one loader hit held by a pause stop, and views
    /// where a loader hit, export return, deferred scan or static attach
    /// happened while the child ran. A bound loader context is
    /// pause-protected only in the first set and not in the second.
    pub(super) paused_loader_views: BTreeSet<ProcessViewId>,
    pub(super) unpaused_loader_views: BTreeSet<ProcessViewId>,
    pub(super) loader_records_accepted: u64,
    /// Loader hits whose records resolved benignly (accepted, scan
    /// complete, no new provider, no suspicious close) or under pause
    /// proof. At most one per accepted record scan, so never above
    /// `counter_snapshot.loader_hits` by construction; the checker
    /// refuses the report when it is.
    pub(super) loader_benign_hits: u64,
    /// Loader scans and loader rejects settled at a proven process
    /// exit (a subset of `discovery_truncated`). K0's
    /// truncation-growth rule subtracts this from the total, so a
    /// short child that exits before its provider load is processed
    /// leaves no voiding growth. In cgroup and system scopes a scope
    /// departure settles here too, but K0 refuses those scopes by
    /// name, so no consumer reads it there.
    pub(super) exit_ended_truncations: u64,
    /// The exit-only total above, split by route for the K0 debug
    /// line: [deferred-scan ends (fallback, RT_ADD settle, retirement
    /// sweep), loader rejects (missing-mapping, no-retained-view),
    /// zero-state ends]. The buckets always sum to the total.
    pub(super) exit_ended_by_route: [u64; 3],
    /// Deferred loader memory scans: the hook timestamp plus the deferring
    /// announcement (RT_ADD or RT_DELETE), so the resolving scan can tell
    /// a close completing from an open completing.
    pub(super) pending_loader_scans: BTreeMap<PendingLoaderScanKey, (u64, u32)>,
    /// One noncausal catch-up owed by each newly armed live PID context.
    /// Context retirement bounds and prunes this independently of RT_ADD work.
    pub(super) pending_loader_arm_scans: BTreeSet<PendingLoaderScanKey>,
    /// Loader-arm attempts driven by inventory (`arm_loader_or_partial`
    /// calls) — the hook half of the same oracle.
    pub(super) loader_arms: u64,
    /// Startup T3: initial loader arming (plus the first exports attach,
    /// backlog drain and capture-facts publication) is still owed past
    /// session return. Set only by a non-owned start;
    /// `complete_initial_arming` clears it first, so a second completion
    /// is a no-op, and owned starts never set it (barrier semantics).
    pub(super) initial_arming_pending: bool,
    #[cfg(test)]
    pub(super) loader_memory_scan_attempts: usize,
    /// Test-only one-shot: the next `Memory` loader scan fails without
    /// touching the target. Production reaches a failing resolving scan
    /// only through a live exit race (a dead child fails earlier at maps
    /// validation), so the zero-state negative twin forces the failure
    /// and drives the real branch, predicate and settlement past it.
    #[cfg(test)]
    pub(super) fail_next_loader_memory_scan: bool,
    #[cfg(test)]
    pub(super) loader_arm_scan_after_scan: Option<fn(&mut Engine)>,
    /// Test-only: teardown-deferral budget remaining observed by the last
    /// loader-arm `after_scan` probe, so the batch-entry reset twin pins
    /// what the loader phase saw without a real teardown wait.
    #[cfg(test)]
    pub(super) loader_arm_scan_teardown_remaining_for_test: Option<std::time::Duration>,
    /// Test-only one-shot: observe the teardown budget a record-path
    /// loader scan saw. The arm probe above fires only on the catch-up
    /// path; backlog and finish passes dispatch loader records, so
    /// their entry twins need their own observation point.
    #[cfg(test)]
    pub(super) loader_record_scan_after_scan: Option<fn(&mut Engine)>,
    /// Test-only one-shot: SIGKILL this pid and reap it immediately
    /// before the next validated loader scan runs, modelling a member
    /// that exits after its record validated but before its scan runs.
    /// Consumed on use. Drives view-to-scan race coverage deterministically.
    #[cfg(test)]
    pub(super) kill_pid_before_loader_scan_for_test: Option<u32>,
    /// Test-only: replace the next validated scan's counters with these
    /// (models partial evidence collected before a hard mid-scan failure).
    /// Consumed on use; pairs with `fail_loader_scan_result_for_test`.
    #[cfg(test)]
    pub(super) inject_loader_scan_counters_for_test: Option<DiscoveryCounters>,
    /// Test-only: fail the next validated scan's result after it ran
    /// (models a hard mid-scan failure with partial evidence already
    /// collected). Consumed on use.
    #[cfg(test)]
    pub(super) fail_loader_scan_result_for_test: bool,
    /// Replaces the injected scan-result failure's text when set.
    #[cfg(test)]
    pub(super) fail_loader_scan_result_reason_for_test: Option<&'static str>,
    /// Test-only one-shot: SIGKILL this pid and reap it immediately
    /// before the next loader re-pin runs (after revalidation), modelling
    /// a member that exits between the revalidation check and the re-pin.
    /// Consumed on use. Drives re-pin race coverage deterministically.
    #[cfg(test)]
    pub(super) kill_pid_between_revalidate_and_repin_for_test: Option<u32>,
    /// Test-only: teardown-deferral budget remaining observed by the last
    /// record-path `after_scan` probe.
    #[cfg(test)]
    pub(super) loader_record_scan_teardown_remaining_for_test: Option<std::time::Duration>,
    /// Test-only one-shot: force the next record-path loader scan to
    /// report incomplete, pinning the `found_complete` plumbing from
    /// the record-path scan to the loader-timing classifier.
    #[cfg(test)]
    pub(super) loader_force_record_scan_incomplete: bool,
    /// Test-only one-shot: the next loader-arm catch-up authority
    /// re-proof fails, driving the `Err` skip-recording branch past it.
    #[cfg(test)]
    pub(super) fail_next_loader_arm_authority: bool,
    /// Replaces the injected authority failure's text when set (fail-closed
    /// coverage for resource/internal authority errors).
    #[cfg(test)]
    pub(super) fail_next_loader_arm_authority_reason_for_test: Option<&'static str>,
    /// Test-only: fail the authority pin-revalidation check with an fstat
    /// error instead of reading pins (covers the validation-error arm).
    #[cfg(test)]
    pub(super) fail_authority_pins_for_test: bool,
    /// Test-only: fail the authority interpreter-snapshot read instead of
    /// stating the held file (covers the validation-error arm).
    #[cfg(test)]
    pub(super) fail_authority_snapshot_for_test: bool,
    /// Test-only: one-shot side effect at authority re-proof entry
    /// (production observations still run after it). Drives mid-proof
    /// state flips a live fixture cannot schedule deterministically,
    /// e.g. spending the frame inside the re-proof window.
    #[cfg(test)]
    pub(super) authority_entered_for_test: Option<AuthorityEnteredEffect>,
    /// Scripted pin-probe answers, consumed in order by the next matching
    /// probe. Test-only: live pins re-observe the kernel on every call, so
    /// a race between two reads (exit proof, then observation failure)
    /// cannot be produced deterministically with live pins.
    #[cfg(test)]
    pub(super) pin_probe_script: RefCell<VecDeque<PinProbeAnswer>>,
    /// Fails the next loader locate with the `ENOENT` an exiting group's
    /// executable or mappings return.
    #[cfg(test)]
    pub(super) fail_next_loader_locate_for_test: bool,
    /// Replaces the injected locate failure's text when set.
    #[cfg(test)]
    pub(super) fail_next_loader_locate_reason_for_test: Option<&'static str>,
    #[cfg(test)]
    pub(super) inject_loader_pin_skip_for_test: Option<Skipped>,
    #[cfg(test)]
    pub(super) lose_generation_after_arm_for_test: bool,
}
