//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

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
            hits: self.counter_snapshot.loader_hits,
            benign_hits: self.loader_benign_hits,
            state_read_failures: self.counter_snapshot.loader_state_read_failures,
            ..render::LoaderDiscovery::default()
        };
        for ((view, _, _), class) in &self.loader_contexts {
            // Pause-protected: every loader hit of this view was held by a
            // pause stop, nothing it published was scanned or attached while
            // the child ran, and every cycle confirmed. That needs no loader
            // timing catalog: the child was stopped at each hit and at each
            // table publication until its probes were attached.
            let protected = class.bound
                && self.paused_loader_views.contains(view)
                && !self.unpaused_loader_views.contains(view);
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

    #[track_caller]
    pub(super) fn reject_loader_record(&mut self, reason: &str) -> bool {
        self.loader_registry.reject_hit();
        self.mark_live_loss("live loader discovery", reason);
        false
    }

    /// An exit-caused loader reject (R-1): the registry's
    /// `context_failures` grows (one summand of the truncation total)
    /// and the exit-only count grows in the same step, so exit-only
    /// stays a subset of the total. The live loss is kept: a reject
    /// costs its causal timing proof even when an exit explains it.
    #[track_caller]
    pub(super) fn reject_loader_record_exit_ended(&mut self, reason: &str) -> bool {
        self.loader_registry.reject_hit();
        self.exit_ended_truncations = self.exit_ended_truncations.saturating_add(1);
        self.exit_ended_by_route[1] = self.exit_ended_by_route[1].saturating_add(1);
        self.mark_live_loss("live loader discovery", reason);
        false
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
            && self.facts_revision == self.published_facts_revision
            && self.prearm.is_empty()
            && self.inventory.is_none()
            && self.manifests.is_empty()
            && self.manifest_ordinals.is_empty()
            && self.manifest_inputs.is_empty()
            && self.counters.manifest_fallbacks.is_empty()
            && self.selection_claims.is_empty()
            && self.pending_retirements.is_empty()
            && self.retirement_intents.is_empty()
            && self.pending_rejected_keys.is_empty()
            && self.pending_leader_exit_views.is_empty()
            && self.ready_expected_removals.is_empty()
            && self.expected_target_exit_pending.is_none()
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
            revision: self.facts_revision,
            published_plan: self.plan.clone(),
            discovery: self.discovery.clone(),
        });
        let cached_plan = stationary
            .then_some(self.loader_plan_cache.as_ref())
            .flatten()
            .filter(|cache| {
                cache.revision == self.published_facts_revision
                    && cache.broad_admit == self.broad_admit
                    && cache.counter_hint == self.counter_hint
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
                selection_tables: self.selection_tables.clone(),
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
            self.loader_plan_cache = None;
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
                && candidate.selection_claims == self.selection_claims
                && candidate.selection_tables == self.selection_tables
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

    pub(super) fn process_loader_record(
        &mut self,
        queued: QueuedDiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        deferred_mismatches: &mut Vec<ProcessViewId>,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        let QueuedDiscoveryRecord {
            record,
            terminal_owner,
            terminal_exports,
        } = queued;
        let record = &record;
        // A loader record that may map is a witness that the process may
        // have mapped another provider file (the exit-rescan account).
        if loader_record_may_map(record) {
            self.budget
                .exit_rescans_mut()
                .note_loader_witness((record.pid_tgid >> 32) as u32, record.hook_ts_ns);
        }
        if self.loader_records_accepted >= self.counter_snapshot.loader_hits {
            self.mark_live_loss(
                "live loader discovery",
                "a loader record had no producer-counter authority",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderMissingCounterAuthority,
            ));
        };
        self.loader_records_accepted = self.loader_records_accepted.saturating_add(1);
        if record.status_flags & DISCOVERY_STATUS_LOADER_CONTEXT_INVALID != 0 {
            self.reject_loader_record(
                "the kernel rejected a loader context before userspace resolution",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderInvalidContext,
            ));
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let Some(position) = self.views.iter().position(|view| view.pid() == pid) else {
            self.request_refresh_consumed_for_record(
                pid,
                crate::attach::monotonic_ns(),
                record.hook_ts_ns,
            );
            // A late record bound to a recorded proven-ended original by
            // pid and hook time counts exit-only; anything else stays a
            // real loss. Never pid alone (reuse).
            if self.late_loader_record_ended(pid, record.hook_ts_ns) {
                self.reject_loader_record_exit_ended(
                    "a loader hit had no retained process generation",
                );
            } else {
                self.reject_loader_record("a loader hit had no retained process generation");
            }
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderNoRetainedView,
            ));
        };
        let context_id = LoaderContextId::from_case_id(record.case_id);
        let Some(context) = self.loader_registry.context(context_id) else {
            self.reject_loader_record("a loader hit named a retired or unknown context");
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderUnknownContext,
            ));
        };
        let loader = context.spec.loader;
        let view_id = self.views[position].id();
        // Dispatch-time scan preparation (maps read/index/charge): failures
        // propagate typed to the batch record arm (`dispatch_one_queued_record`),
        // which owns the per-record settle (fail + generation check + counted
        // gap) exactly as before; only the channel is typed now.
        let maps = Self::read_maps(&self.views[position], &mut self.budget).map_err(|error| {
            classify_loader_step_error(
                LoaderStep::Scan,
                LoaderHelper::TargetRead,
                format!("{error:#}"),
            )
        })?;
        let index = index_maps_or_refuse(&maps, &mut self.budget).map_err(|error| {
            classify_loader_step_error(
                LoaderStep::Scan,
                LoaderHelper::TargetParse,
                error.to_string(),
            )
        })?;
        if let Err(reason) = self.budget.spend(1) {
            return Err(classify_loader_step_error(
                LoaderStep::Scan,
                LoaderHelper::BudgetCharge,
                reason.to_string(),
            ));
        }
        let Some(mapping) = index.containing(record.table_ptr) else {
            // The same exec transition the identity check below already
            // excuses, one step earlier: replacing the whole image usually
            // leaves the hit's address resolving to *nothing*, not to a moved
            // mapping. The queued `ExecRefresh` rescans this view whole and
            // re-arms it, so the rejection costs the capture no observation —
            // only its causal timing proof — so, exactly as in the identity
            // branch below, it is counted by nothing either.
            // The exec-transition proof scans the snapshot linearly: charge that
            // pass like every other live map iteration. A refused charge leaves
            // the sticky stop for the budget's consumers, exactly as at the
            // drain sink — it never changes this record's rejection.
            self.budget.charge(maps.len() as u64);
            if self.exec_replaced_the_armed_image(&context.spec, view_id, pid, &maps, pending_views)
            {
                self.invalidate_causal_timing();
            } else if self.exit_proven(view_id) {
                // The hook's process provably ended: the unmapped address
                // is exit fallout, counted exit-only with the live loss
                // kept.
                self.reject_loader_record_exit_ended(
                    "a loader hook address no longer resolved to a mapping",
                );
            } else {
                self.reject_loader_record("a loader hook address no longer resolved to a mapping");
            }
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderMissingMapping,
            ));
        };
        if context.spec.view != view_id
            || context
                .spec
                .mapping
                .as_ref()
                .is_some_and(|expected| expected != mapping)
        {
            // A same-object remap can only be explained by an actual matching
            // EXEC in this dispatched record vector. The hit stays rejected,
            // but its loss decision waits until that vector is complete.
            let same_object_remapped = context.spec.view == view_id
                && context
                    .spec
                    .mapping
                    .as_ref()
                    .is_some_and(|expected| same_object_remapped(expected, mapping));
            if same_object_remapped {
                self.invalidate_causal_timing();
                deferred_mismatches.push(view_id);
            } else {
                self.reject_loader_record(
                    "a loader hit failed generation, mapping, identity, or hook-IP validation",
                );
            }
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderMismatchedMapping,
            ));
        }
        // Loader-scoped: this record validates its own loader identity;
        // an unrelated pinned object changing elsewhere does not reject it.
        if !self.pinned.check_object_unchanged(loader).unwrap_or(false)
            || self
                .pinned
                .summary(loader)
                .is_none_or(|summary| summary.key != ObjectKey::of(mapping))
        {
            self.reject_loader_record(
                "a loader hit failed generation, mapping, identity, or hook-IP validation",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderPinnedIdentityMismatch,
            ));
        }
        let validation = validate_loader_record_context(
            &mut self.loader_registry,
            terminal_owner,
            record,
            self.views[position].id(),
            loader,
            mapping,
        );
        if validation.is_err() {
            self.mark_live_loss(
                "live loader discovery",
                "a loader hit failed generation, mapping, identity, or hook-IP validation",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderValidationFailure,
            ));
        }

        let key = PendingLoaderScanKey {
            view: view_id,
            context: context_id,
        };
        // Actual validated loader work owns the scan now, including the
        // RT_ADD path's existing deferred memory scan. No duplicate catch-up.
        self.pending_loader_arm_scans.remove(&key);
        if matches!(record.announced_count, 1 | 2) {
            self.defer_loader_memory_scan(key, record.hook_ts_ns, record.announced_count);
            let result = self.process_validated_loader_scan(
                position,
                context_id,
                Some(record.hook_ts_ns),
                None,
                terminal_owner,
                &terminal_exports,
                LoaderScanMode::MetadataOnly,
                session,
                additions_allowed,
                pending_views,
                Some(LoaderHitClass::Announced(record.announced_count)),
            );
            match result {
                Ok(DiscoveryRecordOutcome::LoaderScanDeferred) => {
                    // The key was already deferred above: nothing to re-park
                    // (a re-insert would add it twice), just the counted gap.
                    if let Some(reason) = self.budget.stopped_now() {
                        self.settle_pending_loader_scan(
                            key,
                            &format!(
                                "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                            ),
                            false,
                        );
                    }
                    self.file_handles_wait_gap();
                    Ok(DiscoveryRecordOutcome::LoaderScanDeferred)
                }
                Ok(outcome) => {
                    if let Some(reason) = self.budget.stopped_now() {
                        self.settle_pending_loader_scan(
                            key,
                            &format!(
                                "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                            ),
                            false,
                        );
                    }
                    Ok(outcome)
                }
                Err(per_process @ LoaderStepError::PerProcess(_)) => {
                    // The deferred key settles here (exit-only on proven
                    // exit, loss otherwise); the record itself propagates
                    // typed to the batch record arm, which owns the
                    // per-record settle exactly as before.
                    let ended = self.exit_proven(view_id);
                    self.settle_pending_loader_scan(
                        key,
                        "a deferred loader memory scan failed during export-hook preparation",
                        ended,
                    );
                    Err(per_process)
                }
                Err(fatal @ LoaderStepError::Fatal(_)) => Err(fatal),
            }
        } else {
            let resolving = self.pending_loader_scans.remove(&key);
            let resolving_pending = resolving.is_some();
            let resolving_kind = resolving.map(|(_, announced)| announced);
            let result = self.process_validated_loader_scan(
                position,
                context_id,
                Some(record.hook_ts_ns),
                None,
                terminal_owner,
                &terminal_exports,
                LoaderScanMode::Memory,
                session,
                additions_allowed,
                pending_views,
                Some(LoaderHitClass::Consistent {
                    resolving: resolving_kind,
                }),
            );
            match result {
                Ok(DiscoveryRecordOutcome::LoaderScanDeferred) => {
                    if resolving_pending && let Some(reason) = self.budget.stopped_now() {
                        self.record_pending_loader_scan_loss(&format!(
                            "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                        ));
                    }
                    // Re-park only this context: the resolving stamps when
                    // the scan took some, else the record itself for the
                    // next pass. Either way the work is preserved exactly
                    // once, with its counted gap.
                    match resolving {
                        Some(stamps) => {
                            self.pending_loader_scans.insert(key, stamps);
                        }
                        None => {
                            self.prepend_pending_records(vec![QueuedDiscoveryRecord {
                                record: *record,
                                terminal_owner,
                                terminal_exports,
                            }]);
                        }
                    }
                    self.file_handles_wait_gap();
                    Ok(DiscoveryRecordOutcome::LoaderScanDeferred)
                }
                Ok(outcome) => {
                    if resolving_pending && let Some(reason) = self.budget.stopped_now() {
                        self.record_pending_loader_scan_loss(&format!(
                            "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                        ));
                    }
                    Ok(outcome)
                }
                Err(per_process @ LoaderStepError::PerProcess(_)) => {
                    if resolving_pending {
                        // A zero-state scan that failed after its process
                        // provably ended counts exit-only, but the
                        // RT_CONSISTENT code may have run, so the live loss
                        // is kept. Anything else is a counted loss gap.
                        if self.exit_proven(view_id) {
                            self.record_pending_loader_scan_end_with_live_loss(
                                "a zero-state opportunity did not complete its deferred loader memory scan",
                            );
                        } else {
                            self.record_pending_loader_scan_loss(
                                "a zero-state opportunity did not complete its deferred loader memory scan",
                            );
                        }
                    }
                    // The record itself propagates typed to the batch record
                    // arm (fail + generation check + counted gap).
                    Err(per_process)
                }
                Err(fatal @ LoaderStepError::Fatal(_)) => Err(fatal),
            }
        }
    }

    /// True only when `/proc/PID/exe` provably has no target — `read_link`
    /// fails with `NotFound` (kernel thread, zombie, already-exited). A
    /// target, or any other error (permissions etc.), falls through to the
    /// normal locator path, which reports today's failure unchanged.
    /// Maps-emptiness is never consulted: transient-empty maps must never
    /// classify a live process.
    pub(super) fn loader_exe_is_gone(pid: u32) -> bool {
        matches!(
            std::fs::read_link(format!("/proc/{pid}/exe")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }

    /// Protects the retained view owning a loader context. Reports whether
    /// the ownership narrowed to a retained view at all.
    pub(super) fn protect_loader_owner(
        &self,
        context: LoaderContextId,
        pids: &mut BTreeSet<u32>,
    ) -> bool {
        self.loader_registry
            .context(context)
            .and_then(|context| {
                self.views
                    .iter()
                    .find(|view| view.id() == context.spec.view)
            })
            .is_some_and(|view| {
                pids.insert(view.pid());
                true
            })
    }

    pub(super) fn settle_deferred_loader_mismatches(
        &mut self,
        deferred_mismatches: Vec<ProcessViewId>,
        exec_refresh_views: &BTreeSet<ProcessViewId>,
    ) {
        for view in deferred_mismatches {
            self.settle_deferred_loader_mismatch(view, exec_refresh_views);
        }
    }

    pub(super) fn settle_deferred_loader_mismatch(
        &mut self,
        view: ProcessViewId,
        exec_refresh_views: &BTreeSet<ProcessViewId>,
    ) {
        if !exec_refresh_views.contains(&view) {
            self.reject_loader_record(
                "a loader hit failed generation, mapping, identity, or hook-IP validation",
            );
        }
    }

    /// Records the capture's scope start (the `run` path overrides the
    /// discover-entry instant with its pre-spawn instant).
    pub(crate) fn set_scope_start_ns(&mut self, scope_start_ns: Option<u64>) {
        self.prearm.set_scope_start_ns(scope_start_ns);
    }

    /// Current link facts for one watch's declared set: a key counts as
    /// linked only through an active plan slot with a live session link.
    pub(super) fn declared_links(
        &self,
        id: PinnedObjectId,
        session: &impl EngineSession,
    ) -> Vec<crate::prearm_module::DeclaredLink> {
        self.prearm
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
            LoaderArmOutcome::Deferred { .. } => ArmOutcomeKind::Deferred,
            LoaderArmOutcome::NotArmable => ArmOutcomeKind::NotArmable,
            LoaderArmOutcome::OrdinaryFailure(_) => ArmOutcomeKind::OrdinaryFailure,
            LoaderArmOutcome::GenerationLost { .. } => ArmOutcomeKind::GenerationLost,
            LoaderArmOutcome::Invariant(_) => ArmOutcomeKind::Invariant,
        }
    }

    /// Loader records that passed the real producer-counter gate, i.e. the
    /// number of records the Engine actually dispatched.
    pub(crate) fn dispatched_loader_records(&self) -> u64 {
        self.loader_records_accepted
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

/// Task 1.6 experiment: recognized fixed-family pool layout.
///
/// Recognition is name + geometry + per-table decode validation, in that
/// order: an object exporting `p11scope_fixed` whose 53,760 bytes hold 64
/// contiguous 840-byte `{3,2}` tables (the owned fixture's contract in
/// `tests/fixtures/multi-wrapper/provider.c`). Every table validates through
/// the same bracketed exact-table reader as 1.5 heap publication (maps-A
/// membership, one bounded mem read, same-decoder decode, maps-B stability,
/// generation check); a table that fails any of those is refused loudly,
/// never attached. The symbol lookup intentionally accepts BSS: the pool is
/// filled by the provider constructor at load, so file bytes never carry it.
///
/// What broad does NOT do: unknown-layout builds (no symbol, e.g. the
/// stripped fixture) stay publication-driven; the sweep's file-backed tables
/// are never re-read (a pool table the sweep already decoded is skipped as
/// covered after an entry-equality check); names stay unauthorized (pool
/// tables are unlinked heuristic evidence — the 1.3 mislabel guard is
/// untouched). Costs charge through the shared budget like any other read.
pub(super) const BROAD_POOL_SYMBOL: &str = "p11scope_fixed";

pub(super) const BROAD_POOL_TABLES: usize = 64;

pub(super) const BROAD_POOL_TABLE_BYTES: usize = 840;

pub(super) const BROAD_POOL_BYTES: usize = BROAD_POOL_TABLES * BROAD_POOL_TABLE_BYTES;

pub(super) const BROAD_POOL_VERSION: (u8, u8) = (3, 2);

pub(super) fn broad_fixed_pool_pass(
    view: &ProcessView,
    modules: &mut [ScannedModule],
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
) {
    if !view.still_the_same() {
        return;
    }
    let maps = match Engine::read_maps(view, budget) {
        Ok(maps) => maps,
        Err(_) => {
            broad_note(
                counters,
                "broad fixed-family",
                "the process maps could not be re-read; no fixed-family tables were added",
            );
            return;
        }
    };
    let index = match index_maps_or_refuse(&maps, budget) {
        Ok(index) => index,
        Err(_) => {
            broad_note(
                counters,
                "broad fixed-family",
                "the process maps snapshot was refused; no fixed-family tables were added",
            );
            return;
        }
    };
    for module in modules.iter_mut() {
        broad_fixed_pool_module(view, module, &index, budget, counters);
    }
}

pub(super) fn broad_note(counters: &mut DiscoveryCounters, subject: &str, reason: &str) {
    let skipped = Skipped {
        subject: subject.to_string(),
        reason: reason.to_string(),
    };
    counters.noise.note_skip(&skipped.subject, &skipped.reason);
    attribution::note(&skipped);
    counters.object_skips.push(skipped);
}

pub(super) fn broad_fixed_pool_module(
    view: &ProcessView,
    module: &mut ScannedModule,
    index: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
) {
    let Some(abi) = module.decoder_abi else {
        return;
    };
    let layout = target_layout(abi);
    let relative = match module.path.strip_prefix('/') {
        Some(relative) => relative,
        None => return,
    };
    let rooted = Path::new("/").join(relative);
    let (file, key) = match open_view_rooted_object_cached(
        view,
        &rooted,
        &mut crate::process::MountTableCache::default(),
        budget,
    ) {
        Ok(opened) => opened,
        Err(_) => return,
    };
    if key != module.key {
        broad_note(
            counters,
            &module.path,
            "broad fixed-family: the object file identity changed under the scan; \
             no fixed-family tables were added",
        );
        return;
    }
    let snapshot = match read_elf_snapshot(&file, budget) {
        Ok(snapshot) => snapshot,
        Err(_) => return,
    };
    let pool_vaddr =
        match snapshot.defined_symbol_virtual_address(BROAD_POOL_SYMBOL, BROAD_POOL_BYTES) {
            Ok(Some(vaddr)) => vaddr,
            // Not a recognized fixed-family build: silence is correct — selected
            // admission already covered whatever the sweep decoded.
            Ok(None) => return,
            Err(reason) => {
                broad_note(
                    counters,
                    &module.path,
                    &format!("broad fixed-family: {reason}"),
                );
                return;
            }
        };
    let bias = match index
        .entries()
        .iter()
        .find(|entry| entry.device == module.key.device && entry.inode == module.key.inode)
        .and_then(|entry| entry.start.checked_sub(entry.file_offset))
    {
        Some(bias) => bias,
        None => {
            broad_note(
                counters,
                &module.path,
                "broad fixed-family: no mapping of the object remains; \
                 no fixed-family tables were added",
            );
            return;
        }
    };
    let Some(pool) = bias.checked_add(pool_vaddr) else {
        broad_note(
            counters,
            &module.path,
            "broad fixed-family: the pool address overflows; \
             no fixed-family tables were added",
        );
        return;
    };
    let owned = index.containing(pool).is_some_and(|mapping| {
        mapping.device == module.key.device && mapping.inode == module.key.inode
    });
    if !owned {
        broad_note(
            counters,
            &module.path,
            "broad fixed-family: the pool address is not mapped by the object; \
             no fixed-family tables were added",
        );
        return;
    }
    // Table 0 establishes the stride: without it, stepping is blind.
    let mut tallies = BroadTallies::default();
    let mut refused = 0usize;
    let mut first_reason = None;
    let stride = match broad_pool_table(view, module, index, budget, pool, layout, &mut tallies) {
        Ok(stride) => stride,
        Err(reason) => {
            broad_note(
                counters,
                &module.path,
                &format!(
                    "broad fixed-family: pool table 0 refused ({reason}); the pool layout \
                 is unverified, so no fixed-family tables were added"
                ),
            );
            return;
        }
    };
    if stride != BROAD_POOL_TABLE_BYTES {
        broad_note(
            counters,
            &module.path,
            &format!(
                "broad fixed-family: pool table 0 decoded {stride} bytes, not the \
             {BROAD_POOL_TABLE_BYTES}-byte recipe; no fixed-family tables were added"
            ),
        );
        // Table 0 may already have been added above; drop it — a pool whose
        // stride is unverified contributes nothing. The probe decoded
        // something the sweep did not verify, so the sweep's finished
        // verdict must not survive either.
        module.tables_scan_finished = false;
        module.tables.retain(|table| table.address != pool);
        return;
    }
    let mut refused_ordinals = Vec::new();
    for ordinal in 1..BROAD_POOL_TABLES {
        let offset = (ordinal as u64).saturating_mul(stride as u64);
        let Some(address) = pool.checked_add(offset) else {
            refused += 1;
            refused_ordinals.push(ordinal);
            if first_reason.is_none() {
                first_reason = Some("the pool address overflows".to_string());
            }
            continue;
        };
        if let Err(reason) =
            broad_pool_table(view, module, index, budget, address, layout, &mut tallies)
        {
            refused += 1;
            refused_ordinals.push(ordinal);
            if first_reason.is_none() {
                first_reason = Some(reason);
            }
        }
    }
    let first_reason = first_reason.unwrap_or_else(|| "unknown".to_string());
    if crate::cli::text_is_verbose() {
        eprintln!(
            "p11scope: discovery: broad fixed-family: {}: {} table(s) added, {} \
             already covered, {refused} refused at {refused_ordinals:?} \
             (first reason: {first_reason})",
            module.path, tallies.added, tallies.covered,
        );
    }
    if refused > 0 {
        counters.notes.push(format!(
            "broad fixed-family: {} refused {refused} pool table(s) at {refused_ordinals:?}; \
             first reason: {first_reason}",
            module.path,
        ));
    }
    // Pool augmentation breaks the sweep's finished-ness: added tables mean
    // the sweep alone did not see the whole surface, and refused pool tables
    // mean the union is incomplete. Covered-only pools (added and refused
    // both zero) keep the sweep's verdict.
    if tallies.added > 0 || refused > 0 {
        module.tables_scan_finished = false;
    }
}

#[derive(Default)]
pub(super) struct BroadTallies {
    pub(super) covered: usize,
    pub(super) added: usize,
}

/// Validates one pool table through the shared bracketed reader and appends
/// it unless the sweep already decoded the same bytes. Returns the decoded
/// table size (the pool stride) on success.
pub(super) fn broad_pool_table(
    view: &ProcessView,
    module: &mut ScannedModule,
    index: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    address: u64,
    layout: LinuxLayout,
    tallies: &mut BroadTallies,
) -> std::result::Result<usize, String> {
    let (_, mut table, bytes) = Engine::read_exact_table_bracketed(
        view, address, layout, index, budget, true,
    )
    .map_err(|refusal| match refusal {
        ExactReadRefusal::Budget => "a decode budget ceiling stopped the validation".to_string(),
        ExactReadRefusal::Unstable => {
            "the mappings moved or the generation changed during validation".to_string()
        }
        ExactReadRefusal::Unreadable => {
            "the pool address was unreadable when validated".to_string()
        }
        ExactReadRefusal::Undecodable => {
            "the pool bytes did not decode as a function table".to_string()
        }
    })?;
    if table.version != BROAD_POOL_VERSION {
        return Err(format!(
            "pool table version is {:?}, not the {:?} recipe",
            table.version, BROAD_POOL_VERSION
        ));
    }
    table.file_offset = match index.resolve(address) {
        Resolved::File {
            file_offset, inode, ..
        } if inode != 0 => Some(file_offset),
        _ => None,
    };
    // Pool tables carry no publication evidence: unlinked, no live return,
    // no manifest support — heuristic evidence with unauthorized names.
    table.live_return = false;
    table.manifest_supported = false;
    if let Some(offset) = table.file_offset
        && let Some(known) = module
            .tables
            .iter()
            .find(|known| known.file_offset == Some(offset) && known.version == table.version)
    {
        if known.entries == table.entries {
            tallies.covered += 1;
            return Ok(bytes.len());
        }
        // Same version-word location, different entries: memory is the
        // live truth, so the pool instance admits alongside — loudly.
        eprintln!(
            "p11scope: discovery: broad fixed-family: {}: pool table at file offset \
                 {offset:#x} diverges from the swept instance; admitting the live bytes",
            module.path,
        );
    }
    module.tables.push(table);
    tallies.added += 1;
    Ok(bytes.len())
}

pub(super) fn usable_path(maps: &MapIndex<'_>, mapping: &MapEntry) -> Option<PathBuf> {
    match maps.resolve(mapping.start) {
        Resolved::File {
            path: MappedPath::Usable(path),
            inode,
            ..
        } if inode != 0 => Some(path),
        _ => None,
    }
}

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

pub(super) const MAX_PROGRAM_HEADER_TABLE_BYTES: usize = 64 * 1024;

pub(super) const MAX_INTERPRETER_BYTES: usize = 4096;

pub(super) fn read_exact_at(
    file: &std::fs::File,
    bytes: &mut [u8],
    offset: u64,
) -> std::result::Result<(), String> {
    let mut done = 0usize;
    while done < bytes.len() {
        let at = offset
            .checked_add(done as u64)
            .ok_or_else(|| "bounded ELF read offset overflowed".to_string())?;
        let read = file
            .read_at(&mut bytes[done..], at)
            .map_err(|error| format!("bounded ELF pread failed: {error}"))?;
        if read == 0 {
            return Err("bounded ELF pread ended before the requested bytes".into());
        }
        done += read;
    }
    Ok(())
}

pub(super) fn little_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("a four-byte ELF field"))
}

pub(super) fn little_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("an eight-byte ELF field"))
}

pub(super) fn read_bounded_interpreter(
    file: &std::fs::File,
    size: u64,
) -> std::result::Result<(Option<PathBuf>, ElfAbi), String> {
    let mut ident = [0u8; 16];
    read_exact_at(file, &mut ident, 0)?;
    let (abi, header_bytes, program_bytes) = match ident[4] {
        1 => (ElfAbi::Ilp32, 52, 32),
        2 => (ElfAbi::Lp64, 64, 56),
        _ => return Err("retained executable has an unsupported ELF class".into()),
    };
    let mut header = vec![0u8; header_bytes];
    read_exact_at(file, &mut header, 0)?;
    let machine = little_u16(&header[18..20]);
    let machine_ok = match (abi, machine) {
        (ElfAbi::Ilp32, 3) => true,
        (ElfAbi::Lp64, 62) => true,
        // EXPERIMENTAL aarch64: EM_AARCH64 is LP64. The x86-64 build keeps
        // refusing it so its behaviour is unchanged.
        #[cfg(target_arch = "aarch64")]
        (ElfAbi::Lp64, 183) => true,
        _ => false,
    };
    if &header[..4] != b"\x7fELF"
        || header[5] != 1
        || header[6] != 1
        || !matches!(little_u16(&header[16..18]), 2 | 3)
        || !machine_ok
        || little_u32(&header[20..24]) != 1
    {
        return Err(if cfg!(target_arch = "aarch64") {
            "retained executable is not a supported conventional x86-64/AArch64 ELF".into()
        } else {
            "retained executable is not a supported conventional x86 ELF".into()
        });
    }
    let (table_offset, ehsize_at, phentsize_at, phnum_at) = match abi {
        ElfAbi::Lp64 => (little_u64(&header[32..40]), 52, 54, 56),
        ElfAbi::Ilp32 => (u64::from(little_u32(&header[28..32])), 40, 42, 44),
    };
    if little_u16(&header[ehsize_at..ehsize_at + 2]) as usize != header_bytes
        || little_u16(&header[phentsize_at..phentsize_at + 2]) as usize != program_bytes
    {
        return Err("retained executable has a noncanonical program-header layout".into());
    }
    let count = little_u16(&header[phnum_at..phnum_at + 2]);
    if count == 0 || count == 0xffff {
        return Err("retained executable has no bounded ordinary program-header table".into());
    }
    let table_len = usize::from(count)
        .checked_mul(program_bytes)
        .filter(|length| *length <= MAX_PROGRAM_HEADER_TABLE_BYTES)
        .ok_or_else(|| "retained executable program-header table is too large".to_string())?;
    table_offset
        .checked_add(table_len as u64)
        .filter(|end| *end <= size)
        .ok_or_else(|| "retained executable program-header table is out of bounds".to_string())?;
    let mut table = vec![0u8; table_len];
    read_exact_at(file, &mut table, table_offset)?;

    let mut interpreter = None;
    for program in table.chunks_exact(program_bytes) {
        if little_u32(&program[..4]) != 3 {
            continue;
        }
        if interpreter.is_some() {
            return Err("retained executable has more than one PT_INTERP".into());
        }
        let (offset, length) = match abi {
            ElfAbi::Lp64 => (
                little_u64(&program[8..16]),
                little_u64(&program[32..40])
                    .try_into()
                    .map_err(|_| "PT_INTERP length does not fit usize".to_string())?,
            ),
            ElfAbi::Ilp32 => (
                u64::from(little_u32(&program[4..8])),
                little_u32(&program[16..20]) as usize,
            ),
        };
        if !(2..=MAX_INTERPRETER_BYTES).contains(&length) {
            return Err("PT_INTERP length is outside the bounded range".into());
        }
        offset
            .checked_add(length as u64)
            .filter(|end| *end <= size)
            .ok_or_else(|| "PT_INTERP range is out of bounds".to_string())?;
        let mut bytes = vec![0u8; length];
        read_exact_at(file, &mut bytes, offset)?;
        let Some(path) = bytes.strip_suffix(&[0]) else {
            return Err("PT_INTERP is not terminated by one trailing NUL".into());
        };
        if path.is_empty() || path.contains(&0) || path[0] != b'/' {
            return Err("PT_INTERP is not one nonempty absolute path".into());
        }
        interpreter = Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)));
    }
    Ok((interpreter, abi))
}

/// One dynamic loader file's arming facts: reused from an earlier completed
/// arm when the opened file still has the same `st_dev` and pin, otherwise
/// read from the file under the capture budget exactly as before. Returns the
/// key alongside freshly read facts whose pin held across the read, so the
/// caller can retain them once its arm commits; a reuse returns `None`.
pub(super) fn loader_elf_facts(
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<(LoaderElfFacts, Option<LoaderFactsKey>), String> {
    let key = LoaderFactsKey {
        device: file
            .metadata()
            .map_err(|error| format!("metadata failed: {error}"))?
            .dev(),
        pin: pin_of(file)?,
    };
    // Nothing is read for this hit, but the file may have changed since the
    // key was taken; only the still-unchanged file may reuse the facts.
    if let Some(facts) = budget
        .loader_elf_facts_for(&key)
        .filter(|_| pin_of(file).is_ok_and(|after| after == key.pin))
    {
        return Ok((facts, None));
    }
    let snapshot = read_elf_snapshot(file, budget)?;
    let facts = LoaderElfFacts {
        abi: snapshot.abi(),
        hook: snapshot
            .defined_symbol("_dl_debug_state")
            .map(|hook| hook.filter(|hook| snapshot.is_executable_offset(hook.file_offset))),
        state_address: loader_state_address(&snapshot),
    };
    let stable = pin_of(file).is_ok_and(|after| after == key.pin);
    Ok((facts, stable.then_some(key)))
}

pub(super) const NO_EXECUTABLE_MAPPING_REASON: &str =
    "retained executable has no usable executable mapping";

pub(super) const NO_LOADER_MAPPING_REASON: &str =
    "PT_INTERP has no usable executable loader mapping";

pub(super) fn executable_map_snapshot(
    maps: &MapIndex<'_>,
    identity: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<Vec<(MapEntry, PathBuf)>, String> {
    let mut mappings = Vec::new();
    for mapping in maps.entries() {
        budget.spend(1)?;
        if mapping.permissions[2] != b'x' || ObjectKey::of(mapping) != identity {
            continue;
        }
        budget.spend(1)?;
        if let Some(path) = usable_path(maps, mapping) {
            mappings.push((mapping.clone(), path));
        }
    }
    if mappings.is_empty() {
        return Err(NO_EXECUTABLE_MAPPING_REASON.into());
    }
    Ok(mappings)
}

pub(super) fn loader_map_snapshot(
    maps: &MapIndex<'_>,
    identity: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<(PathBuf, Vec<MapEntry>), String> {
    let mut by_path: BTreeMap<PathBuf, Vec<MapEntry>> = BTreeMap::new();
    for mapping in maps.entries() {
        budget.spend(1)?;
        if mapping.permissions[2] != b'x' || ObjectKey::of(mapping) != identity {
            continue;
        }
        budget.spend(1)?;
        if let Some(path) = usable_path(maps, mapping) {
            by_path.entry(path).or_default().push(mapping.clone());
        }
    }
    let mut by_path = by_path.into_iter();
    let Some(loader) = by_path.next() else {
        return Err(NO_LOADER_MAPPING_REASON.into());
    };
    if by_path.next().is_some() {
        return Err("PT_INTERP mapping identity has more than one usable path".into());
    }
    Ok(loader)
}

/// The executable snapshot for one retained fd: on pre-6.8 kernels an
/// overlayfs fd's own key finds no mapping (maps prints the backing device),
/// so retry once on the key the kernel renders for this exact fd. Any other
/// error — budget, ambiguity — keeps today's outcome unchanged.
pub(super) fn executable_snapshot_for_fd(
    maps: &MapIndex<'_>,
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> std::result::Result<Vec<(MapEntry, PathBuf)>, String> {
    match executable_map_snapshot(maps, fd_key, budget) {
        Err(error) if error == NO_EXECUTABLE_MAPPING_REASON => {
            match self_mapped_fallback_key(file, fd_key, budget, probe) {
                Some(probed) => executable_map_snapshot(maps, probed, budget),
                None => Err(error),
            }
        }
        outcome => outcome,
    }
}

/// The loader snapshot for one retained fd: the same overlay fallback as
/// [`executable_snapshot_for_fd`].
pub(super) fn loader_snapshot_for_fd(
    maps: &MapIndex<'_>,
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> std::result::Result<(PathBuf, Vec<MapEntry>), String> {
    match loader_map_snapshot(maps, fd_key, budget) {
        Err(error) if error == NO_LOADER_MAPPING_REASON => {
            match self_mapped_fallback_key(file, fd_key, budget, probe) {
                Some(probed) => loader_map_snapshot(maps, probed, budget),
                None => Err(error),
            }
        }
        outcome => outcome,
    }
}
