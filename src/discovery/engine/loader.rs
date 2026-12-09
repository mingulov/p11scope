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

    /// 7.10b: arm extensive mode from `--track-short-lived` before
    /// the session starts (run flow only; inventory never calls this,
    /// so its surface is unchanged). Arming splits by scope: the gap
    /// consumer on generation-admitting scopes, the PID target-exec
    /// consumer on exact-PID scope (profile `--pid`) or for the owned
    /// direct child (`run`, via `owned`). A counter policy arms
    /// neither consumer, even if asked. Arming snapshots the pinned
    /// watched providers; the kernel bit publishes with the session.
    pub(crate) fn arm_extensive(
        &mut self,
        track_short_lived: bool,
        policy: CapturePolicy,
        owned: Option<u32>,
    ) {
        self.extensive_owned = owned;
        let detailed = track_short_lived && policy.allows_track_short_lived();
        // An owned run never arms the gap consumer, even under the
        // run-tree cgroup scope; it arms the PID consumer for its
        // direct child instead.
        let gap = detailed && self.admits_generations() && owned.is_none();
        let pid = detailed && (matches!(self.scope, Scope::Pid(_)) || owned.is_some());
        self.extensive.set_enabled(gap || pid);
        self.extensive.set_pid_target(pid);
        // 7.10b: aggregate policy stamps no EXEC ticket, so the gap
        // stash seeds ticketless there. Detailed keeps the ticket
        // rule; PID scope never seeds the gap stash.
        self.extensive
            .set_seed_without_ticket(gap && matches!(policy, CapturePolicy::AggregateOnly));
        // 6.14 Option A: the exit-mapping split arms with the gap
        // consumer only, and only where instance hooks can attach;
        // under metrics the key stays absent instead of reading an
        // all-`unknown` split. `gap_exit_mappings` reads `None`
        // unless armed.
        self.exit_map
            .set_enabled(gap && policy.wants_instance_hooks());
        if gap || pid {
            self.extensive.snapshot_watched(&self.pinned);
        }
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

    /// Mints one exec rearm for an exec-refreshed view: the refresh request
    /// still names this exact matched owner at the tick's checked serial,
    /// original custody is live, and the rescan re-accepted the same static
    /// targets. System/Cgroup file links survive caller exec, so their token
    /// carries no forced slots. Anything else mints nothing: a renewed serial
    /// or a lost generation stays owned by a later attempt, and changed PID
    /// targets stay owned by the ordinary delta.
    pub(super) fn prepare_exec_rearm(
        &self,
        session: &mut dyn EngineSession,
        view: ProcessViewId,
        serial: u64,
        candidate: &LiveCandidate,
    ) -> Option<PreparedExecRearm> {
        let Some(retained) = self.views.iter().find(|old| old.id() == view) else {
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoOwner,
                    [None; 4],
                );
            });
            return None;
        };
        if !retained.still_the_same() {
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoOwner,
                    [None; 4],
                );
            });
            return None;
        }
        let Some(request) = self.refresh_queue.get(&retained.pid()) else {
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoOwner,
                    [None; 4],
                );
            });
            return None;
        };
        if request.owner != Some(view) || request.serial != serial {
            crate::attach::reexec_diagnostic::observe!(session, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::SerialChanged,
                    [None; 4],
                );
            });
            return None;
        }
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            let renewed = diag.serial(Some(serial));
            diag.note(
                DiagnosticPhase::Request,
                if renewed {
                    DiagnosticOutcome::Renewed
                } else {
                    DiagnosticOutcome::Queued
                },
                [
                    Some(self.refresh_queue.len() as u64),
                    Some(self.exec_rearm_views.len() as u64),
                    None,
                    None,
                ],
            );
        });
        let slots = if matches!(self.scope, Scope::Pid(_)) {
            let slots = Self::unchanged_exec_targets(view, candidate);
            if slots.is_empty() {
                crate::attach::reexec_diagnostic::observe!(session, |diag| {
                    diag.note(
                        DiagnosticPhase::Rearm,
                        DiagnosticOutcome::NoTargets,
                        [Some(0), None, None, None],
                    );
                });
                return None;
            }
            slots
        } else {
            Vec::new()
        };
        let ordinary: Vec<_> = candidate
            .delta
            .retire
            .iter()
            .chain(&candidate.delta.replace)
            .cloned()
            .collect();
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            if request.exec_binding.is_none() {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoBinding,
                    [Some(slots.len() as u64), None, None, None],
                );
            }
        });
        let preservation = request.exec_binding.as_ref().and_then(|binding| {
            session.prepare_preservation(
                binding,
                retained,
                serial,
                &slots,
                &ordinary,
                &candidate.pinned,
            )
        });
        let completed = if preservation.is_none() {
            request.exec_binding.as_ref().and_then(|binding| {
                session.prepare_completed_rearm(
                    binding,
                    retained,
                    serial,
                    &slots,
                    &ordinary,
                    &candidate.pinned,
                )
            })
        } else {
            None
        };
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::Rearm,
                if preservation.is_some() {
                    DiagnosticOutcome::Preserved
                } else if completed.is_some() {
                    DiagnosticOutcome::Accepted
                } else {
                    DiagnosticOutcome::Forced
                },
                [
                    Some(slots.len() as u64),
                    Some(ordinary.len() as u64),
                    Some(u64::from(request.exec_binding.is_some())),
                    None,
                ],
            );
        });
        Some(PreparedExecRearm {
            view,
            serial,
            slots,
            preservation,
            completed,
        })
    }

    /// Lowers one minted rearm into the existing replacement transaction: the
    /// unchanged accepted PID targets detach and reattach at their same
    /// object/offset/slot through `detach_slots`/`replace_targets`. The
    /// request binding is rechecked first: a renewal since minting owns the
    /// retry, and this attempt retires without touching the delta. A global
    /// token leaves the ordinary delta intact and only settles after apply.
    pub(super) fn consume_exec_rearm(
        &self,
        candidate: &mut LiveCandidate,
        prepared: PreparedExecRearm,
    ) -> bool {
        let current = self
            .views
            .iter()
            .find(|view| view.id() == prepared.view)
            .and_then(|view| self.refresh_queue.get(&view.pid()));
        let renewed = current.is_none_or(|request| {
            request.owner != Some(prepared.view) || request.serial != prepared.serial
        });
        if renewed {
            return false;
        }
        if let Some(receipt) = prepared.preservation {
            candidate.exec_preservations.push(PreparedPreservation {
                view: prepared.view,
                serial: prepared.serial,
                receipt,
            });
        } else if let Some(receipt) = prepared.completed {
            candidate.exec_completions.push(PreparedCompletedRearm {
                view: prepared.view,
                serial: prepared.serial,
                receipt,
            });
        } else {
            candidate.delta.replace.extend(prepared.slots);
        }
        true
    }

    /// Forces PID exec-refreshed views whose rescan re-accepted the same static
    /// targets through the existing detach/replace transaction. Global scope
    /// markers settle with their context refresh without forced slots. Only
    /// views carrying a matched-EXEC marker, a matched owner at the tick's checked
    /// serial, and live original custody mint a rearm, and only their own
    /// unchanged active targets are lowered — unrelated views' links are
    /// never touched. Lowering reports the consumed views but clears nothing:
    /// the caller clears them only after the apply mutates (a completed
    /// rearm, or an ordinary delta that already churned every attributable
    /// target). A tick that aborts after lowering — stale views, a refused
    /// preflight, a refused apply — keeps every marker, so the retry the
    /// retained request owns re-forces the same unchanged links instead of
    /// completing with them silently dead.
    pub(super) fn lower_exec_rearms(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: &mut LiveCandidate,
        refreshed: &BTreeSet<ProcessViewId>,
        serviced: &BTreeMap<u32, u64>,
    ) -> Vec<(ProcessViewId, u64)> {
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::Candidate,
                DiagnosticOutcome::Ok,
                [
                    Some(candidate.delta.new.len() as u64),
                    Some(candidate.delta.replace.len() as u64),
                    Some(candidate.delta.retire.len() as u64),
                    Some(candidate.exec_preservations.len() as u64),
                ],
            );
            let old: Vec<_> = self
                .plan
                .slots
                .iter()
                .take(136)
                .filter(|slot| self.plan.is_active(slot.index))
                .collect();
            let current: Vec<_> = candidate
                .plan
                .slots
                .iter()
                .take(136)
                .filter(|slot| candidate.plan.is_active(slot.index))
                .collect();
            let mut same_id = 0u64;
            let mut same_file = 0u64;
            let mut unknown = 0u64;
            for before in &old {
                same_id += u64::from(current.iter().any(|after| {
                    before.object == after.object && before.file_offset == after.file_offset
                }));
                if let Some(identity) = self.plan.target_object_of(before) {
                    same_file += u64::from(current.iter().any(|after| {
                        before.file_offset == after.file_offset
                            && candidate.plan.target_object_of(after).as_ref() == Some(&identity)
                    }));
                } else {
                    unknown += 1;
                }
            }
            diag.note(
                DiagnosticPhase::Identity,
                if self.plan.slots.len() > 136 || candidate.plan.slots.len() > 136 {
                    DiagnosticOutcome::Incomplete
                } else {
                    DiagnosticOutcome::Ok
                },
                [
                    Some(same_id),
                    Some(same_file),
                    Some(unknown),
                    Some(old.len() as u64),
                ],
            );
        });
        let marked: Vec<ProcessViewId> = refreshed
            .iter()
            .copied()
            .filter(|view| self.exec_rearm_views.contains_key(view))
            .collect();
        let mut lowered = Vec::new();
        for view in marked {
            let serial = self
                .views
                .iter()
                .find(|old| old.id() == view)
                .map(ProcessView::pid)
                .and_then(|pid| serviced.get(&pid).copied());
            let Some(serial) = serial else {
                continue;
            };
            if let Some(prepared) = self.prepare_exec_rearm(session, view, serial, candidate)
                && self.consume_exec_rearm(candidate, prepared)
            {
                lowered.push((view, serial));
                continue;
            }
            let current = self
                .views
                .iter()
                .find(|old| old.id() == view)
                .and_then(|old| self.refresh_queue.get(&old.pid()));
            if current
                .is_some_and(|request| request.owner == Some(view) && request.serial == serial)
                && self.exec_rearm_views.get(&view) == Some(&Some(serial))
                && Self::exec_rearm_moot(view, candidate)
            {
                crate::attach::reexec_diagnostic::observe!(session, |diag| {
                    diag.note(
                        DiagnosticPhase::Rearm,
                        DiagnosticOutcome::Moot,
                        [Some(0), None, None, None],
                    );
                });
                lowered.push((view, serial));
            }
        }
        lowered
    }

    pub(super) fn settle_exec_rearms(
        &mut self,
        serviced: impl IntoIterator<Item = (ProcessViewId, u64)>,
    ) {
        for (view, serial) in serviced {
            if self.exec_rearm_views.get(&view) == Some(&Some(serial)) {
                self.exec_rearm_views.remove(&view);
            }
        }
    }

    /// Completed-pair acknowledgement is positive publication authority.
    /// Existing destructive/conservative recovery retains its settlement rule.
    pub(super) fn settle_applied_exec_rearms(
        &mut self,
        serviced: impl IntoIterator<Item = (ProcessViewId, u64)>,
        completed: &BTreeSet<(ProcessViewId, u64)>,
        outcome: &ApplyOutcome,
    ) {
        if !outcome.retains_intent() {
            self.settle_exec_rearms(
                serviced
                    .into_iter()
                    .filter(|key| outcome.accepted() || !completed.contains(key)),
            );
        }
    }

    /// Whether an exec marker's work is already done: none of the view's
    /// attributable targets is both active and absent from the delta, so the
    /// ordinary transaction retired, replaced, or never owned every one.
    pub(super) fn exec_rearm_moot(view: ProcessViewId, candidate: &LiveCandidate) -> bool {
        Self::unchanged_exec_targets(view, candidate).is_empty()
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
    /// Loader catch-up service (fix2): per-process step failures degrade
    /// to the counted catch-up gap; only observer-wide/internal failures
    /// return typed `Err(ObserverFatal)` (no `?` on the loader transaction:
    /// `LoaderStepError` has no `From` impl, so bypassing the match below
    /// fails to compile).
    pub(super) fn service_loader_arm_scans(
        &mut self,
        due: BTreeSet<PendingLoaderScanKey>,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        records_pending: bool,
    ) -> Result<DiscoveryRecordOutcome, ObserverFatal> {
        let mut changed = false;
        let mut complete = true;
        for key in due {
            if !self.pending_loader_arm_scans.contains(&key) {
                continue;
            }
            if !*additions_allowed
                || self.cancellation_requested()
                || session.mutation_stopped()
                || self.frame_work_exhausted()
                || self.budget.stopped_now().is_some()
                || records_pending
                || self.discovery_backlog_pending(session.staged_discovery_len())
                || self.pressure_service_active
                || self.pressure_rotation_pending
                || self.pressure_episode.is_some()
                || self.pressure_protection.block_all
                || !self.pressure_protection.pids.is_empty()
                || self.terminal_journal.is_some()
                || self.terminal_batch.is_some()
                || !pending_views.is_empty()
                || !self.pending_retirements.is_empty()
            {
                complete = false;
                break;
            }
            let position = self.views.iter().position(|view| view.id() == key.view);
            let Some(position) = position else {
                // The view retired: the retirement path owns the evidence.
                self.pending_loader_arm_scans.remove(&key);
                continue;
            };
            let pid = self.views[position].pid();
            if self.refresh_queue.contains_key(&pid) {
                // Superseded: the owed refresh rescans this view whole.
                self.pending_loader_arm_scans.remove(&key);
                continue;
            }
            if !self.views[position].still_the_same() {
                // A provable exit is the ordinary end of a process and stays
                // silent; an unreadable live view is loss with a named gap.
                if !self.exit_proven(key.view) {
                    self.mark_partial(
                        "post-arm provider discovery",
                        "the one-shot loader-arm catch-up scan was skipped: the retained view was unreadable",
                    );
                }
                self.pending_loader_arm_scans.remove(&key);
                continue;
            }
            // The proof settles before any deferral check: a failed proof is
            // decided here (never dropped by a later break), and a fatal
            // proof ends the capture even when the frame is spent.
            let authority = match self.loader_arm_scan_authority(position, key) {
                AuthorityOutcome::Proven(authority) => authority,
                // Named mismatch (absent, tombstoned, changed, unproven
                // binding): nothing to scan, silent as before; the proof
                // rides on diagnostics for triage.
                AuthorityOutcome::Mismatch(proof) => {
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: loader catch-up authority mismatch ({proof:?}); scan skipped"
                        );
                    }
                    self.pending_loader_arm_scans.remove(&key);
                    continue;
                }
                // Re-proof failed (notably a transient interpreter open that
                // exhausted its bounded retries): exit proof wins (silent
                // ordinary end); otherwise per-process failures file the
                // named gap and only observer-wide failures end the
                // capture.
                AuthorityOutcome::Failed(LoaderStepError::PerProcess(gap)) => {
                    if self.exit_proven(key.view) {
                        if crate::run::capture_diagnostics_on() {
                            eprintln!(
                                "p11scope: loader catch-up authority failed after proven exit; scan skipped"
                            );
                        }
                        self.pending_loader_arm_scans.remove(&key);
                        continue;
                    }
                    self.mark_partial(
                        "post-arm provider discovery",
                        &format!(
                            "the one-shot loader-arm catch-up scan was skipped during authority re-proof: {}",
                            gap.detail()
                        ),
                    );
                    self.pending_loader_arm_scans.remove(&key);
                    continue;
                }
                AuthorityOutcome::Failed(LoaderStepError::Fatal(fatal)) => {
                    return Err(fatal);
                }
            };
            // No memory scan started: keep the exact key when preparation
            // alone spent this opportunity, without renewing its budget.
            if self.frame_work_exhausted()
                || self.budget.stopped_now().is_some()
                || self.cancellation_requested()
                || session.mutation_stopped()
            {
                complete = false;
                break;
            }
            self.pending_loader_arm_scans.remove(&key);
            self.unpaused_loader_views.insert(key.view);
            let outcome = match self.process_validated_loader_scan(
                position,
                key.context,
                None,
                Some(authority),
                None,
                &[],
                LoaderScanMode::Memory,
                session,
                additions_allowed,
                pending_views,
                None,
            ) {
                Ok(outcome) => outcome,
                Err(LoaderStepError::PerProcess(gap)) => {
                    // Post-scan step failure (pin/apply; scan failures are
                    // absorbed inside with the same gap): exit proof wins
                    // (silent ordinary end); otherwise the counted catch-up
                    // gap, never fatal. The site rides on diagnostics.
                    if self.exit_proven(key.view) {
                        if crate::run::capture_diagnostics_on() {
                            eprintln!(
                                "p11scope: loader catch-up {:?}/{:?} failed after proven exit (silent): {}",
                                gap.step(),
                                gap.helper(),
                                gap.detail()
                            );
                        }
                        continue;
                    }
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: loader catch-up {:?}/{:?} failed (counted gap): {}",
                            gap.step(),
                            gap.helper(),
                            gap.detail()
                        );
                    }
                    self.mark_partial(
                        "live loader discovery",
                        "the one-shot loader-arm catch-up scan did not complete",
                    );
                    complete = false;
                    continue;
                }
                Err(LoaderStepError::Fatal(fatal)) => {
                    return Err(fatal);
                }
            };
            if matches!(outcome, DiscoveryRecordOutcome::LoaderScanDeferred) {
                // The table is full for every remaining key too: re-park
                // this context, file one gap and end the service.
                self.pending_loader_arm_scans.insert(key);
                self.file_handles_wait_gap();
                complete = false;
                break;
            }
            changed |= outcome.changed();
            complete &= outcome.required_complete();
        }
        Ok(DiscoveryRecordOutcome::applied(changed, complete))
    }

    /// A catch-up is a scheduling hint, so re-prove the actual armed loader
    /// against the current original process, held file and exact mapping.
    pub(super) fn loader_arm_scan_authority(
        &mut self,
        position: usize,
        key: PendingLoaderScanKey,
    ) -> AuthorityOutcome<LoaderAuthority> {
        // Entry side effect for tests that must flip engine state
        // during the proof itself (e.g. spend the frame inside the
        // re-proof window). Production observations run after it,
        // never instead of it.
        #[cfg(test)]
        if let Some(effect) = self.authority_entered_for_test.take() {
            effect(self);
        }
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_loader_arm_authority) {
            let reason = self
                .fail_next_loader_arm_authority_reason_for_test
                .take()
                .unwrap_or("test-forced loader arm authority failure");
            return AuthorityOutcome::Failed(classify_loader_step_error(
                LoaderStep::Pin,
                LoaderHelper::PinRevalidate,
                reason.to_string(),
            ));
        }
        let Some(context) = self.loader_registry.context(key.context) else {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::NoContext);
        };
        if context.spec.view != key.view || self.views[position].id() != key.view {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::ViewChanged);
        }
        if !context.was_attached {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::NotAttached);
        }
        if self.loader_registry.is_tombstoned(key.context) {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::Tombstoned);
        }
        // Tri-state generation: a proven change mismatches (the binding
        // moved on); an UNPROVEN generation fails per-process (a poll or
        // /proc read error is not evidence the loader moved).
        let sameness = self.views[position].generation_sameness();
        match sameness {
            GenerationProof::Current => {}
            GenerationProof::Changed => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::GenerationChanged);
            }
            GenerationProof::Unknown => {
                return AuthorityOutcome::Failed(classify_loader_step_error(
                    LoaderStep::Pin,
                    LoaderHelper::PinRevalidate,
                    format!(
                        "generation proof unavailable for pid {} during authority re-proof",
                        self.views[position].pid()
                    ),
                ));
            }
        }
        let spec = context.spec.clone();
        // A loader pin the set no longer holds fails per-process: pins
        // legitimately prune and retire between arm and proof, so absence
        // proves no mismatch and names no observer bug.
        let (Some(pin_key), Some(loader_file)) = (
            self.pinned.summary(spec.loader).map(|loader| loader.key),
            self.pinned.file_for(spec.loader),
        ) else {
            return AuthorityOutcome::Failed(classify_loader_step_error(
                LoaderStep::Pin,
                LoaderHelper::PinRevalidate,
                format!(
                    "loader object {:?} is not pinned during authority re-proof",
                    spec.loader
                ),
            ));
        };
        // Loader-scoped pin check (this process's loader only): a provider
        // rewrite in a sibling process must not cancel this process's
        // catch-up. Latching is per-entry, so the scope change keeps it.
        #[cfg(test)]
        let pins_unchanged = if std::mem::take(&mut self.fail_authority_pins_for_test) {
            Err("injected fstat failure on held pin".to_string())
        } else {
            self.pinned.check_object_unchanged(spec.loader)
        };
        #[cfg(not(test))]
        let pins_unchanged = self.pinned.check_object_unchanged(spec.loader);
        match pins_unchanged {
            Ok(true) => {}
            Ok(false) => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::PinsChanged);
            }
            Err(error) => {
                // Single-threaded: the entry existed above, so only an
                // fstat failure on the HELD descriptor explains this (the
                // descriptor is open, so the target cannot fail it).
                // Explicit operational observer-fatal, never a mismatch.
                return AuthorityOutcome::Failed(LoaderStepError::Fatal(ObserverFatal::new(
                    "loader_arm_scan_authority",
                    anyhow!("fstat failed on held pin: {error}"),
                )));
            }
        }
        let Some(mapping) = spec.mapping.as_ref() else {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::NoMapping);
        };
        let locator = match Self::loader_locator(&self.views[position], &mut self.budget) {
            Ok(Some(locator)) => locator,
            Ok(None) => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::NoInterpreter);
            }
            Err(error) => {
                return AuthorityOutcome::Failed(classify_loader_step_error(
                    LoaderStep::Pin,
                    LoaderHelper::PinRevalidate,
                    format!("{error:#}"),
                ));
            }
        };
        if pin_key != ObjectKey::of(mapping) {
            return AuthorityOutcome::Mismatch(AuthorityMismatch::PinMismatch);
        }
        // Equal keys accept without consulting the probe (no budget
        // spent): the retained pin still names the current loader. A
        // split accepts only when the kernel renders this exact held fd
        // at the pin key; an inconclusive probe (failed reads or spent
        // budget) fails per-process — it proves no mismatch.
        if pin_key != locator.authority.loader_key {
            match resolve_probe_split(
                pin_key,
                self_mapped_fallback_detailed(
                    loader_file,
                    locator.authority.loader_key,
                    &mut self.budget,
                    &KernelSelfMappingProbe,
                ),
            ) {
                ProbeSplit::Match => {}
                ProbeSplit::Mismatch => {
                    return AuthorityOutcome::Mismatch(AuthorityMismatch::PinMismatch);
                }
                ProbeSplit::Unknown => {
                    return AuthorityOutcome::Failed(classify_loader_step_error(
                        LoaderStep::Pin,
                        LoaderHelper::PinRevalidate,
                        format!(
                            "self-mapping probe inconclusive for loader object {:?} during authority re-proof",
                            spec.loader
                        ),
                    ));
                }
            }
        }
        #[cfg(test)]
        let snapshot = if std::mem::take(&mut self.fail_authority_snapshot_for_test) {
            Err("injected snapshot read failure on held file".to_string())
        } else {
            FileSnapshot::read(loader_file)
        };
        #[cfg(not(test))]
        let snapshot = FileSnapshot::read(loader_file);
        match snapshot {
            Ok(snapshot) if snapshot == locator.authority.interpreter_file => {}
            Ok(_) => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::SnapshotMismatch);
            }
            Err(error) => {
                // Same held-descriptor rule as the pin check above: only
                // observer-side failure explains it. Explicit operational
                // observer-fatal, never a mismatch.
                return AuthorityOutcome::Failed(LoaderStepError::Fatal(ObserverFatal::new(
                    "loader_arm_scan_authority",
                    anyhow!("snapshot read failed on held file: {error}"),
                )));
            }
        }
        match unique_mapping_for_offset(&locator.authority.loader_maps, spec.hook.file_offset) {
            Ok(current) if current == *mapping => {}
            _ => {
                return AuthorityOutcome::Mismatch(AuthorityMismatch::MappingAmbiguous);
            }
        }
        AuthorityOutcome::Proven(locator.authority)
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

    /// Loader transaction choke (fix2): every fallible step routes through
    /// [`classify_loader_step_error`]. Per-process failures return
    /// `Err(LoaderStepError::PerProcess)` for the caller to file as that
    /// path's counted gap; only observer-wide/internal failures return
    /// `Err(LoaderStepError::Fatal)`. There is deliberately no `?` in this
    /// body (pinned by `loader_transaction_has_no_bare_propagate`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn process_validated_loader_scan(
        &mut self,
        position: usize,
        context_id: LoaderContextId,
        hook_ts_ns: Option<u64>,
        catchup_authority: Option<LoaderAuthority>,
        terminal_owner: Option<LoaderContextId>,
        terminal_exports: &[DynamicExportIdentity],
        mode: LoaderScanMode,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        classify: Option<LoaderHitClass>,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        #[cfg(test)]
        if mode == LoaderScanMode::Memory {
            self.loader_memory_scan_attempts = self.loader_memory_scan_attempts.saturating_add(1);
            if std::mem::take(&mut self.fail_next_loader_memory_scan) {
                return Err(classify_loader_step_error(
                    LoaderStep::Scan,
                    LoaderHelper::ScanChannel,
                    "test-forced loader memory scan failure".to_string(),
                ));
            }
        }
        #[cfg(test)]
        if let Some(pid) = self.kill_pid_before_loader_scan_for_test.take() {
            Self::reap_pid_for_test_hook(pid);
        }
        let broad_admit = self.broad_admit;
        let record_path = catchup_authority.is_none();
        let cancel = self.cancel_flag.as_deref();
        // The scan takes this mark on entry (see the initial scan above).
        let held_pid = self.views[position].pid();
        self.budget
            .set_scan_view_held(self.member_stops.held.contains_key(&held_pid));
        let (scan_result, scan_counters) = match mode {
            LoaderScanMode::Memory => Self::scan_retained_view(
                &self.views[position],
                &self.module_hints,
                &self.hooks,
                &mut self.budget,
                broad_admit,
                &mut self.stage_timings,
                &mut self.teardown_deferral,
                cancel,
                None,
                Filing::Acquire(&mut self.handle_table, DeferredReason::Live),
            ),
            LoaderScanMode::MetadataOnly => Self::scan_retained_view_without_memory(
                &self.views[position],
                &self.module_hints,
                &self.hooks,
                &mut self.budget,
                broad_admit,
                &mut self.stage_timings,
                &mut self.teardown_deferral,
                cancel,
                Filing::Acquire(&mut self.handle_table, DeferredReason::Live),
            ),
        };
        #[cfg(test)]
        let (scan_result, scan_counters) =
            self.inject_scan_fault_for_test(scan_result, scan_counters);
        // 6.14 Option B: learn the scanned generation's executable path.
        elf_needed::learn_view_exe(&mut self.extensive, &self.views[position]);
        self.deep_scans = self.deep_scans.saturating_add(1);
        #[cfg(test)]
        if catchup_authority.is_some()
            && let Some(after_scan) = self.loader_arm_scan_after_scan.take()
        {
            after_scan(self);
        }
        #[cfg(test)]
        if catchup_authority.is_none()
            && let Some(after_scan) = self.loader_record_scan_after_scan.take()
        {
            after_scan(self);
        }
        #[cfg(test)]
        let record_path_scan = catchup_authority.is_none();
        if let Some(expected) = catchup_authority {
            // Domain before consequence: a scan error that classifies
            // observer-fatal seals its counters and propagates even when
            // the target provably exited (observer failure is independent
            // of the exit). Only a typed per-process error may take the
            // proven-exit silent path below. The peek is pure
            // classification; `settle_scan_error` re-classifies on the
            // fatal path.
            if let Err(error) = &scan_result
                && matches!(
                    classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::ScanChannel,
                        format!("{error:#}"),
                    ),
                    LoaderStepError::Fatal(_)
                )
            {
                return Err(self.settle_scan_error(error, scan_counters));
            }
            // Proven exit before scan settlement stays the silent ordinary
            // end (no counters kept: retirement owns exit accounting, and
            // filing discoveries for a gone process would misattribute).
            if self.exit_proven(self.views[position].id()) {
                return Ok(DiscoveryRecordOutcome::applied(false, true));
            }
            // A hard scan error classifies before settlement (Devin fix2
            // #1): per-process failures gap via the service exactly as
            // before, observer/internal failures propagate typed. Counters
            // absorb FIRST: partial evidence already collected is kept and
            // recorded; the gap covers only the rest.
            if let Err(error) = &scan_result {
                return Err(self.settle_scan_error(error, scan_counters));
            }
            if scan_result.as_ref().is_ok_and(|(_, _, complete)| !complete)
                || self.budget.stopped_now().is_some()
                || self.frame_work_exhausted()
                || self.cancellation_requested()
                || session.mutation_stopped()
            {
                // Incomplete/deferred scan: the scan ran, so its counters
                // settle first (kept evidence); the gap covers only the
                // unfinished rest.
                let skipped = self.absorb_scan_counters(scan_counters);
                for skip in skipped {
                    self.mark_partial(&skip.subject, &skip.reason);
                }
                self.mark_partial(
                    "post-arm provider discovery",
                    "the one-shot loader-arm catch-up scan did not complete",
                );
                return Ok(DiscoveryRecordOutcome::applied(false, false));
            }
            let key = PendingLoaderScanKey {
                view: self.views[position].id(),
                context: context_id,
            };
            // The re-proof settles before the exit/budget checks: a fatal
            // proof propagates even when the target exited or the frame is
            // spent (observer failure is independent of both), and a failed
            // proof is never dropped by an earlier return.
            match self.loader_arm_scan_authority(position, key) {
                // Same arm shapes as the service pre-check (pinned):
                // rewrapping moves the classified values, no new gap.
                AuthorityOutcome::Failed(LoaderStepError::Fatal(fatal)) => {
                    // The scan ran, so its counters seal at the site (kept
                    // evidence) before the fatal propagates bare: no later
                    // scan, quiesce pass, or terminal drain can overwrite or
                    // strand them.
                    let skipped = self.absorb_scan_counters(scan_counters);
                    for skip in skipped {
                        self.mark_partial(&skip.subject, &skip.reason);
                    }
                    return Err(LoaderStepError::Fatal(fatal));
                }
                AuthorityOutcome::Failed(LoaderStepError::PerProcess(gap)) => {
                    // Post-scan re-proof failed for one process: the scan
                    // ran, so its counters settle first (kept evidence);
                    // the unconfirmed scan propagates typed to the service
                    // gap, never silent loss.
                    let skipped = self.absorb_scan_counters(scan_counters);
                    for skip in skipped {
                        self.mark_partial(&skip.subject, &skip.reason);
                    }
                    return Err(LoaderStepError::PerProcess(gap));
                }
                AuthorityOutcome::Mismatch(proof) => {
                    // Superseded work is discarded by design (the
                    // superseding pass redoes it); the proof rides on
                    // diagnostics for triage.
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: loader catch-up post-scan authority mismatch ({proof:?}); scan discarded"
                        );
                    }
                    return Ok(DiscoveryRecordOutcome::applied(false, true));
                }
                AuthorityOutcome::Proven(current) => {
                    if self.exit_proven(self.views[position].id()) {
                        // Proven exit after a proven re-proof stays the
                        // silent ordinary end (no counters kept: retirement
                        // owns exit accounting).
                        return Ok(DiscoveryRecordOutcome::applied(false, true));
                    }
                    // Proven stale settles before deferral (like the
                    // mismatch arm above): a superseded binding proven by
                    // the re-proof must never file a deferral gap or seal
                    // its counters just because the frame crossed its
                    // deadline during the re-proof itself.
                    if current != expected {
                        // Stale proof (re-proof moved past the expected
                        // authority): superseded, silent as a mismatch. The
                        // scan observed the superseded generation, so its
                        // counters drop with it (filing would misattribute
                        // to the new binding).
                        if crate::run::capture_diagnostics_on() {
                            eprintln!(
                                "p11scope: loader catch-up post-scan authority mismatch ({:?}); scan discarded",
                                AuthorityMismatch::StaleAuthority
                            );
                        }
                        return Ok(DiscoveryRecordOutcome::applied(false, true));
                    }
                    if self.budget.stopped_now().is_some() || self.frame_work_exhausted() {
                        // Same absorb-first rule: the scan ran, so its
                        // counters settle before the deferral gap.
                        let skipped = self.absorb_scan_counters(scan_counters);
                        for skip in skipped {
                            self.mark_partial(&skip.subject, &skip.reason);
                        }
                        self.mark_partial(
                            "post-arm provider discovery",
                            "the one-shot loader-arm catch-up scan did not complete",
                        );
                        return Ok(DiscoveryRecordOutcome::applied(false, false));
                    }
                }
            }
        }
        let (mut found, fresh_pins, found_complete) = match scan_result {
            Ok(value) => value,
            Err(error) => {
                return Err(self.settle_scan_error(&error, scan_counters));
            }
        };
        let mut skipped = self.absorb_scan_counters(scan_counters);
        // Test-only: a one-shot incomplete verdict on the record path
        // (the catch-up path already fails closed above), so the
        // dispatch twin pins the live `found_complete` plumbing.
        #[cfg(test)]
        let found_complete =
            if record_path_scan && std::mem::take(&mut self.loader_force_record_scan_incomplete) {
                false
            } else {
                found_complete
            };
        self.note_scan_observed(
            self.views[position].id(),
            self.views[position].view_admission(),
            &found,
        );
        // A loader hit can map a manifest getter's object: owe the view a
        // getter pass on the next tick (the catch-up scan after an arm is
        // followed by that tick's own export pass). No rescan is requested:
        // it would retire this loader context with its deferred scans.
        if record_path && self.getter_manifest_active() {
            self.getter_pass_owed.insert(self.views[position].id());
        }
        if mode == LoaderScanMode::MetadataOnly {
            Self::restore_retained_decode_state(&mut found, &self.modules);
        }
        // Benign-hit accounting (W4-1): a record-driven scan classifies
        // exactly its own hit, before this view's retained modules are
        // replaced below. Pin and plan skips land later and gap
        // independently; the scan's own completeness verdict already
        // fails closed on truncating skips.
        if let Some(class) = classify {
            let view_id = self.views[position].id();
            let retained_before: Vec<ScannedModule> = self
                .modules
                .iter()
                .filter(|module| module.scanned.view == view_id)
                .map(|module| module.scanned.clone())
                .collect();
            self.classify_loader_record_scan(
                view_id,
                class,
                &retained_before,
                &found,
                found_complete,
            );
        }
        // A catch-up has no loader occurrence to seed an already published
        // provider again. Keep the full candidate scan, but request export
        // work only for provider facts this scan actually added or changed.
        let export_modules: Vec<_> = found
            .iter()
            .filter(|module| {
                hook_ts_ns.is_some()
                    || !self
                        .modules
                        .iter()
                        .any(|current| current.scanned == **module)
            })
            .cloned()
            .collect();
        let late_modules: Vec<_> = if hook_ts_ns.is_none() {
            let retained: Vec<_> = self
                .modules
                .iter()
                .filter(|module| module.scanned.view == self.views[position].id())
                .map(|module| module.scanned.clone())
                .collect();
            export_modules
                .iter()
                .filter(|module| is_newly_observed_module(&retained, module))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let Some(loader) = self
            .loader_registry
            .context(context_id)
            .map(|context| context.spec.loader)
        else {
            // Single-threaded re-lookup after validation: disappearance is an
            // internal invariant breach (no retirement interleaves here).
            // The absorbed rows still file first (kept evidence); then the
            // direct fatal (no helper failed): allowlisted internal-breach
            // construction site, named for triage.
            for skip in skipped {
                self.mark_partial(&skip.subject, &skip.reason);
            }
            return Err(LoaderStepError::Fatal(ObserverFatal::internal(
                "process_validated_loader_scan",
                "loader context disappeared after record validation".to_string(),
            )));
        };
        let view_id = self.views[position].id();
        // An incomplete scan is not proof that a provider disappeared: when
        // the memory rescan was bounded, this view's existing modules are
        // retained after their pins revalidate instead of being replaced by
        // partial results. A contradicted observation is not partial
        // evidence, though: fresh pins that disprove a retained identity
        // never credit fresh facts to the disproved identity — the
        // incomplete path refuses those facts, other paths replace —
        // and a metadata scan refuses retention for a contradicted
        // module even though unpinned restored dependencies are
        // preserved.
        // Metadata-only scans keep their own explicit
        // table restoration above; failed revalidation falls through to the
        // replacement below, so stale identity still retires. A rescan that
        // finds exactly the same files also retains their pin IDs — but
        // only when the fresh pins reprove every retained physical
        // identity they name, including dependencies: equal maps keys
        // alone never suffice (an in-place rewrite, a same-key
        // collision, or a moved path must replace, not credit new
        // bytes as the old file). On a complete scan the retained IDs
        // keep their slots while the fresh module facts replace the
        // view's modules below; only an incomplete scan unions its
        // partial facts into the retained ones.
        let mut retained_files: Vec<_> = self
            .modules
            .iter()
            .filter(|module| module.scanned.view == view_id)
            .map(|module| {
                (
                    module.scanned.mount_namespace,
                    module.scanned.key,
                    module.scanned.path.clone(),
                    module.scanned.pre_copy_up,
                )
            })
            .collect();
        retained_files.sort();
        let mut found_files: Vec<_> = found
            .iter()
            .map(|module| {
                (
                    module.mount_namespace,
                    module.key,
                    module.path.clone(),
                    module.pre_copy_up,
                )
            })
            .collect();
        found_files.sort();
        let same_files = retained_files == found_files && self.views[position].still_the_same();
        // A metadata-only scan never observes memory: its restored tables
        // are retained hearsay, and their dependencies carry no fresh
        // pins. Whole-view reproof would therefore refuse every unchanged
        // announcement and retire validated coverage through replacement.
        // The metadata arm instead refuses only a positively contradicted
        // module; unpinned restored dependencies are preserved until the
        // deferred memory scan proves them fresh.
        let revalidated = (!found_complete
            && mode == LoaderScanMode::Memory
            && self.views[position].still_the_same()
            && self.view_pins_unchanged(view_id))
            || (same_files
                && self.view_pins_unchanged(view_id)
                && if mode == LoaderScanMode::MetadataOnly {
                    found.iter().all(|module| {
                        !self
                            .pinned
                            .fresh_pins_contradict_module(&fresh_pins, module)
                    })
                } else {
                    self.pinned.fresh_pins_reprove(&fresh_pins, &found)
                });
        let (candidate_pins, raw_modules) = if revalidated {
            // An incomplete scan retains what it did not observe, but a
            // fresh observation that positively disproves its retained
            // identity must not union its facts into the disproved
            // module: the retained facts stay while the contradicted
            // fresh ones are refused. Missing evidence (no fresh pin)
            // is never a disproof and keeps the conservative union.
            // Complete scans need no filter: retention there already
            // required whole-view reproof.
            let found: Vec<ScannedModule> = if found_complete {
                found
            } else {
                found
                    .into_iter()
                    .filter(|module| {
                        !self
                            .pinned
                            .fresh_pins_contradict_module(&fresh_pins, module)
                    })
                    .collect()
            };
            let mut candidate_pins = self.pinned.clone();
            // Fresh pins cover only newly observed modules: re-pinning
            // retained ones under an exhausted budget would reject their
            // keys and drop exactly what revalidation just approved.
            // `fresh_pins` (all of `found`, pinned during the scan) is
            // discarded here; its skips are already in `skipped` as
            // evidence, and its cache priming makes this second pin cheap.
            let retained: Vec<ScannedModule> = self
                .modules
                .iter()
                .filter(|module| module.scanned.view == view_id)
                .map(|module| module.scanned.clone())
                .collect();
            let new_modules: Vec<ScannedModule> = found
                .iter()
                .filter(|module| is_newly_observed_module(&retained, module))
                .cloned()
                .collect();
            #[cfg(test)]
            if let Some(pid) = self.kill_pid_between_revalidate_and_repin_for_test.take() {
                Self::reap_pid_for_test_hook(pid);
            }
            let pin_start = crate::attach::monotonic_ns();
            let pinned = pin_scanned_view_objects_with_table(
                &self.views[position],
                &new_modules,
                &mut self.budget,
                None,
                &mut self.handle_table,
                DeferredReason::Live,
            );
            self.stage_timings.span(
                crate::timing::StageKind::Pin,
                "pin_new_modules",
                pin_start,
                crate::attach::monotonic_ns(),
            );
            let (new_pins, pin_skips) = match pinned {
                Ok(value) => value,
                Err(error) => {
                    // The absorbed rows still file first (kept evidence):
                    // the re-pin failure ends the transaction, so no later
                    // step files them.
                    for skip in skipped {
                        self.mark_partial(&skip.subject, &skip.reason);
                    }
                    return Err(classify_loader_step_error(
                        LoaderStep::Pin,
                        LoaderHelper::PinRevalidate,
                        error,
                    ));
                }
            };
            skipped.extend(pin_skips);
            skipped.extend(candidate_pins.absorb(new_pins));
            let mut raw_modules: Vec<_> = self
                .modules
                .iter()
                .filter(|module| module.scanned.view != view_id)
                .map(|module| module.scanned.clone())
                .collect();
            if found_complete {
                // A complete scan proved its facts: rebuild the view's
                // modules from the fresh snapshot while the retained pin
                // IDs above keep their slots. Tables, exports, load
                // counts and finished flags the scan disproved retire
                // instead of lingering in the union.
                for module in found {
                    self.merge_tables_marked(&mut raw_modules, module);
                }
            } else {
                let mut retained = retained;
                for module in found {
                    self.merge_tables_marked(&mut retained, module);
                }
                raw_modules.extend(retained);
            }
            // The fast path must not skip ownership cleanup: pins no
            // surviving module references (retired by an earlier metadata
            // step, or otherwise unowned) are reclaimed here rather than
            // cloned again, or a later mutation of an unloaded file
            // poisons capture-wide revalidation.
            let surviving: Vec<ScannedModule> = raw_modules
                .iter()
                .filter(|module| module.view == view_id)
                .cloned()
                .collect();
            let resolve = self.loader_resolve_set(loader);
            candidate_pins.prune_view_pins_to_modules_proven(
                view_id,
                &surviving,
                &resolve,
                RetirementProof::IdentityChanged,
            );
            (candidate_pins, raw_modules)
        } else if mode == LoaderScanMode::MetadataOnly && self.views[position].still_the_same() {
            // A metadata scan pinned its modules before their tables
            // were restored, so its fresh pins lack the restored
            // tables' dependency pins. Replacing the whole view's
            // ownership with that set would drop exactly those pins
            // and retire every provider in the view whenever the
            // module set grows or one identity changes. Reconcile per
            // module instead: keep each module whose fresh pins do
            // not contradict it and whose retained objects still
            // match their pins, pin newly observed modules fresh, and
            // retire only the contradicted or changed ones. A
            // retained module a complete scan no longer observes
            // retires with its facts, and its pins are pruned with
            // them below: leaving them held would let the deferred
            // memory scan's fast path clone the same obsolete
            // ownership again.
            let retained: Vec<ScannedModule> = self
                .modules
                .iter()
                .filter(|module| module.scanned.view == view_id)
                .map(|module| module.scanned.clone())
                .collect();
            let (kept_found, dropped_found): (Vec<ScannedModule>, Vec<ScannedModule>) =
                found.into_iter().partition(|module| {
                    !self
                        .pinned
                        .fresh_pins_contradict_module(&fresh_pins, module)
                        && scanned_module_objects_unchanged(&self.pinned, module)
                });
            let mut candidate_pins = self.pinned.clone();
            let new_modules: Vec<ScannedModule> = kept_found
                .iter()
                .filter(|module| is_newly_observed_module(&retained, module))
                .cloned()
                .collect();
            #[cfg(test)]
            if let Some(pid) = self.kill_pid_between_revalidate_and_repin_for_test.take() {
                Self::reap_pid_for_test_hook(pid);
            }
            let pin_start = crate::attach::monotonic_ns();
            let pinned = pin_scanned_view_objects_with_table(
                &self.views[position],
                &new_modules,
                &mut self.budget,
                None,
                &mut self.handle_table,
                DeferredReason::Live,
            );
            self.stage_timings.span(
                crate::timing::StageKind::Pin,
                "pin_new_modules",
                pin_start,
                crate::attach::monotonic_ns(),
            );
            let (new_pins, pin_skips) = match pinned {
                Ok(value) => value,
                Err(error) => {
                    // The absorbed rows still file first (kept evidence):
                    // the re-pin failure ends the transaction, so no later
                    // step files them.
                    for skip in skipped {
                        self.mark_partial(&skip.subject, &skip.reason);
                    }
                    return Err(classify_loader_step_error(
                        LoaderStep::Pin,
                        LoaderHelper::PinRevalidate,
                        error,
                    ));
                }
            };
            skipped.extend(pin_skips);
            skipped.extend(candidate_pins.absorb(new_pins));
            let mut raw_modules: Vec<_> = self
                .modules
                .iter()
                .filter(|module| module.scanned.view != view_id)
                .map(|module| module.scanned.clone())
                .collect();
            if found_complete {
                for module in kept_found {
                    self.merge_tables_marked(&mut raw_modules, module);
                }
            } else {
                let mut kept_retained: Vec<_> = retained
                    .into_iter()
                    .filter(|module| {
                        is_newly_observed_module(&dropped_found, module)
                            && scanned_module_objects_unchanged(&self.pinned, module)
                    })
                    .collect();
                for module in kept_found {
                    self.merge_tables_marked(&mut kept_retained, module);
                }
                raw_modules.extend(kept_retained);
            }
            // Reconcile pin ownership with the retired facts atomically:
            // kept modules keep their exact retained identities, while
            // contradicted, changed or unobserved modules lose their pins
            // here instead of lingering until a replacing scan.
            let surviving: Vec<ScannedModule> = raw_modules
                .iter()
                .filter(|module| module.view == view_id)
                .cloned()
                .collect();
            let resolve = self.loader_resolve_set(loader);
            candidate_pins.prune_view_pins_to_modules_proven(
                view_id,
                &surviving,
                &resolve,
                RetirementProof::IdentityChanged,
            );
            (candidate_pins, raw_modules)
        } else {
            let mut candidate_pins = self.pinned.clone();
            let resolve = self.loader_resolve_set(loader);
            skipped.extend(candidate_pins.replace_view_pins_with_claims_for(
                view_id,
                fresh_pins,
                &resolve,
                &[loader],
            ));
            let mut raw_modules: Vec<_> = self
                .modules
                .iter()
                .filter(|module| module.scanned.view != view_id)
                .map(|module| module.scanned.clone())
                .collect();
            for module in found {
                self.merge_tables_marked(&mut raw_modules, module);
            }
            (candidate_pins, raw_modules)
        };
        // A budget wait anywhere in the fresh or revalidation pins
        // leaves the pin set incomplete: drop the candidate uncommitted
        // and let the caller re-park only its own context — never a
        // partial commit, never a double apply.
        if pins_waited_for_handles_budget(&skipped) {
            return Ok(DiscoveryRecordOutcome::LoaderScanDeferred);
        }
        // The scanned view is this rebuild's fresh view; committed
        // carried views ride through it. The choke authorizes the former
        // and denies the latter (spec §3). No normalize runs here: the
        // rebuild snapshots its riding carriers itself.
        let fresh = BTreeSet::from([view_id]);
        let mut candidate = match self.live_candidate_with_events(
            candidate_pins,
            raw_modules,
            skipped,
            &BTreeSet::new(),
            &fresh,
            &BTreeSet::new(),
            None,
        ) {
            Ok(candidate) => candidate,
            Err(error) => {
                return Err(classify_loader_step_error(
                    LoaderStep::Candidate,
                    LoaderHelper::CandidateBuild,
                    format!("{error:#}"),
                ));
            }
        };
        candidate.views.insert(self.views[position].id());
        let observed = candidate_timing_keys(&candidate, &export_modules);
        if let Some(hook_ts_ns) = hook_ts_ns {
            self.observe_causal_timing(&observed, hook_ts_ns);
        }
        let late_observed = candidate_timing_keys(&candidate, &late_modules);
        let collected = self.collect_dynamic_export_work(
            context_id,
            &export_modules,
            &candidate.pinned,
            session,
            terminal_owner.is_some(),
            terminal_exports,
        );
        let required_seed_complete = self.place_count_only_seeds(
            &mut candidate,
            &collected.count_only_seeds,
            collected.required_seed_complete,
        );
        let outcome = match self.apply_candidate(session, candidate, additions_allowed, false, &[])
        {
            Ok(outcome) => outcome,
            Err(error) => {
                return Err(classify_loader_step_error(
                    LoaderStep::Apply,
                    LoaderHelper::CandidateApply,
                    format!("{error:#}"),
                ));
            }
        };
        self.record_apply_timing(&outcome);
        self.queue_apply_outcome(&outcome, pending_views);
        let changed = outcome.changed;
        let mut required_complete = required_seed_complete && outcome.required_complete();
        if outcome.accepted() && !late_observed.is_empty() {
            for module in late_observed {
                self.timings.lose(&module);
            }
            self.mark_live_loss(
                "post-arm provider discovery",
                "a provider was first observed after loader rearm; calls across the unarmed window and before attachment are unknown",
            );
            required_complete = false;
        }
        if terminal_owner.is_none() && outcome.accepted() {
            let (retire, dynamic_complete, _, _) = self.attach_export_work(
                self.views[position].id(),
                &collected.dynamic,
                session,
                additions_allowed,
            );
            if !dynamic_complete {
                required_complete = false;
            }
            if retire {
                let view = self.views[position].id();
                self.queue_stale_views(&[view].into_iter().collect(), pending_views);
            }
            for work in &collected.dynamic {
                if let Some(binding) = work.selection_binding
                    && self
                        .selection_bindings
                        .get(&binding.id)
                        .is_some_and(|binding| binding.attached)
                {
                    self.open_owned_selection(binding.id);
                }
            }
        } else {
            lose_unperformed_dynamic_work(&mut self.timings, &collected.dynamic);
        }
        Ok(DiscoveryRecordOutcome::applied(changed, required_complete))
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

    pub(super) fn arm_loader_for_view(
        &mut self,
        position: usize,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> std::result::Result<bool, LoaderArmFailure> {
        let view_id = self.views[position].id();
        if !self.loader_registry.ids_for_view(view_id).is_empty() {
            return Ok(false);
        }
        let pid = self.views[position].pid();
        if Self::loader_exe_is_gone(pid)
            && !(process::process_is_zombie(pid)
                && self.views[position].original_exited() == Ok(false))
        {
            return Err(LoaderArmFailure::NotArmable);
        }
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_loader_locate_for_test) {
            let reason = self
                .fail_next_loader_locate_reason_for_test
                .take()
                .unwrap_or("No such file or directory (os error 2)");
            return Err(LoaderArmFailure::ordinary(anyhow!("{reason}")));
        }
        let Some(locator) = Self::loader_locator(&self.views[position], &mut self.budget)? else {
            return Err(LoaderArmFailure::NotArmable);
        };
        let loader_path = locator.authority.loader_path.clone();
        let loader_module = mapped_object(
            &self.views[position],
            &locator.authority.loader_maps[0],
            &loader_path,
        );
        let pin_start = crate::attach::monotonic_ns();
        let pinned = pin_scanned_view_objects_with_table(
            &self.views[position],
            std::slice::from_ref(&loader_module),
            &mut self.budget,
            None,
            &mut self.handle_table,
            DeferredReason::Live,
        );
        self.stage_timings.span(
            crate::timing::StageKind::Pin,
            "pin_loader_module",
            pin_start,
            crate::attach::monotonic_ns(),
        );
        #[allow(unused_mut)]
        let (loader_pins, mut loader_skips) = pinned.map_err(anyhow::Error::msg)?;
        #[cfg(test)]
        if let Some(skip) = self.inject_loader_pin_skip_for_test.take() {
            loader_skips.push(skip);
        }
        // A budget wait defers arming for a refresh with its counted
        // gap: the view re-arms next tick instead of binding partial.
        if pins_waited_for_handles_budget(&loader_skips) {
            self.file_handles_wait_gap();
            return Err(LoaderArmFailure::Deferred { changed: false });
        }
        // The loader pin of a group in its final exit fails on its gone
        // namespace or mappings: the group is ending, not refused. Only
        // when every skip is such a per-process refusal; a budget stop or
        // any other skip keeps the arming gap.
        if !loader_skips.is_empty()
            && loader_skips.iter().all(skip_is_ending_refusal)
            && self.original_ending(view_id)
        {
            self.invalidate_causal_timing();
            return Err(LoaderArmFailure::NotArmable);
        }
        let skipped = loader_skips;
        for skip in &skipped {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let Some(local_loader_id) =
            loader_pins.id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        else {
            return self.loader_arm_gap(view_id, "the exact loader mapping could not be pinned");
        };
        let (loader_facts, fresh_loader_facts) = loader_elf_facts(
            loader_pins
                .file_for(local_loader_id)
                .expect("the just-pinned loader has its retained file"),
            &mut self.budget,
        )
        .map_err(anyhow::Error::msg)?;
        let pinned_loader_file = FileSnapshot::read(
            loader_pins
                .file_for(local_loader_id)
                .expect("the just-pinned loader has its retained file"),
        )
        .map_err(anyhow::Error::msg)?;
        if pinned_loader_file != locator.authority.interpreter_file
            || loader_facts.abi != locator.authority.executable_abi
        {
            return self.loader_arm_gap(
                view_id,
                "the mapped loader did not match the retained PT_INTERP target",
            );
        }
        let Some(hook) = loader_facts.hook.clone().map_err(anyhow::Error::msg)? else {
            return self.loader_arm_gap(
                view_id,
                "the exact loader had no executable _dl_debug_state definition",
            );
        };
        let loader_mapping =
            match unique_mapping_for_offset(&locator.authority.loader_maps, hook.file_offset) {
                Ok(mapping) => mapping,
                Err(reason) => return self.loader_arm_gap(view_id, &reason),
            };
        let state_address = loader_facts
            .state_address
            .clone()
            .map_err(anyhow::Error::msg)?;

        let (candidate, loader) = self
            .loader_candidate(
                view_id,
                &loader_module,
                &loader_pins,
                local_loader_id,
                skipped,
            )
            .map_err(LoaderArmFailure::invariant)?;
        let Some(loader) = loader else {
            self.mark_partial(
                "live loader arming",
                "the loader lost canonical identity during reconciliation",
            );
            // Test-only: this loss returns `Ok` below, so the
            // per-attempt outcome trace alone would call it benign.
            // Record the failure kind here (see `loader_arm_gap`).
            #[cfg(test)]
            self.record_arm_outcome(view_id, Some(pid), ArmOutcomeKind::OrdinaryFailure);
            let outcome = self
                .apply_candidate(session, candidate, additions_allowed, false, &[])
                .map_err(LoaderArmFailure::invariant)?;
            self.queue_apply_outcome(&outcome, pending_views);
            return Ok(outcome.changed);
        };
        // Owned-child reserve: non-child members refuse once the
        // registry reaches the reserve line, so the direct child's own
        // re-arms never lose the last contexts to descendant churn. The
        // refusal names the reserve (its own finite reason).
        if let Some(refusal) = self.loader_reserve_refusal(view_id) {
            self.loader_registry.record_preflight_failure();
            return Err(LoaderArmFailure::ordinary(anyhow!(refusal)));
        }
        let prepared = match self.loader_registry.preflight(LoaderContextSpec {
            view: view_id,
            loader,
            mapping: Some(loader_mapping.clone()),
            hook,
            state_address,
        }) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.loader_registry.record_preflight_failure();
                return Err(LoaderArmFailure::ordinary(anyhow!(error)));
            }
        };
        let cookie = prepared.cookie();
        let outcome = self
            .apply_candidate(session, candidate, additions_allowed, false, &[])
            .map_err(LoaderArmFailure::invariant)?;
        self.queue_apply_outcome(&outcome, pending_views);
        let changed = outcome.changed;
        if !outcome.accepted() || !*additions_allowed {
            // A silent sibling-driven abort — or an already-closed tick —
            // denied this arm before any binding was attempted: the
            // refused apply committed nothing and disclosed nothing, so
            // a still-valid view retries next tick instead of filing an
            // unbound gap for loads that were never refused. Loud
            // denials keep today's record under their disclosed cause.
            let silent_deny =
                outcome.silent_proven_exit_abort || (outcome.accepted() && !outcome.detach_failed);
            let still_valid = self
                .views
                .get(position)
                .is_some_and(|view| view.id() == view_id && view.still_the_same());
            if silent_deny && still_valid {
                return Err(LoaderArmFailure::Deferred { changed });
            }
            return Ok(changed);
        }
        let context = self
            .loader_registry
            .prepare(prepared)
            .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
        let mut revalidation_error = None;
        let attach_dynamic_loader_start = crate::attach::monotonic_ns();
        let attach = generation_checked_mutation(
            || {
                if !self.views[position].still_the_same() {
                    return false;
                }
                // Loader-scoped: the locator re-proof below re-proves the
                // executable/interpreter identity; only this loader's pin
                // gates its own attach.
                match self.pinned.check_object_unchanged(loader) {
                    Ok(true) => {}
                    Ok(false) => return false,
                    Err(error) => {
                        revalidation_error = Some(
                            anyhow!(error).context("retained object revalidation unavailable"),
                        );
                        return false;
                    }
                }
                match Self::loader_locator(&self.views[position], &mut self.budget) {
                    Ok(Some(current)) => {
                        current.authority == locator.authority
                            && current.maps.contains(&loader_mapping)
                    }
                    Ok(None) => false,
                    Err(error) => {
                        revalidation_error = Some(error.context("loader revalidation unavailable"));
                        false
                    }
                }
            },
            || {
                session.attach_dynamic_loader(
                    context,
                    pid,
                    loader,
                    hook.file_offset,
                    cookie,
                    &self.pinned,
                )
            },
        );
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "attach_dynamic_loader",
            attach_dynamic_loader_start,
            crate::attach::monotonic_ns(),
        );
        let generation_lost = match attach {
            GenerationMutation::Committed(Ok(_)) => {
                self.loader_registry
                    .mark_attached(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                // This arm read the loader and both revalidation brackets
                // held: later arms of the unchanged file reuse its facts.
                if let Some(key) = fresh_loader_facts {
                    self.budget.note_loader_elf_facts(key, loader_facts);
                }
                if matches!(self.scope, Scope::Pid(_))
                    && self.frame_deadline_ns.is_some()
                    && !self.pause_owned_batch
                    && self.capture_facts.staged.is_none()
                {
                    let key = PendingLoaderScanKey {
                        view: view_id,
                        context,
                    };
                    if self.pending_loader_arm_scans.len()
                        < crate::discovery::loader::MAX_LOADER_CONTEXTS
                    {
                        self.pending_loader_arm_scans.insert(key);
                    } else {
                        self.mark_partial(
                            "post-arm provider discovery",
                            "the bounded loader-arm catch-up ledger was full",
                        );
                    }
                }
                false
            }
            GenerationMutation::PostcheckFailed(Ok(_)) => {
                self.loader_registry
                    .mark_attached(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                true
            }
            GenerationMutation::Committed(Err(error)) => {
                self.loader_registry
                    .cancel_prepared(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                self.loader_registry
                    .remove(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                match error {
                    DynamicLoaderAttachFailure::KernelUnavailable(_) => {
                        self.mark_partial(
                            "live loader arming",
                            "the fixed-purpose loader attachment failed",
                        );
                        false
                    }
                    error => {
                        return Err(LoaderArmFailure::invariant(anyhow!(
                            "dynamic loader attachment invariant failed: {error}"
                        )));
                    }
                }
            }
            GenerationMutation::PrecheckFailed => {
                self.loader_registry
                    .cancel_prepared(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                self.loader_registry
                    .remove(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                true
            }
            GenerationMutation::PostcheckFailed(Err(error)) => {
                self.loader_registry
                    .cancel_prepared(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                self.loader_registry
                    .remove(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                if matches!(&error, DynamicLoaderAttachFailure::KernelUnavailable(_)) {
                    true
                } else {
                    return Err(LoaderArmFailure::invariant(anyhow!(
                        "dynamic loader attachment invariant failed around generation change: {error}"
                    )));
                }
            }
        };
        if generation_lost {
            if let Some(error) = revalidation_error {
                self.queue_retirement(view_id, RetirementCause::ExecRefresh, pending_views);
                return Err(LoaderArmFailure::ordinary(error));
            }
            self.queue_stale_views(&[view_id].into_iter().collect(), pending_views);
            self.mark_generation_change(
                view_id,
                "live loader arming",
                "loader generation, mapping, or pinned identity changed during attach",
            );
            // A named target that provably exited mid-arm is the target
            // ending: its retirement is queued as an expected removal and the
            // capture ends the ordinary way. Only a replaced or unprovable
            // generation fails the named capture.
            if matches!(self.scope, Scope::Pid(_)) && !self.original_exited(view_id) {
                return Err(LoaderArmFailure::ordinary(anyhow!(
                    "the named process generation changed during loader attachment"
                )));
            }
        }
        Ok(changed)
    }

    pub(super) fn arm_owned_loader_before_release(
        &mut self,
        child: &OwnedChild,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<OwnedLoaderPrearmOutcome> {
        // May mutate loader contexts below; selection retainment re-derives.
        self.plan_rebuild_stable = false;
        let Some(prepared_executable) = child.prepared_executable() else {
            // TODO(P2): the architecture packet owns the bounded resolve
            // (header + program-table + interpreter reads); until it lands,
            // size declines fall back to ordinary live discovery here.
            // Name the size decline truthfully instead of the generic
            // non-ELF text.
            let reason = if child.launch_exceeds_snapshot_cap() {
                "the run target exceeded the 256 MiB launch snapshot cap; pre-exec loader arming declined"
            } else {
                "the run target was not a revalidated direct ELF with one absolute PT_INTERP"
            };
            self.mark_partial("owned initial-set discovery", reason);
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        };
        crate::scope::scope_names_child(&self.scope, child.pid()).map_err(|error| {
            anyhow!("the retained Engine scope did not name the owned child exactly: {error:#}")
        })?;
        let Some(position) = self.views.iter().position(|view| {
            view.pid() == child.pid() && view.still_the_same() && child.pin().still_the_same()
        }) else {
            bail!("the owned child generation was not retained behind its pre-exec barrier");
        };
        if !prepared_executable.unchanged()? {
            bail!("the intended executable or PT_INTERP changed before pre-exec loader attachment");
        }

        let view_id = self.views[position].id();
        let loader_identity = preexec_object_key(
            &self.views[position],
            prepared_executable.interpreter_file(),
            &mut self.budget,
        )
        .map_err(anyhow::Error::msg)?;
        let loader_module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view_id,
            mount_namespace: self.views[position].mount_namespace(),
            key: loader_identity,
            path: prepared_executable.interpreter().display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let pin_start = crate::attach::monotonic_ns();
        let pinned = pin_scanned_view_objects_with_table(
            &self.views[position],
            std::slice::from_ref(&loader_module),
            &mut self.budget,
            None,
            &mut self.handle_table,
            DeferredReason::Live,
        );
        self.stage_timings.span(
            crate::timing::StageKind::Pin,
            "pin_owned_loader",
            pin_start,
            crate::attach::monotonic_ns(),
        );
        let (loader_pins, skipped) = pinned.map_err(anyhow::Error::msg)?;
        for skip in &skipped {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let Some(local_loader) =
            loader_pins.id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        else {
            self.mark_partial(
                "owned initial-set discovery",
                "the exact PT_INTERP could not be pinned through the owned child root",
            );
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        };
        let loader_snapshot = read_elf_snapshot(
            loader_pins
                .file_for(local_loader)
                .expect("the just-pinned pre-exec loader has its retained file"),
            &mut self.budget,
        )
        .map_err(anyhow::Error::msg)?;
        if loader_snapshot.abi() != prepared_executable.abi() {
            bail!("the owned executable and PT_INTERP have different target ABIs");
        }
        let Some(hook) = loader_snapshot
            .defined_symbol("_dl_debug_state")
            .map_err(anyhow::Error::msg)?
            .filter(|hook| loader_snapshot.is_executable_offset(hook.file_offset))
        else {
            self.mark_partial(
                "owned initial-set discovery",
                "the exact PT_INTERP had no executable _dl_debug_state definition",
            );
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        };
        let state_address = loader_state_address(&loader_snapshot).map_err(anyhow::Error::msg)?;
        let (candidate, loader) =
            self.loader_candidate(view_id, &loader_module, &loader_pins, local_loader, skipped)?;
        let Some(loader) = loader else {
            bail!("the exact PT_INTERP lost canonical identity before pre-exec attachment");
        };
        let prepared_context = match self.loader_registry.preflight(LoaderContextSpec {
            view: view_id,
            loader,
            mapping: None,
            hook,
            state_address,
        }) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.loader_registry.record_preflight_failure();
                self.mark_partial("owned initial-set discovery", &error);
                return Ok(OwnedLoaderPrearmOutcome::Unavailable);
            }
        };
        let cookie = prepared_context.cookie();
        let outcome = self.apply_candidate(session, candidate, additions_allowed, false, &[])?;
        self.queue_apply_outcome(&outcome, pending_views);
        if !outcome.stale_views.is_empty() {
            bail!("the owned child generation changed before pre-exec loader attachment");
        }
        if !outcome.accepted() || !*additions_allowed {
            self.mark_partial(
                "owned initial-set discovery",
                "the exact PT_INTERP identity could not be committed before barrier release",
            );
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        }
        let context = self
            .loader_registry
            .prepare(prepared_context)
            .map_err(anyhow::Error::msg)?;
        let attach_owned_prearm_start = crate::attach::monotonic_ns();
        let attach = generation_checked_mutation(
            || {
                // Loader-scoped (the executable has its own unchanged
                // check above): only this loader's pin gates its prearm.
                self.views[position].still_the_same()
                    && child.pin().still_the_same()
                    && prepared_executable.unchanged().unwrap_or(false)
                    && self.pinned.check_object_unchanged(loader).unwrap_or(false)
            },
            || {
                session.attach_dynamic_loader(
                    context,
                    child.pid(),
                    loader,
                    hook.file_offset,
                    cookie,
                    &self.pinned,
                )
            },
        );
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "attach_owned_prearm_loader",
            attach_owned_prearm_start,
            crate::attach::monotonic_ns(),
        );
        match classify_owned_prearm_attach(attach) {
            OwnedPrearmAttachDisposition::Attached => {
                if let Err(error) = self.loader_registry.mark_attached(context) {
                    return self.fail_owned_prearm_attachment(
                        context,
                        false,
                        session,
                        pending_views,
                        format!("loader registry mark-attached failed: {error}"),
                    );
                }
                if session.lifecycle_tracking_unavailable().is_none() {
                    self.owned_initial_exec = Some(OwnedInitialExec {
                        view: view_id,
                        context,
                        revalidated: false,
                    });
                }
                Ok(OwnedLoaderPrearmOutcome::Armed)
            }
            OwnedPrearmAttachDisposition::Unavailable { reason } => {
                let mut errors = Vec::new();
                if let Err(error) = self.loader_registry.cancel_prepared(context) {
                    errors.push(error);
                } else if let Err(error) = self.loader_registry.remove(context) {
                    errors.push(error);
                }
                if !errors.is_empty() {
                    errors.insert(0, format!("ordinary loader attach failed: {reason}"));
                    bail!(errors.join("; "));
                }
                self.mark_partial(
                    "owned initial-set discovery",
                    "the exact PT_INTERP loader hook was unavailable before barrier release",
                );
                Ok(OwnedLoaderPrearmOutcome::Unavailable)
            }
            OwnedPrearmAttachDisposition::Lifecycle {
                producer_exists,
                reason,
            } => {
                if producer_exists {
                    let registry_attached = match self.loader_registry.mark_attached(context) {
                        Ok(()) => true,
                        Err(error) => {
                            return self.fail_owned_prearm_attachment(
                                context,
                                false,
                                session,
                                pending_views,
                                format!("{reason}; loader registry mark-attached failed: {error}"),
                            );
                        }
                    };
                    self.fail_owned_prearm_attachment(
                        context,
                        registry_attached,
                        session,
                        pending_views,
                        reason,
                    )
                } else {
                    let mut errors = vec![reason];
                    if let Err(error) = self.loader_registry.cancel_prepared(context) {
                        errors.push(error);
                    } else if let Err(error) = self.loader_registry.remove(context) {
                        errors.push(error);
                    }
                    bail!(errors.join("; "))
                }
            }
        }
    }

    pub(super) fn fail_owned_prearm_attachment(
        &mut self,
        context: LoaderContextId,
        registry_attached: bool,
        session: &mut dyn EngineSession,
        pending_views: &mut PendingViewRetirements,
        initiating_error: String,
    ) -> Result<OwnedLoaderPrearmOutcome> {
        // May mutate loader contexts below; selection retainment re-derives.
        self.plan_rebuild_stable = false;
        let mut errors = vec![initiating_error];
        let detach_dynamic_start = crate::attach::monotonic_ns();
        let (terminal_exports, detach_failed) = session.detach_dynamic_context(context);
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "detach_dynamic_context",
            detach_dynamic_start,
            crate::attach::monotonic_ns(),
        );
        if detach_failed {
            errors.push("dynamic loader detach failed".into());
        }
        let mut complete = true;
        let mut unvalidated_records = 0;
        // The post-detach pull shares the allowance with everything staged
        // and held: at zero room it reports capacity-blocked (an incomplete
        // drain the journal continuation retries) instead of over-admitting.
        let prearm_budget = Cell::new(self.shared_allowance_remaining(session, 0));
        let drained = begin_owned_prearm_retirement_with(
            &mut self.loader_registry,
            context,
            registry_attached,
            &mut errors,
            || match Self::nested_pull_capped(session, &prearm_budget) {
                // The prefix is already off the ring: retain it incomplete for
                // the shared continuation instead of losing it with the drain.
                Err(error) => {
                    let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                    complete = false;
                    unvalidated_records = incomplete.unvalidated_records;
                    Ok((incomplete.records, incomplete.malformed))
                }
                drained => drained,
            },
        );
        self.account_unvalidated_discovery(unvalidated_records);
        if !complete {
            errors.push(
                "post-detach discovery drain was incomplete; its exact prefix is retained".into(),
            );
        }
        // This terminal cleanup uses the same authority batch and one-retry
        // predispatch journal as every other terminal detach route; it never
        // dispatches after a failed post-detach counter snapshot.
        match self.open_terminal_journal(context, terminal_exports) {
            Ok(()) => {
                if let Some((records, malformed)) = drained {
                    if malformed != 0 {
                        errors.push("malformed discovery record during pre-arm retirement".into());
                    }
                    self.retain_terminal_batch(records, complete, malformed)?;
                }
                let mut no_additions = false;
                let mut closure = PauseClosure::new(false);
                if let Err(error) = self.dispatch_terminal_batch(
                    session,
                    &mut no_additions,
                    pending_views,
                    &mut closure,
                ) {
                    errors.push(format!("pre-arm retirement accounting failed: {error:#}"));
                }
            }
            Err(error) => {
                errors.push(error.to_string());
                if let Err(error) = self.loader_registry.remove(context) {
                    errors.push(error);
                }
            }
        }
        bail!(errors.join("; "))
    }

    /// The capacity refusal when the owned-child reserve holds the
    /// remaining loader contexts from this view: under owned runs,
    /// non-child members stop at 248 so the direct child's exec chain
    /// keeps 8 for its own re-arms. `None` for the child itself and
    /// outside owned runs (they draw to 256). The refusal names the
    /// reserve, distinct from total exhaustion: contexts remain, held
    /// for the child.
    pub(super) fn loader_reserve_refusal(&self, view_id: ProcessViewId) -> Option<String> {
        use crate::discovery::loader::{
            LOADER_CHILD_RESERVE_REASON, MAX_LOADER_CONTEXTS, OWNED_CHILD_CONTEXT_RESERVE,
        };
        if self.owned_run_pid.is_none() || !matches!(self.scope, Scope::Cgroup { .. }) {
            return None;
        }
        if self.owned_run_view(view_id) {
            return None;
        }
        if self.loader_registry.allocated_contexts()
            >= MAX_LOADER_CONTEXTS - OWNED_CHILD_CONTEXT_RESERVE
        {
            return Some(LOADER_CHILD_RESERVE_REASON.into());
        }
        None
    }

    /// Whether the ownership gate in `arm_loader_or_partial` keeps this view
    /// unarmed: in a multi-process scope, a view that owns no provider module
    /// and no pin claim stays exploratory.
    pub(super) fn loader_arming_gated(&self, view_id: ProcessViewId) -> bool {
        // The owned run child is the one named generation: it always
        // arms, even provider-free under the run-tree cgroup scope, so
        // the pause follows its exec chain as it did when runs were
        // exact-PID captures. Every other provider-free member view
        // stays exploratory.
        if self.owned_run_view(view_id) || self.getter_loader_views.contains(&view_id) {
            return false;
        }
        // Owned run-tree members all arm (E1): the run owns the whole
        // tree and short-lived descendants dlopen between frame passes,
        // so every member's loader hook must be live to catch first
        // use; the hook's record then drives the rescan that learns the
        // file. Contexts stay finite (256 lifetime IDs with their
        // honest exhaustion gap); user cgroup and system scopes keep
        // exploration.
        if self.owned_run_pid.is_some() && matches!(self.scope, Scope::Cgroup { .. }) {
            return false;
        }
        self.admits_generations() && !self.view_owns_provider(view_id)
    }

    pub(super) fn arm_loader_or_partial(
        &mut self,
        position: usize,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<bool> {
        // Ownership-gated arming (Package C): loader contexts are finite
        // slot IDs (256 live; freed slots recycle under pressure with
        // fresh incarnations, see
        // `loader_registry_reuses_freed_slots_and_retires_contexts`)
        // backing event-driven tracking, so in multi-process scopes
        // they are spent only where a provider is owned. Provider-free
        // views stay unarmed and
        // exploratory: rotation polls them within the exploration bound,
        // and a polling rescan that finds a provider upgrades the view to
        // owned and arms it then. Pid scope always arms: the one named
        // generation is the capture, not exploration. So does the owned
        // run child's view under any scope (see `loader_arming_gated`).
        // The skip is silent like NotArmable — the exploration envelope is
        // stated, not a per-capture loss — and unrecorded, so gated views
        // never inflate the `unavailable` aggregate.
        let view_id = self.views[position].id();
        if self.loader_arming_gated(view_id) {
            return Ok(false);
        }
        // This attempt consumes any prior deferred re-arm mark for the view;
        // only a fresh `Deferred` outcome below re-arms it. Without this a
        // stale mark would retry forever after the re-arm resolved another
        // way (success or ordinary failure on a retained entry, whose
        // ordinary re-queues leave existing fields untouched).
        let pid = self.views[position].pid();
        if let Some(request) = self.refresh_queue.get_mut(&pid)
            && request.deferred_rearm == Some(view_id)
        {
            request.deferred_rearm = None;
        }
        self.loader_arms = self.loader_arms.saturating_add(1);
        let named = matches!(self.scope, Scope::Pid(_));
        let result = self.arm_loader_for_view(position, session, additions_allowed, pending_views);
        let generation_valid = self
            .views
            .get(position)
            .is_some_and(|view| view.id() == view_id && view.still_the_same());
        #[cfg(test)]
        let generation_valid =
            generation_valid && !std::mem::take(&mut self.lose_generation_after_arm_for_test);
        let outcome = match loader_arm_outcome(generation_valid, result) {
            // A group in its final exit fails its arm reads (`ENOENT` on
            // its executable or mappings) while its pidfd is not yet
            // ready. It can never load anything again, so the failure is
            // the process ending, not a refused arm: no record and no gap,
            // exactly like a gone executable. A failure naming a
            // capture-wide budget stop is the capture's limit and stays.
            LoaderArmOutcome::OrdinaryFailure(ref error)
                if !self.loader_view_has_live_context(view_id)
                    && !crate::discovery::scan::names_capture_budget_stop(&format!(
                        "{error:#}"
                    ))
                    && self.original_ending(view_id) =>
            {
                self.invalidate_causal_timing();
                LoaderArmOutcome::NotArmable
            }
            outcome => outcome,
        };
        #[cfg(test)]
        self.record_arm_outcome(view_id, Some(pid), Self::arm_outcome_kind(&outcome));
        // NotArmable views stay out of the loader aggregate entirely: no
        // record, so they never inflate the `unavailable` count. So does a
        // generation lost to an expected exit when no context bound: the
        // dead view can never produce a future loader hit, and its
        // retirement (or the descendant gap, when unmatched) already
        // accounts the exit, so recording it unbound would file a
        // `loader_discovery` gap for loads that cannot exist. The aggregate
        // stays silent exactly when the skip accounting does
        // (`mark_generation_change` on an exited original). A context that
        // bound before the exit still records, as does any generation loss
        // the exit does not explain. So does a deferred arm stay
        // unrecorded: binding was never attempted, so no context exists
        // to classify; the re-arm records honestly. Every other outcome
        // records exactly as today.
        let not_armable = matches!(
            outcome,
            LoaderArmOutcome::NotArmable
                | LoaderArmOutcome::GenerationLost {
                    failure: Some(LoaderArmFailure::NotArmable),
                    ..
                }
        );
        let lost_to_expected_exit = matches!(outcome, LoaderArmOutcome::GenerationLost { .. })
            && (self.original_exited(view_id) || self.original_ending(view_id))
            && !self.loader_view_has_live_context(view_id);
        let deferred = matches!(
            outcome,
            LoaderArmOutcome::Deferred { .. }
                | LoaderArmOutcome::GenerationLost {
                    failure: Some(LoaderArmFailure::Deferred { .. }),
                    ..
                }
        );
        if !not_armable && !lost_to_expected_exit && !deferred {
            self.record_loader_arm(view_id, false);
        }
        match outcome {
            LoaderArmOutcome::NotArmable => Ok(false),
            LoaderArmOutcome::Deferred { changed } => {
                // The arm was denied before any binding was attempted,
                // so — like an H-1 frame deferral — the next frame
                // rescans and arms it, with no record. No frame note:
                // this is per-view scheduling, not frame exhaustion,
                // and the tick's U-07 sweep notes none either.
                // (`generation_valid` held, so `position` still names
                // this view.)
                self.stamp_deferred_rearm(view_id);
                Ok(changed)
            }
            LoaderArmOutcome::Changed(changed) => Ok(changed),
            LoaderArmOutcome::OrdinaryFailure(error) => {
                self.invalidate_causal_timing();
                self.mark_partial("live loader arming", &format!("{error:#}"));
                Ok(false)
            }
            LoaderArmOutcome::Invariant(error) => Err(error),
            LoaderArmOutcome::GenerationLost { changed, failure } => {
                // A deferral that also lost the generation owes the same
                // re-arm: binding was never attempted, so the next pass
                // rescans and arms it. No stamp for a loss the exit
                // already accounts: a dead view with no live context can
                // never produce a future loader hit.
                if matches!(failure, Some(LoaderArmFailure::Deferred { .. }))
                    && !lost_to_expected_exit
                {
                    self.stamp_deferred_rearm(view_id);
                }
                self.queue_stale_views(&[view_id].into_iter().collect(), pending_views);
                self.mark_generation_change(
                    view_id,
                    "live loader arming",
                    "the process generation changed before the loader-arm postcheck",
                );
                // `generation_valid` is false for an exit and a replacement
                // alike; the retained pin tells them apart, as it does for
                // `queue_retirement`, which already queued an expected removal.
                let exited = self.original_exited(view_id);
                match failure {
                    Some(LoaderArmFailure::Invariant(error)) => Err(error),
                    _ if named && exited => Ok(changed),
                    Some(LoaderArmFailure::Ordinary(error)) if named => Err(error),
                    _ if named => {
                        bail!("the named process generation changed during loader arming")
                    }
                    _ => Ok(changed),
                }
            }
        }
    }

    /// Pin omissions proven healed at capture end, published as notes.
    pub(crate) fn settled_pin_omission_notes(&self) -> &[render::PinOmissionNote] {
        &self.capture_facts.settled_pin_omission_notes
    }

    /// The typed healing proof for one omission window, from canonical
    /// committed-state observations only — a live-candidate commit, a
    /// projection merge over committed state, or the final settle, never
    /// an uncommitted candidate store (and no end-state plan rows:
    /// retired rows leave the live plan). The window proves healed when
    /// such an observation saw the baseline file re-pinned after the
    /// omission with exactly the same full opened identity
    /// (like-for-like timing key: maps key, held-fd identity, content
    /// digest), that identity never wavered (stable row key, no
    /// same-key divergence, clean continuity sets), and no per-module
    /// loss surface moved (mid-window latch plus last-seen entries and
    /// the sticky history surfaces). `None` keeps the skip.
    pub(super) fn pin_omission_proof(
        &self,
        window: &PinOmissionWindow,
        settled_ns: u64,
    ) -> Option<render::PinOmissionNote> {
        // The rejoin must equal the baseline exactly: a same-key file
        // with changed bytes (or a touch, which moves ctime) never
        // proves the same object. Dropped-slot windows need both files.
        let (rejoin, rejoined_ns) = match (&window.baseline, &window.rejoined) {
            (OmissionBaseline::Identity(identity), Some(rejoin)) if rejoin.timing == *identity => {
                (rejoin, rejoin.ns)
            }
            (OmissionBaseline::DroppedSlot { slot, module }, Some(rejoin))
                if rejoin.timing == *slot =>
            {
                let module_rejoin = window.module_rejoined.as_ref()?;
                if module_rejoin.timing != *module {
                    return None;
                }
                (rejoin, rejoin.ns.max(module_rejoin.ns))
            }
            _ => return None,
        };
        if !window.key_stable {
            return None;
        }
        if window.loss_moved {
            return None;
        }
        if window.identity_diverged {
            return None;
        }
        // Continuity on every baseline file: an identity the pins
        // registry refused, superseded or left ambiguous cannot prove
        // sameness.
        let mut baseline_keys = vec![rejoin.timing.maps_key()];
        if let OmissionBaseline::DroppedSlot { module, .. } = &window.baseline {
            baseline_keys.push(module.maps_key());
        }
        for key in baseline_keys {
            if self.pinned.rejects(key)
                || self.pinned.supersedes(key)
                || self.pinned.key_is_ambiguous(key)
            {
                return None;
            }
        }
        if window.last_seen_entries_skipped != window.entries_skipped {
            return None;
        }
        let history = self.capture_facts.visible_history();
        let skips_now: BTreeMap<DecodedOccurrence, Skipped> = history
            .skips
            .iter()
            .filter(|(occurrence, _)| occurrence.module() == window.provenance.module_id)
            .map(|(occurrence, skip)| (occurrence.clone(), skip.clone()))
            .collect();
        if skips_now != window.history_skips {
            return None;
        }
        let refused_now = history.refusals.get(&window.provenance.module_id).cloned();
        if refused_now != window.refusal {
            return None;
        }
        let lowered_now = history.lowerings.get(&window.provenance.module_id).cloned();
        if lowered_now != window.lowering {
            return None;
        }
        // A failed clock reads 0; the note's stamps must be present and
        // ordered, else the capture oracle would reject the document.
        if window.omitted_ns == 0 || rejoined_ns == 0 || settled_ns == 0 {
            return None;
        }
        if !(window.omitted_ns <= rejoined_ns && rejoined_ns <= settled_ns) {
            return None;
        }
        Some(render::PinOmissionNote {
            kind: render::PIN_OMISSION_NOTE_KIND,
            path: window.provenance.path.clone(),
            dev: (
                rejoin.timing.maps_key().device.major,
                rejoin.timing.maps_key().device.minor,
            ),
            ino: rejoin.timing.maps_key().inode,
            sha256: rejoin.timing.sha256().to_string(),
            omitted_ns: window.omitted_ns,
            rejoined_ns,
            settled_ns,
            duration_ns: rejoined_ns.saturating_sub(window.omitted_ns),
            module_entries_skipped_at_omission: window.entries_skipped.len(),
            module_entries_skipped_at_settle: window.last_seen_entries_skipped.len(),
            module_history_skips_at_omission: window.history_skips.len(),
            module_history_skips_at_settle: skips_now.len(),
            module_refused_at_omission: window.refusal.is_some(),
            module_refused_at_settle: refused_now.is_some(),
            module_lowered_at_omission: window.lowering.is_some(),
            module_lowered_at_settle: lowered_now.is_some(),
        })
    }

    /// A per-view loader-arm step could not complete. An ending group is
    /// not armable — silent and unrecorded, like a gone executable — and
    /// anything else is a disclosed arming gap.
    pub(super) fn loader_arm_gap(
        &mut self,
        view: ProcessViewId,
        reason: &str,
    ) -> std::result::Result<bool, LoaderArmFailure> {
        if !crate::discovery::scan::names_capture_budget_stop(reason) && self.original_ending(view)
        {
            self.invalidate_causal_timing();
            return Err(LoaderArmFailure::NotArmable);
        }
        self.mark_partial("live loader arming", reason);
        // Test-only: this loss returns `Ok`, so the per-attempt outcome
        // trace alone would call it benign. Record the failure kind
        // here; unlike the skip row, the trace does not dedupe, so
        // repeated identical gaps stay visible.
        #[cfg(test)]
        {
            let pid = self
                .views
                .iter()
                .find(|live| live.id() == view)
                .map(|live| live.pid());
            self.record_arm_outcome(view, pid, ArmOutcomeKind::OrdinaryFailure);
        }
        Ok(false)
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

    /// Re-runs per-object held-fd checks on pre-arm watched objects and
    /// publishes fresh `pinned_object_changed` brackets (R2-D1-8). Returns
    /// the newly changed object ids (sticky: already-reported objects are
    /// not returned again). An `fstat` failure records nothing here — the
    /// attach path's global check is the backstop that surfaces it.
    pub fn refresh_prearm_object_changes(&mut self) -> Vec<PinnedObjectId> {
        self.refresh_prearm_object_changes_inner(false)
    }

    /// Held-FD change poll shared by mid-capture refreshes and terminal
    /// close. Under an unknown terminal stop (`unknown_stop`) a newly
    /// detected change still ends the watch with its exact bracket, but
    /// the coverage end stays unknown: the detection ran in the blind
    /// tail after the stop (packet 6.13 round-4, re-audit finding 1).
    /// Watches already closed before the stop keep their first end either
    /// way.
    pub(super) fn refresh_prearm_object_changes_inner(
        &mut self,
        unknown_stop: bool,
    ) -> Vec<PinnedObjectId> {
        let ids: Vec<PinnedObjectId> = self.prearm.watches().keys().copied().collect();
        let mut newly = Vec::new();
        for id in ids {
            match self.pinned.check_object_unchanged(id) {
                Ok(true) => {}
                Ok(false) => {
                    let bracket = self.pinned.change_bracket(id);
                    if let Some(watch) = self.prearm.get_mut(id) {
                        let was_ended = watch.is_ended();
                        match bracket {
                            Some(bracket) if unknown_stop => {
                                watch.note_object_changed_unknown_stop(bracket)
                            }
                            Some(bracket) => watch.note_object_changed(bracket),
                            // Detected but the clock never yielded the
                            // bounds: the end is still disclosed, only its
                            // instants are not.
                            None => {
                                // Under an unknown stop the terminal
                                // detection ran in the blind tail: disclose
                                // the end, never a bound sampled past it.
                                let bound = if unknown_stop {
                                    None
                                } else {
                                    crate::attach::monotonic_ns()
                                };
                                watch.end(crate::render::PrearmWatchEnd::ObjectChanged, bound)
                            }
                        }
                        if !was_ended {
                            newly.push(id);
                        }
                    }
                }
                Err(_) => {}
            }
        }
        if !newly.is_empty() {
            self.retire_prematurely_ended_watch_slots();
            self.rerender_prearm_watches();
        }
        newly
    }

    /// Re-renders current watch intervals into the discovery records after
    /// a transition. Records whose modules left the plan keep their last
    /// rendered state; attach keys are never touched here (assembly owns
    /// them).
    pub(super) fn rerender_prearm_watches(&mut self) {
        let objects: BTreeMap<plan::ModuleId, PinnedObjectId> = self
            .plan
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        for record in &mut self.discovery.modules {
            if let Some(object) = objects.get(&record.id) {
                record.watch = self.prearm.get(*object).map(|watch| watch.render());
            }
        }
    }

    /// Records the capture's scope start (the `run` path overrides the
    /// discover-entry instant with its pre-spawn instant).
    pub(crate) fn set_scope_start_ns(&mut self, scope_start_ns: Option<u64>) {
        self.prearm.set_scope_start_ns(scope_start_ns);
    }

    /// Whether this capture holds any pre-arm watch (packet 6.13): only
    /// `watch` transitions need one — generic attach/window assembly runs
    /// with or without watches.
    pub(crate) fn has_prearm_watches(&self) -> bool {
        !self.prearm.is_empty()
    }

    /// Evaluates every pre-arm watch against current link facts: unarmed
    /// watches arm when their declared set links, armed watches verify
    /// their links stay up, and watched objects are change-polled. The
    /// capture-end path drives this; mid-capture tick driving is a
    /// precision follow-up (end evaluation is conservative-correct:
    /// stamps are historical facts, and unverified links truncate at the
    /// arm instant).
    #[cfg(test)]
    pub(crate) fn refresh_prearm_liveness(
        &mut self,
        session: &impl EngineSession,
        now: Option<u64>,
    ) {
        if self.prearm.is_empty() {
            return;
        }
        let ids: Vec<PinnedObjectId> = self.prearm.watches().keys().copied().collect();
        for id in ids {
            let links = self.declared_links(id, session);
            if let Some(watch) = self.prearm.get_mut(id) {
                watch.evaluate_arm(&links);
                watch.verify_links(&links, now);
            }
        }
        self.refresh_prearm_object_changes();
        self.rerender_prearm_watches();
    }

    /// Health-gated liveness refresh for terminal close (packet 6.13
    /// round-2, F2): watches whose terminal health is already dirty verify
    /// link presence without advancing `last_verified_ns`, so a later
    /// health truncation closes at the last proven-clean bound instead of
    /// riding a link-only snapshot to the stop. Under an unknown stop
    /// (`now` is `None`) a newly detected object change still ends its
    /// watch with the exact bracket, but the coverage end stays unknown
    /// (round-4, re-audit finding 1).
    pub(super) fn refresh_prearm_liveness_gated(
        &mut self,
        session: &impl EngineSession,
        now: Option<u64>,
        health_clean_by_object: &BTreeMap<PinnedObjectId, bool>,
        global_clean: bool,
    ) {
        if self.prearm.is_empty() {
            return;
        }
        let ids: Vec<PinnedObjectId> = self.prearm.watches().keys().copied().collect();
        for id in ids {
            let links = self.declared_links(id, session);
            if let Some(watch) = self.prearm.get_mut(id) {
                watch.evaluate_arm(&links);
                let clean = health_clean_by_object
                    .get(&id)
                    .copied()
                    .unwrap_or(global_clean);
                watch.verify_links(&links, if clean { now } else { None });
            }
        }
        self.refresh_prearm_object_changes_inner(now.is_none());
        self.rerender_prearm_watches();
    }

    /// Finalizes the live witness after a successful start (§6.2): the
    /// driver verdict's slots key to watched objects by pin identity.
    /// Owned `run` sessions drop the witness without a verdict (inert);
    /// no live witness (or a dropped one) is a no-op.
    pub(super) fn finalize_prearm_witness(&mut self, owned_run: bool) {
        let live = self.prearm_witness_live.take();
        let Some(live) = live else {
            return;
        };
        let Some(verdict) = live.finalize(owned_run) else {
            return;
        };
        self.prearm_witness = Some(Self::map_verdict_slots_to_objects(
            self.prearm.watches(),
            &self.pinned,
            &verdict,
        ));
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

    /// Loader-arm attempts driven by inventory.
    pub fn loader_arms(&self) -> u64 {
        self.loader_arms
    }

    /// A bounded snapshot of committed hooks backed by this Session's exact
    /// link and the current retained loader. It proves no loader-hit timing.
    pub(crate) fn active_loader_hook_count(&mut self, session: &dyn EngineSession) -> usize {
        let contexts: Vec<_> = self
            .loader_registry
            .attached_contexts()
            .map(|(id, _)| id)
            .collect();
        let mut count = 0;
        for id in contexts {
            let context = self
                .loader_registry
                .context(id)
                .expect("a retained attached context");
            let spec = context.spec.clone();
            let cookie = context.cookie;
            let Some(position) = self.views.iter().position(|view| view.id() == spec.view) else {
                continue;
            };
            if self.retirement_intents.contains_key(&spec.view)
                || !self.views[position].still_the_same()
                || !self
                    .pinned
                    .view_claims(spec.view)
                    .is_some_and(|claims| claims.pins.contains(&spec.loader))
                || !self.pinned.object_unchanged(spec.loader).unwrap_or(false)
                || !session.has_dynamic_loader(id, spec.loader, spec.hook.file_offset, cookie)
            {
                continue;
            }
            let Ok(Some(locator)) = Self::loader_locator(&self.views[position], &mut self.budget)
            else {
                continue;
            };
            let pin_key = self.pinned.summary(spec.loader).map(|loader| loader.key);
            let loader_file = self.pinned.file_for(spec.loader);
            let keys_agree = match (pin_key, loader_file) {
                (Some(pin_key), Some(file)) => loader_pin_matches_locator(
                    pin_key,
                    locator.authority.loader_key,
                    file,
                    &mut self.budget,
                    &KernelSelfMappingProbe,
                ),
                _ => false,
            };
            let valid = keys_agree
                && loader_file.is_some_and(|file| {
                    FileSnapshot::read(file).ok().as_ref()
                        == Some(&locator.authority.interpreter_file)
                })
                && unique_mapping_for_offset(&locator.authority.loader_maps, spec.hook.file_offset)
                    .is_ok_and(|current| {
                        spec.mapping
                            .as_ref()
                            .is_none_or(|expected| current == *expected)
                    });
            // Agreeing current snapshots cannot replace the original retained pin.
            if valid
                && self.views[position].still_the_same()
                && self.pinned.object_unchanged(spec.loader).unwrap_or(false)
            {
                count += 1;
            }
        }
        count
    }

    /// Private-loader transport failures as finite aggregate counters only.
    pub fn loader_failures(&self) -> (u64, u64) {
        (
            self.loader_registry.discovery_truncated(),
            self.loader_registry.context_failures(),
        )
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

/// Baseline identity for one omission window: the last proven full
/// opened identity observed for the window's file before the omission.
/// The rejoin must equal it exactly, like-for-like
/// ([`PinnedTimingKey`]: maps key, held-fd identity, content digest),
/// so a same-device/same-inode file with changed bytes never settles.
#[derive(Debug, Clone)]
pub(super) enum OmissionBaseline {
    /// No baseline was observable at filing (the file was never pinned
    /// before the omission): sameness is unprovable, so the skip stands
    /// permanently. Never settles, by design.
    Unprovable,
    /// One file to re-observe: a module's (S1/S2/S3-module via the
    /// module registry, S4 via the committed pins) or an orphan slot's
    /// own (S5 via the committed slot pin).
    Identity(PinnedTimingKey),
    /// A pin-bearing slot dropped with its module (hg F2 subtype): the
    /// slot's live pin at filing plus the publisher module's baseline.
    /// Both files prove separately; module healing alone never settles
    /// the slot-object skip.
    DroppedSlot {
        slot: PinnedTimingKey,
        module: PinnedTimingKey,
    },
}

/// One Engine-minted exec rearm: a single refresh request's matched owner
/// whose rescan re-accepted the same static targets, lowered into the
/// existing detach/replace transaction because PID-bound links may be dead
/// while still recorded as attached. Global scopes carry no forced slots;
/// their marker settles with the accepted context/ordinary-delta refresh.
/// Minted only inside `Engine` from one selected request plus actual
/// custody/scope/target preparation; consumed
/// by the candidate path. No public scalar constructor, `Clone`, `Default`,
/// serialized form, or authority booleans.
pub(super) struct PreparedExecRearm {
    pub(super) view: ProcessViewId,
    pub(super) serial: u64,
    pub(super) slots: Vec<plan::Slot>,
    pub(super) preservation: Option<crate::attach::PreservationReceipt>,
    pub(super) completed: Option<crate::attach::CompletedRearmReceipt>,
}

pub(super) struct PreparedPreservation {
    pub(super) view: ProcessViewId,
    pub(super) serial: u64,
    pub(super) receipt: crate::attach::PreservationReceipt,
}

pub(super) struct PreparedCompletedRearm {
    pub(super) view: ProcessViewId,
    pub(super) serial: u64,
    pub(super) receipt: crate::attach::CompletedRearmReceipt,
}

/// Transient baseline for one loader transaction, never a second retained
/// history cache. Only stationary accepted publication may seed/carry a plan.
pub(super) struct LoaderPlanProof {
    pub(super) revision: u64,
    pub(super) published_plan: plan::AttachPlan,
    pub(super) discovery: render::DiscoveryEvidence,
}

/// Shared floor for synthetic test PIDs: above the 64-bit PID_MAX_LIMIT
/// (4,194,304), so no real process ID can ever collide with the fake
/// range no matter where the host PID allocator sits.
#[cfg(test)]
pub(crate) const FAKE_PID_FLOOR: u32 = 5_000_000;

/// One pre-release attachment, activated by the owned executable's post-exec
/// identity check. Clean, ordered lifecycle transport identifies its first
/// EXEC; PID/executable identity alone never authorizes skipping a refresh.
#[derive(Clone, Copy)]
pub(super) struct OwnedInitialExec {
    pub(super) view: ProcessViewId,
    pub(super) context: LoaderContextId,
    pub(super) revalidated: bool,
}

pub(super) struct ScanView<'a> {
    pub(super) modules: Vec<&'a ScannedModule>,
    pub(super) agrees: bool,
}

/// Capture-local opened object and file offset for every entry the scan decoded.
#[cfg(test)]
pub(super) fn scanned_targets(
    modules: &[&ScannedModule],
    pinned: &PinnedObjects,
) -> Option<BTreeSet<(PinnedObjectId, u64)>> {
    scanned_targets_without(modules, pinned, &BTreeSet::new())
}

/// Scans one process and pins every object the scan named. The scan's own skips and
/// the pinning skips are printed rather than dropped: a module the observer could
/// see but not read is exactly the gap an operator needs to know about.
/// Test-only convenience: production callers use [`scan_and_pin_with`] so the
/// completeness flag survives (view-collapse fix1c needs it for shape coverage).
#[cfg(test)]
pub(super) fn scan_and_pin(
    view: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
    broad_admit: bool,
    stage: &mut crate::timing::StageTimings,
) -> Result<(Vec<ScannedModule>, PinnedObjects)> {
    scan_and_pin_with(
        view,
        hints,
        hooks,
        budget,
        counters,
        broad_admit,
        stage,
        &mut TeardownDeferralBudget::new(),
        None,
        scan_process_view,
        None,
        Filing::Untracked,
    )
    .map(|(modules, pins, _)| (modules, pins))
}

/// Pin refusals that come from the target process's own namespace, root
/// or mappings: the parts an exiting process tears down.
pub(super) const ENDING_PIN_REFUSAL_PREFIXES: [&str; 7] = [
    "cannot identify process mount namespace",
    "process mount namespace changed during discovery",
    "opening object within retained target root",
    "mapping identity unavailable",
    "the target mount table is unreadable",
    "cold member ",
    "cold process ",
];

/// Whether a skip from a scan of a group already ending at scan start is
/// that ending rather than a gap: only a per-process acquisition refusal
/// (a refused memory scan, or a pin refused on the process's namespace,
/// root or mappings). A pin wait is the handle budget's control signal,
/// a capture-wide budget stop is the capture's own limit, and every other
/// skip (an unnormalizable path, a file-level identity refusal) does not
/// depend on the process being alive, so all of those stay.
pub(super) fn skip_is_ending_refusal(skip: &Skipped) -> bool {
    if skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
        || crate::discovery::scan::names_capture_budget_stop(&skip.reason)
    {
        return false;
    }
    skip.reason.starts_with("memory scan refused: ")
        || skip.reason.contains("(map_files fallback: ")
        || ENDING_PIN_REFUSAL_PREFIXES
            .iter()
            .any(|prefix| skip.reason.starts_with(prefix))
}

/// Generation/exit wordings a memory scan files when its target group
/// exits between two checks of the scan bracket: the `run_while_same`
/// generation errors (`process.rs`) at the initial maps acquisition, the
/// mem-open gate and the final maps re-read, and the original-exit
/// findings of proc-directory acquisition and warm filesystem
/// identification (`process.rs`, `view_filesystem.rs`). Each reaches the
/// engine wrapped once in its `memory scan refused` bracket refusal (the
/// mem-open gate double-wraps). Deliberately absent: the reuse crossing
/// (`proc acquisition crossed a process generation change` proves a live
/// new generation holds the pid), mapping changes, empty or malformed
/// snapshots, and every budget stop — none of those is an exit finding,
/// so they stay loud whatever the pin proves.
pub(super) const MID_SCAN_EXIT_RACE_DETAILS: [&str; 6] = [
    "process generation changed before target access",
    "process generation changed during target access",
    "original process exited before proc acquisition",
    "original process exited during proc acquisition",
    "original process exited while proc identity was read",
    "original process exited while its filesystem was identified",
];

/// Whether a scan skip is a mid-scan exit race: a `memory scan refused`
/// refusal whose detail names the target group's exit between two scan
/// checks. Candidates only — the silence proof decides.
pub(super) fn skip_is_mid_scan_exit_refusal(skip: &Skipped) -> bool {
    skip.reason.starts_with("memory scan refused: ")
        && MID_SCAN_EXIT_RACE_DETAILS
            .iter()
            .any(|detail| skip.reason.contains(detail))
}

/// Whether the view's original thread group provably exited during its
/// scan: the shared whole-group proof
/// ([`process::whole_group_proven_exited`]), evaluated lazily and once
/// after the scan. A reused pid, an exec, live members, an unresolved
/// member walk, an exhausted proof budget, a transient check failure and
/// an unprovable pin all read false and stay loud. Empty `/proc` maps
/// never prove an exit here: a zombie leader shows empty maps while its
/// members are alive.
pub(super) fn mid_scan_exit_proven(view: &ProcessView) -> bool {
    process::whole_group_proven_exited(view)
}

/// A teardown in flight: the leader is `PF_EXITING`-not-zombie, so the
/// census is unproven now but will prove once the page teardown lands.
/// Holds the scan's refusals and its mem-`gone` latch across one bounded
/// wait (lightweight exit polling, then the shared whole-group proof
/// once), so a large child killed mid-scan files no loud gap. Returns
/// whether the re-proof proves the exit; live groups never enter (their
/// leader carries no `PF_EXITING`) and stay loud without waiting.
///
/// The wait charges the pass's shared [`TeardownDeferralBudget`] (at most
/// its remaining allowance; exhausted means no wait, loud as before) and
/// breaks early on the operator stop flag or a capture-budget stop.
/// Pidfd pins wait via one timed `wait_ready` (immediate wake); fallback
/// pins keep the stat poll.
pub(super) fn teardown_wait_and_reprove(
    view: &ProcessView,
    teardown: &mut TeardownDeferralBudget,
    budget: &CaptureWorkBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> bool {
    use std::time::{Duration, Instant};
    // The page-teardown window scales with touched memory (~160 ms at
    // 1 GiB, ~520 ms at 4 GiB on 7.0.0-43): the pass's shared 1 s budget
    // covers ordinary sizes with margin. When spent, skip the wait and run
    // the proof once unproven — loud as before.
    let allowed = teardown.remaining();
    if allowed.is_zero() {
        return process::whole_group_proven_exited(view);
    }
    // A stop already set, or a budget already stopped, before the wait:
    // skip it (the excuse will be false anyway, so the wait would only
    // delay a loud record that is already decided).
    if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        || budget.stopped_reason().is_some()
    {
        return process::whole_group_proven_exited(view);
    }
    let start = Instant::now();
    let deadline = start + allowed;
    let pid = view.pid();
    let cancelled = || {
        cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
            || budget.stopped_reason().is_some()
    };
    // Pidfd pins: one timed wait per slice (immediate wake on exit), so no
    // 10 ms sleep-poll churn. Fallback pins (no pidfd): the stat poll.
    if view.retained_pin().pidfd().is_ok() {
        loop {
            if view.original_exited() == Ok(true)
                || crate::process::process_is_zombie(pid)
                || crate::process::process_proven_exited(pid)
                || cancelled()
            {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let slice = (deadline - now).min(Duration::from_millis(50));
            match view.retained_pin().wait_ready(Some(slice)) {
                Ok(true) => break,
                Ok(false) => continue,
                // A poll error (other than the pidfd itself vanishing, which
                // the exit checks above already cover) ends the wait: run the
                // proof once rather than spinning on a refusing kernel.
                Err(_) => break,
            }
        }
    } else {
        loop {
            if view.original_exited() == Ok(true)
                || crate::process::process_is_zombie(pid)
                || crate::process::process_proven_exited(pid)
                || cancelled()
            {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    teardown.consume(start.elapsed());
    process::whole_group_proven_exited(view)
}

/// One scan plus its pins plus its shape proof: the modules, the pins,
/// the completeness verdict, the negative examined-file evidence, and
/// the provider `.so`-set of the scan's own initial maps.
pub(super) type ScanProofResult = (
    Vec<ScannedModule>,
    PinnedObjects,
    bool,
    Vec<ExaminedObject>,
    BTreeSet<ObjectKey>,
);

/// Records one scan or pin skip as a counted gap of this scan.
pub(super) fn record_scan_skip(counters: &mut DiscoveryCounters, skipped: Skipped) {
    counters.noise.note_skip(&skipped.subject, &skipped.reason);
    attribution::note(&skipped);
    counters.object_skips.push(skipped);
}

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

/// One pid's exact provider `.so`-set: the shape key selection groups
/// by and shape coverage matches against. Shared by the sweep-time
/// grouping above and the scan-time examination check below, so both
/// speak the same key space (never decoded provider modules alone).
pub(super) fn shape_key(entries: &[MapEntry]) -> BTreeSet<ObjectKey> {
    entries
        .iter()
        .filter(|entry| is_provider_mapping(entry))
        .map(ObjectKey::of)
        .collect()
}

/// True when `{proc_root}/<pid>/maps` reads zero bytes: no user
/// mappings. Fail-closed (false) on any open or read error.
pub(super) fn maps_is_empty(proc_root: &Path, pid: u32) -> bool {
    let mut file = match std::fs::File::open(proc_root.join(pid.to_string()).join("maps")) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut byte = [0u8; 1];
    matches!(std::io::Read::read(&mut file, &mut byte), Ok(0))
}

/// Freshness-tiered deep-scan selection for multi-pass inventory: groups
/// holding at least one never-scanned pid come first (rarity-ordered),
/// then all-scanned groups (rarity-ordered), each represented by its
/// lowest never-scanned member. A newcomer group ranked below the
/// pure-rarity cut is still selected once earlier passes scanned the
/// incumbents, so a stable sweep cannot starve it across passes. With
/// nothing scanned this agrees with rarity selection exactly.
/// Under-cap members order by the pass cursor: never-attempted first,
/// then cut-short retries, then demoted members, then examined ones —
/// so a budget cut lands on already-examined members first and the
/// refused tail retries first next pass.
pub(crate) fn select_fresh_first_candidates(
    sweep: &[(u32, Vec<MapEntry>)],
    max_pids: usize,
    tiers: &crate::discovery::scan_pass::MemberTiers,
) -> Vec<u32> {
    if sweep.len() <= max_pids {
        return tiers.order_under_cap(&sweep.iter().map(|(pid, _)| *pid).collect::<Vec<_>>());
    }
    let scanned = tiers.scanned_equivalent();
    // Same exact-maps grouping and census as rarity selection.
    let mut groups: BTreeMap<BTreeSet<ObjectKey>, Vec<u32>> = BTreeMap::new();
    let mut unmapped: Vec<u32> = Vec::new();
    for (pid, entries) in sweep {
        let key: BTreeSet<ObjectKey> = entries
            .iter()
            .filter(|entry| is_provider_mapping(entry))
            .map(ObjectKey::of)
            .collect();
        if key.is_empty() {
            unmapped.push(*pid);
        } else {
            groups.entry(key).or_default().push(*pid);
        }
    }
    let mut census: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    for (key, members) in &groups {
        for file in key {
            *census.entry(*file).or_default() += members.len();
        }
    }
    let mut ordered: Vec<(BTreeSet<ObjectKey>, Vec<u32>)> = groups.into_iter().collect();
    for (_, members) in &mut ordered {
        members.sort_unstable();
    }
    ordered.sort_by_key(|(key, members)| {
        let min_global = key
            .iter()
            .map(|file| census[file])
            .min()
            .unwrap_or(usize::MAX);
        (min_global, members.len(), members[0])
    });
    unmapped.sort_unstable();
    // `partition` preserves the sorted order within each tier.
    let (fresh_unmapped, stale_unmapped): (Vec<u32>, Vec<u32>) =
        unmapped.into_iter().partition(|pid| !scanned.contains(pid));
    let (fresh_groups, stale_groups): (Vec<_>, Vec<_>) = ordered
        .into_iter()
        .partition(|(_, members)| members.iter().any(|pid| !scanned.contains(pid)));
    fresh_groups
        .into_iter()
        .chain(stale_groups)
        .map(|(_, members)| {
            members
                .iter()
                .copied()
                .find(|pid| !scanned.contains(pid))
                .unwrap_or(members[0])
        })
        .chain(fresh_unmapped)
        .chain(stale_unmapped)
        .take(max_pids)
        .collect()
}

pub(super) fn read_cold_maps_snapshot(
    pid: u32,
    budget: &mut CaptureWorkBudget,
    deadline: std::time::Instant,
) -> Result<Vec<MapEntry>, String> {
    process::with_cold_snapshot_filesystem(pid, budget, deadline, |filesystem, budget| {
        let maps = filesystem.open_maps().map_err(|error| error.to_string())?;
        read_maps_or_refuse(maps, budget, crate::attach::monotonic_ns)
    })
}

/// A scan gap is contradicted only when the capture ends up attaching a full
/// table for the same path. This covers a module that was not mapped and one
/// that was mapped but empty in file-backed data; both can race a later load.
/// Judged by capture end, like §4.12 corroboration. Every other scan loss, and
/// a module that really did stay empty, is untouched.
pub(super) fn scan_gap_this_capture_attached(
    modules: &[plan::ModuleSummary],
    skip: &Skipped,
) -> bool {
    (skip.reason == "not mapped in the target"
        || skip
            .reason
            .contains("no function table was found in its file-backed data"))
        && modules.iter().any(|module| {
            module.path == skip.subject && module.tables.iter().any(|table| table.entries > 0)
        })
}

/// Whether every retained object `module` names — its own file and
/// every table-entry target — still matches its pin. An object with
/// no retained identity has nothing to disprove and passes: only an
/// observed change refuses, never missing evidence.
pub(super) fn scanned_module_objects_unchanged(
    pinned: &PinnedObjects,
    module: &ScannedModule,
) -> bool {
    let own = (module.key, module.path.as_str());
    let entries = module
        .tables
        .iter()
        .flat_map(|table| &table.entries)
        .map(|entry| (entry.object, entry.object_path.as_str()));
    std::iter::once(own).chain(entries).all(|(key, path)| {
        pinned
            .id_for_scanned(module, key, path)
            .is_none_or(|id| pinned.object_unchanged(id) == Ok(true))
    })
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
    let (abi, header_bytes, program_bytes, machine) = match ident[4] {
        1 => (ElfAbi::Ilp32, 52, 32, 3),
        2 => (ElfAbi::Lp64, 64, 56, 62),
        _ => return Err("retained executable has an unsupported ELF class".into()),
    };
    let mut header = vec![0u8; header_bytes];
    read_exact_at(file, &mut header, 0)?;
    if &header[..4] != b"\x7fELF"
        || header[5] != 1
        || header[6] != 1
        || !matches!(little_u16(&header[16..18]), 2 | 3)
        || little_u16(&header[18..20]) != machine
        || little_u32(&header[20..24]) != 1
    {
        return Err("retained executable is not a supported conventional x86 ELF".into());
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

pub(super) fn loader_state_address(
    snapshot: &ElfSnapshot,
) -> std::result::Result<Option<u64>, String> {
    let offset = match snapshot.abi() {
        ElfAbi::Lp64 => 24,
        ElfAbi::Ilp32 => 12,
    };
    snapshot
        .defined_symbol_virtual_address("_r_debug", offset + 4)?
        .map(|address| {
            address
                .checked_add(offset as u64)
                .ok_or_else(|| "loader r_state address overflows u64".to_string())
        })
        .transpose()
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

/// Whether a pinned loader key agrees with a freshly opened locator key
/// across the pre-6.8 overlayfs maps-identity split. The pre-exec pin
/// carries the kernel maps identity on overlayfs while the locator key
/// comes from the opened fd, so a plain comparison refuses the same
/// loader on split kernels. Equal keys accept without consulting the
/// probe; a split accepts only when the kernel renders this exact fd at
/// the pinned maps key, and anything else — including a probe that
/// cannot decide — refuses.
pub(super) fn loader_pin_matches_locator(
    pin_key: ObjectKey,
    locator_key: ObjectKey,
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> bool {
    opened_file_matches_maps(file, locator_key, pin_key, budget, probe)
}

/// The authority re-proof's reading of one self-mapping probe answer: the
/// probed rendering matches the retained pin, it provably does not, or the
/// probe could not decide. Pure mapping (unit-tested), so the
/// `pin_key`/`loader_key` roles cannot drift from the shared bool API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbeSplit {
    Match,
    Mismatch,
    Unknown,
}

/// Map one detailed probe answer against the retained pin key. A split
/// rendering matches only the pin key itself (the bool API's
/// `probed == maps_key`); an agreeing rendering mismatches here because
/// the caller only consults the probe when the keys already differ (the
/// bool API's `false`); an inconclusive probe is unknown, never a
/// mismatch.
pub(super) fn resolve_probe_split(pin_key: ObjectKey, fallback: SelfMappedFallback) -> ProbeSplit {
    match fallback {
        SelfMappedFallback::Split(probed) if probed == pin_key => ProbeSplit::Match,
        SelfMappedFallback::Split(_) | SelfMappedFallback::Agrees => ProbeSplit::Mismatch,
        SelfMappedFallback::Inconclusive => ProbeSplit::Unknown,
    }
}

pub(super) fn unique_mapping_for_offset(
    mappings: &[MapEntry],
    offset: u64,
) -> std::result::Result<MapEntry, String> {
    let mut matches = mappings.iter().filter(|mapping| {
        let len = mapping.end.saturating_sub(mapping.start);
        (mapping.file_offset..mapping.file_offset.saturating_add(len)).contains(&offset)
    });
    let Some(mapping) = matches.next() else {
        return Err("offset does not resolve inside an exact executable mapping".into());
    };
    if matches.next().is_some() {
        return Err("offset resolves inside more than one exact executable mapping".into());
    }
    Ok(mapping.clone())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LoaderAuthority {
    pub(super) executable_file: FileSnapshot,
    pub(super) executable_key: ObjectKey,
    pub(super) executable_maps: Vec<(MapEntry, PathBuf)>,
    pub(super) executable_abi: ElfAbi,
    pub(super) interpreter: PathBuf,
    pub(super) interpreter_file: FileSnapshot,
    pub(super) loader_key: ObjectKey,
    pub(super) loader_path: PathBuf,
    pub(super) loader_maps: Vec<MapEntry>,
}

pub(super) struct LoaderLocator {
    pub(super) authority: LoaderAuthority,
    pub(super) maps: Vec<MapEntry>,
}

#[derive(Debug)]
pub(super) enum OwnedPrearmAttachDisposition {
    Attached,
    Unavailable {
        reason: String,
    },
    Lifecycle {
        producer_exists: bool,
        reason: String,
    },
}

pub(super) fn classify_owned_prearm_attach(
    attach: GenerationMutation<std::result::Result<bool, DynamicLoaderAttachFailure>>,
) -> OwnedPrearmAttachDisposition {
    match attach {
        GenerationMutation::Committed(Ok(true)) => OwnedPrearmAttachDisposition::Attached,
        GenerationMutation::Committed(Err(DynamicLoaderAttachFailure::KernelUnavailable(
            error,
        ))) => OwnedPrearmAttachDisposition::Unavailable {
            reason: format!("{error:#}"),
        },
        GenerationMutation::Committed(Err(error)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: false,
            reason: format!("dynamic loader attachment invariant failed: {error}"),
        },
        GenerationMutation::PrecheckFailed => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: false,
            reason: "the owned executable provenance changed before loader attachment".into(),
        },
        GenerationMutation::PostcheckFailed(Err(error)) => {
            OwnedPrearmAttachDisposition::Lifecycle {
                producer_exists: false,
                reason: format!(
                    "the owned executable provenance changed around failed loader attachment: {error}"
                ),
            }
        }
        GenerationMutation::Committed(Ok(false)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: true,
            reason: "the pre-arm loader context unexpectedly reused an existing producer".into(),
        },
        GenerationMutation::PostcheckFailed(Ok(_)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: true,
            reason: "the owned executable provenance changed around loader attachment".into(),
        },
    }
}

#[derive(Debug)]
pub(super) enum LoaderArmFailure {
    Ordinary(anyhow::Error),
    Invariant(anyhow::Error),
    /// The view was never an arming candidate: no executable (exe readlink
    /// ENOENT) or a static executable (locator None). Silent `Ok(false)`,
    /// no mark, no loader-registry record — retried next tick like any
    /// unarmed view.
    NotArmable,
    /// Binding was never attempted: the loader apply was refused by the
    /// silent proven-exit abort (usually a stale dead sibling in the
    /// shared candidate) or additions already closed, while the view
    /// stayed valid. Silent re-arm next tick, no record — the apply
    /// committed nothing and disclosed nothing, so no context exists to
    /// classify. Carries the apply's `changed` resync signal.
    Deferred {
        changed: bool,
    },
}

impl LoaderArmFailure {
    pub(super) fn ordinary(error: anyhow::Error) -> Self {
        Self::Ordinary(error)
    }

    pub(super) fn invariant(error: anyhow::Error) -> Self {
        Self::Invariant(error)
    }
}

impl From<anyhow::Error> for LoaderArmFailure {
    fn from(error: anyhow::Error) -> Self {
        Self::ordinary(error)
    }
}

pub(super) fn begin_owned_prearm_retirement_with<T>(
    registry: &mut LoaderRegistry,
    context: LoaderContextId,
    registry_attached: bool,
    errors: &mut Vec<String>,
    drain: impl FnOnce() -> Result<T>,
) -> Option<T> {
    let transition = if registry_attached {
        registry.tombstone(context)
    } else {
        registry.cancel_prepared(context)
    };
    if let Err(error) = transition {
        errors.push(error);
    }
    match drain() {
        Ok(drained) => Some(drained),
        Err(error) => {
            errors.push(format!("post-detach discovery drain failed: {error:#}"));
            None
        }
    }
}

pub(super) enum LoaderArmOutcome {
    Changed(bool),
    OrdinaryFailure(anyhow::Error),
    GenerationLost {
        changed: bool,
        failure: Option<LoaderArmFailure>,
    },
    Invariant(anyhow::Error),
    NotArmable,
    Deferred {
        changed: bool,
    },
}

pub(super) fn loader_arm_outcome(
    generation_valid: bool,
    result: std::result::Result<bool, LoaderArmFailure>,
) -> LoaderArmOutcome {
    if !generation_valid {
        let changed = match &result {
            Ok(changed) => *changed,
            Err(LoaderArmFailure::Deferred { changed }) => *changed,
            Err(_) => false,
        };
        return LoaderArmOutcome::GenerationLost {
            changed,
            failure: result.err(),
        };
    }
    match result {
        Ok(changed) => LoaderArmOutcome::Changed(changed),
        Err(LoaderArmFailure::Ordinary(error)) => LoaderArmOutcome::OrdinaryFailure(error),
        Err(LoaderArmFailure::Invariant(error)) => LoaderArmOutcome::Invariant(error),
        Err(LoaderArmFailure::NotArmable) => LoaderArmOutcome::NotArmable,
        Err(LoaderArmFailure::Deferred { changed }) => LoaderArmOutcome::Deferred { changed },
    }
}

/// Whether two mappings are the same file-backed object at a different load
/// base — what an `exec` does to the loader. Everything an identity is made of
/// is unchanged; only the address moved, so this is never a substitute for the
/// exact match, only a reason not to call the mismatch a discovery loss.
pub(super) fn same_object_remapped(expected: &MapEntry, observed: &MapEntry) -> bool {
    expected != observed
        && ObjectKey::of(expected) == ObjectKey::of(observed)
        && expected.file_offset == observed.file_offset
        && expected.permissions == observed.permissions
        && expected.raw_path == observed.raw_path
}

pub(super) fn validate_loader_record_context<'a>(
    registry: &'a mut LoaderRegistry,
    terminal_owner: Option<LoaderContextId>,
    record: &DiscoveryRecord,
    view: ProcessViewId,
    loader: PinnedObjectId,
    mapping: &MapEntry,
) -> std::result::Result<&'a crate::discovery::loader::LoaderContext, String> {
    let record_context = LoaderContextId::from_case_id(record.case_id);
    if terminal_owner == Some(record_context) {
        registry.validate_terminal_hit(
            record_context,
            view,
            loader,
            mapping,
            record.table_ptr,
            record.hook_ts_ns,
        )
    } else {
        registry.validate_hit(
            record.case_id,
            view,
            loader,
            mapping,
            record.table_ptr,
            record.hook_ts_ns,
        )
    }
}

pub(super) fn mapped_object(view: &ProcessView, mapping: &MapEntry, path: &Path) -> ScannedModule {
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key: ObjectKey::of(mapping),
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
    }
}
