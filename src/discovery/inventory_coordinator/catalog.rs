//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Re-runs per-object held-fd checks on pre-arm watched objects and
    /// publishes fresh `pinned_object_changed` brackets (R2-D1-8). Returns
    /// the newly changed object ids (sticky: already-reported objects are
    /// not returned again). A newly detected change also stages the run's
    /// changed-identity gap: the global disclosure beside the per-module
    /// bracket. An `fstat` failure records nothing here — the attach path's
    /// global check is the backstop that surfaces it. Tests only: production
    /// closes through `finish_prearm_watches`, which threads the unknown-stop
    /// flag.
    #[cfg(test)]
    pub(crate) fn refresh_prearm_object_changes(
        &mut self,
    ) -> Vec<crate::discovery::identity::PinnedObjectId> {
        self.refresh_prearm_object_changes_inner(false)
    }

    /// Terminal refresh under a possibly unknown stop: when `unknown_stop`
    /// the detection ran in the blind tail after the stop, so the bracket
    /// stays exact but the coverage end stays unknown.
    pub(super) fn refresh_prearm_object_changes_inner(
        &mut self,
        unknown_stop: bool,
    ) -> Vec<crate::discovery::identity::PinnedObjectId> {
        let Some(prearm) = self.prearm.as_ref() else {
            return Vec::new();
        };
        let ids: Vec<crate::discovery::identity::PinnedObjectId> =
            self.prearm_state.watches().keys().copied().collect();
        let mut newly = Vec::new();
        let mut gap_reasons = Vec::new();
        for id in ids {
            match prearm.pins.check_object_unchanged(id) {
                Ok(true) => {}
                Ok(false) => {
                    let bracket = prearm.pins.change_bracket(id);
                    if let Some(watch) = self.prearm_state.get_mut(id) {
                        let was_ended = watch.is_ended();
                        match bracket {
                            Some(bracket) if unknown_stop => {
                                watch.note_object_changed_unknown_stop(bracket)
                            }
                            Some(bracket) => watch.note_object_changed(bracket),
                            // Detected but the clock never yielded the
                            // bounds: the end is still disclosed, only its
                            // instants are not. Under an unknown stop the
                            // terminal detection ran in the blind tail:
                            // disclose the end, never a bound past it.
                            None => watch.end(
                                crate::render::PrearmWatchEnd::ObjectChanged,
                                if unknown_stop {
                                    None
                                } else {
                                    crate::attach::monotonic_ns()
                                },
                            ),
                        }
                        if !was_ended {
                            newly.push(id);
                            gap_reasons.push(Self::changed_prearm_gap_reason(&prearm.pins, id));
                        }
                    }
                }
                Err(_) => {}
            }
        }
        for reason in gap_reasons {
            self.note_scope_gap(
                crate::discovery::inventory_attach_set::CHANGED_SUBJECT.to_string(),
                reason,
            );
        }
        newly
    }

    /// Current declared-link facts per pre-armed object from the lane's own
    /// attach stamps: how the terminal close re-evaluates arming and link
    /// liveness. A missing stamp reads unlinked (partial attachment stays
    /// unarmed; a lost link truncates).
    pub(super) fn prearm_links_by_object(
        &self,
    ) -> BTreeMap<crate::discovery::identity::PinnedObjectId, Vec<crate::prearm_module::DeclaredLink>>
    {
        let mut links_by_object: BTreeMap<
            crate::discovery::identity::PinnedObjectId,
            Vec<crate::prearm_module::DeclaredLink>,
        > = BTreeMap::new();
        let Some(capture) = self.capture.as_ref() else {
            return links_by_object;
        };
        for (key, id) in &self.prearm_endpoints {
            let stamped = capture.attached_at.get(id).copied();
            links_by_object.entry(key.object).or_default().push(
                crate::prearm_module::DeclaredLink {
                    key: *key,
                    linked: stamped.is_some(),
                    stamped_at: stamped,
                },
            );
        }
        links_by_object
    }

    /// Assembled pre-arm report rows: one row per retained input
    /// in flag order, merging the watch interval with the lane's real attach
    /// stamps (R2-D1-5 inventory assembly). Pure over coordinator state; the
    /// presentation builder reads it for pass and final views.
    ///
    /// * `attached_at_ns` is the declared set's maximum over the lane's
    ///   per-endpoint stamps, only when every member carries one (any
    ///   missing stamp leaves the instant unknown); `None` renders null.
    /// * The base `[scope_start_ns, attached_at_ns]` window emits for every
    ///   attached mapped module without an R2-D1-6 proof (no producer in
    ///   this packet, so attached modules always disclose); never-mapped
    ///   pre-arm carries no window (its watch speaks). The reason reads
    ///   `pre_attach`: a conservative outer bound whatever the mapping
    ///   instant was (late-discovery precision is deferred to a later
    ///   packet with initial-membership tracking).
    /// * Attached endpoints of the object outside the declared set disclose
    ///   one `mapped_unattached` window to their max attach instant.
    /// * Anything unboundable (no stamps, no scope start) stays undisclosed:
    ///   absence claims nothing.
    pub(crate) fn prearm_rows(&self) -> Vec<PrearmReportRow> {
        let Some(prearm) = self.prearm.as_ref() else {
            return Vec::new();
        };
        let undeclared_max = self.prearm_undeclared_max_all();
        let mut rows = Vec::with_capacity(prearm.inputs.len());
        for input in &prearm.inputs {
            let object = prearm.pins.id_for_prearm(input.key, &input.path);
            let watch = object
                .and_then(|id| self.prearm_state.get(id))
                .map(|watch| watch.render());
            let attached_at = object.and_then(|id| self.prearm_attached_at(id));
            let mapped = object.is_some_and(|id| self.prearm_object_mapped(&prearm.pins, id));
            let mut windows = Vec::new();
            if mapped && let (Some(start), Some(end)) = (self.prearm_scope_start_ns, attached_at) {
                windows.push(crate::render::UnobservedWindow {
                    start_ns: start,
                    end_ns: end,
                    reason: crate::render::UnobservedReason::PreAttach,
                });
                if let Some(end) = object.and_then(|id| undeclared_max.get(&id).copied()) {
                    windows.push(crate::render::UnobservedWindow {
                        start_ns: start,
                        end_ns: end,
                        reason: crate::render::UnobservedReason::MappedUnattached,
                    });
                }
            }
            let summary = object.and_then(|id| {
                prearm
                    .pins
                    .summary(id)
                    .map(|pin| (pin.key, pin.sha256.to_string()))
            });
            let (dev, ino, sha256) = match summary {
                Some((key, sha)) => (
                    (key.device.major, key.device.minor),
                    key.inode,
                    (!sha.is_empty()).then_some(sha),
                ),
                None => (
                    (input.key.device.major, input.key.device.minor),
                    input.key.inode,
                    None,
                ),
            };
            rows.push(PrearmReportRow {
                path: input.path.clone(),
                dev,
                ino,
                sha256,
                mapped,
                watch,
                attached_at_ns: attached_at,
                unobserved_windows: (!windows.is_empty()).then_some(windows),
            });
        }
        rows
    }

    /// The declared set's attach instant: the max over its members' real
    /// stamps — only when every member carries one. A subset maximum is not
    /// declared-set readiness.
    pub(super) fn prearm_attached_at(
        &self,
        object: crate::discovery::identity::PinnedObjectId,
    ) -> Option<u64> {
        let watch = self.prearm_state.get(object)?;
        let capture = self.capture.as_ref()?;
        let mut latest: Option<u64> = None;
        for key in watch.declared().iter() {
            let stamped = self
                .prearm_endpoints
                .get(key)
                .and_then(|id| capture.attached_at.get(id).copied())?;
            latest = Some(latest.map_or(stamped, |known| known.max(stamped)));
        }
        latest
    }

    /// Max attach stamp per pre-armed object over its attached endpoints
    /// outside its declared set (scan-corroborated unproved offsets):
    /// same-object endpoints matched by retained identity, skipping keys the
    /// declared set already owns. One pass over the dense id range for all
    /// inputs (not one scan per input per view).
    pub(super) fn prearm_undeclared_max_all(
        &self,
    ) -> BTreeMap<crate::discovery::identity::PinnedObjectId, u64> {
        let mut max_by_object: BTreeMap<crate::discovery::identity::PinnedObjectId, u64> =
            BTreeMap::new();
        let (Some(capture), Some(prearm)) = (self.capture.as_ref(), self.prearm.as_ref()) else {
            return max_by_object;
        };
        let pins = &prearm.pins;
        // Attach-object → pinned-object index from the declared endpoints
        // (one target per pre-armed file; undeclared same-object endpoints
        // share it), so each endpoint resolves without scanning all inputs.
        let mut attach_to_pin: BTreeMap<
            AttachObjectId,
            crate::discovery::identity::PinnedObjectId,
        > = BTreeMap::new();
        for (key, endpoint_id) in &self.prearm_endpoints {
            if let Some(endpoint) = self.attach_set.endpoint(*endpoint_id) {
                attach_to_pin.insert(endpoint.object, key.object);
            }
        }
        // Endpoints whose target predates the declared index (absorbed
        // without a declared endpoint, e.g. scan-only same-object offsets)
        // still resolve by retained identity, one lookup per endpoint.
        for raw in 0..self.attach_set.len() {
            let id = EndpointId(raw as u32);
            let Some(endpoint) = self.attach_set.endpoint(id) else {
                continue;
            };
            let pin = match attach_to_pin.get(&endpoint.object).copied() {
                Some(pin) => pin,
                None => {
                    let Some(target) = self.attach_set.target(endpoint.object) else {
                        continue;
                    };
                    let Some(pin) = self
                        .prearm_state
                        .watches()
                        .keys()
                        .copied()
                        .find(|pin| target.same_object_as(pins, *pin))
                    else {
                        continue;
                    };
                    pin
                }
            };
            let Some(watch) = self.prearm_state.get(pin) else {
                continue;
            };
            let key = crate::plan::AttachKey {
                object: pin,
                file_offset: endpoint.file_offset,
            };
            if watch.declared().contains(&key) || self.prearm_endpoints.contains_key(&key) {
                continue;
            }
            if let Some(stamped) = capture.attached_at.get(&id).copied() {
                max_by_object
                    .entry(pin)
                    .and_modify(|max| *max = (*max).max(stamped))
                    .or_insert(stamped);
            }
        }
        max_by_object
    }

    /// Whether any registry module record names this retained object: the
    /// physical-key join through the single `object_matches_key` predicate
    /// (including the entry-carried maps rendering on a pre-6.8 overlay
    /// split), plus the retained whole-file digest when the record carries
    /// one.
    pub(super) fn prearm_object_mapped(
        &self,
        pins: &crate::discovery::identity::PinnedObjects,
        object: crate::discovery::identity::PinnedObjectId,
    ) -> bool {
        let pin_sha = pins
            .summary(object)
            .map(|pin| pin.sha256.to_string())
            .unwrap_or_default();
        self.registry.modules().any(|module| {
            let crate::discovery::caller_registry::ModuleKey::Physical {
                dev_major,
                dev_minor,
                ino,
                sha256,
            } = &module.key
            else {
                return false;
            };
            if !pins.object_matches_key(object, *dev_major, *dev_minor, *ino) {
                return false;
            }
            sha256
                .as_deref()
                .is_none_or(|digest| !pin_sha.is_empty() && digest == pin_sha)
        })
    }

    /// Changed-identity gap reason for a pre-armed object, mirroring the
    /// attach set's own vocabulary: same subject, same sentence. The facade
    /// refuses to (re-)extend a changed object through its per-entry
    /// unchanged checks, so the sentence holds here too.
    pub(super) fn changed_prearm_gap_reason(
        pins: &crate::discovery::identity::PinnedObjects,
        id: crate::discovery::identity::PinnedObjectId,
    ) -> String {
        let summary = pins.summary(id);
        let (path, major, minor, ino) =
            summary.map_or(("<unresolved pre-arm object>", 0, 0, 0), |pin| {
                (
                    pin.path,
                    pin.key.device.major,
                    pin.key.device.minor,
                    pin.key.inode,
                )
            });
        format!(
            "{path} (device {major}:{minor}, inode {ino}) changed identity since its endpoints were \
             retained: its digest or (inode, size, ctime) pin differs, and the attach \
             set never extends a changed object"
        )
    }

    #[cfg(test)]
    pub(crate) fn prearm_declared_endpoints(
        &self,
        object: crate::discovery::identity::PinnedObjectId,
    ) -> Option<BTreeSet<crate::plan::AttachKey>> {
        self.prearm_state
            .get(object)
            .map(|watch| watch.declared().clone())
    }

    #[cfg(test)]
    pub(crate) fn prearm_prior(&self) -> (usize, u64) {
        self.prearm_prior
    }

    #[cfg(test)]
    pub(crate) fn semantic_prearm_prior(&self) -> (usize, u64) {
        self.semantic_inputs.prearm_prior()
    }

    /// Fold an inventory-native pass's `--exclude-module` records into
    /// the engine budget, where `excluded_snapshot` reports them. The
    /// collector budgets that record these are per-pass copies; the
    /// engine budget is the run's report sink. Aggregation dedupes
    /// repeats, so multi-pass accumulation is idempotent.
    pub(super) fn absorb_catalog_excluded(
        &mut self,
        excluded: Vec<crate::discovery::scan::ExcludedRecord>,
    ) {
        for record in excluded {
            self.engine.budget.push_excluded(record);
        }
    }

    /// The pass after collection: absorb the lowering into the attach set,
    /// reconcile caller incarnations over every attributable member
    /// (deep-scanned or maps-matched), scan native owners, and project the
    /// catalog. Split from collection so scripted catalogs drive the same
    /// path (the workload harness).
    pub(crate) fn apply_catalog(
        &mut self,
        mut catalog: crate::inspect_system::Catalog,
        guard: &mut dyn ImageGuard,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        deadline_ns: u64,
        now_ns: u64,
    ) -> PassReport {
        // One shared teardown-deferral window for this catalog pass
        // (covering `scan_pass` too): the owner scans below inherit
        // the previous pass's spent budget without this reset.
        self.engine.begin_teardown_pass();
        if self.stopped {
            return self.stopped_pass_report("a catalog pass");
        }
        if matches!(self.engine.scope, Scope::Cgroup { .. }) {
            return self.observe_empty_pass(
                guard,
                identity,
                "catalog without retained cgroup transaction authority was withheld",
                now_ns,
            );
        }
        let mut timings = std::mem::take(&mut catalog.stage_timings);
        self.absorb_catalog_excluded(std::mem::take(&mut catalog.excluded));
        // Absorb at once: the aggregate pins and their fds drop here, never
        // living across reconcile or the native owner scans below.
        let absorb_start = crate::attach::monotonic_ns();
        let verdicts = self.absorb_lowering(catalog.lowering.take());
        // Mapper counts size uprobe-multi links (C5.11 review M1), from a
        // whole-system view only (review R4).
        self.attach_set.note_mappers(
            self.engine.sees_whole_system(),
            catalog
                .objects
                .iter()
                .map(|object| (&object.key, object.mappings.len())),
        );
        timings.span(
            crate::timing::StageKind::Plan,
            "absorb",
            absorb_start,
            crate::attach::monotonic_ns(),
        );
        // Maps-matched members register exactly like deep-scanned ones:
        // same authority resolution (native owners included), same
        // incarnation pin. Their projection joins the generation below.
        let observed: BTreeSet<u32> = catalog
            .processes
            .iter()
            .filter(|process| process.status.attributable())
            .map(|process| process.pid)
            .collect();
        let scanned = observed.len();
        let maps_matched = catalog
            .processes
            .iter()
            .filter(|process| process.status == crate::inspect_system::MemberStatus::MapsMatched)
            .count();
        let mut resolver = AuthorityResolver {
            engine: &mut self.engine,
            pending: &mut self.pending_owners,
            guard,
            identity,
            native_failures: Vec::new(),
            scan_pinned: 0,
        };
        let reconcile_start = crate::attach::monotonic_ns();
        // Admission detection runs per incarnation, after its
        // generation/liveness/executable/reuse validation: stale
        // native records order against when the incarnation was
        // actually detected, never the pass-start clock or a
        // sweep-start sample shared across admissions (F7a). On
        // clock-read failure the guard falls back explicitly (below),
        // never a silent pass-start stamp.
        let mut events = self.adapter.reconcile_detected(
            &observed,
            &mut |pid| resolver.resolve(pid),
            now_ns,
            &mut crate::attach::monotonic_ns,
        );
        if self.adapter.take_detection_clock_failed() {
            Self::note_exit_clocks_incomparable(&mut self.exit_clocks_comparable, &mut self.binder);
        }
        let (native_failures, scan_pinned) = resolver.finish();
        self.apply_reconcile_events(&events, now_ns);
        self.record_authority_gaps(native_failures, scan_pinned);
        events.extend(self.revalidate_for_exec_coverage(identity, now_ns));
        timings.span(
            crate::timing::StageKind::Projection,
            "reconcile",
            reconcile_start,
            crate::attach::monotonic_ns(),
        );
        // Native scans for live native callers, through the core.
        let mut pending_refresh = Vec::new();
        let mut engine_changed = false;
        let native: Vec<(CallerId, ProcessViewId)> = self
            .owners
            .iter()
            .filter(|(caller, _)| {
                self.adapter
                    .record(**caller)
                    .is_some_and(|record| !record.retired)
            })
            .map(|(caller, owner)| (*caller, *owner))
            .collect();
        for (caller, owner) in &native {
            match self.scan_owner(*owner, guard, deadline_ns, now_ns) {
                Ok(commit) => {
                    engine_changed |= commit.changed;
                    if commit.refresh_pending {
                        pending_refresh.push(*caller);
                    }
                    self.project_native_commit(*caller, *owner, &commit, &verdicts, now_ns);
                }
                Err(error) => {
                    self.registry.record_gap(RegistryGap {
                        caller: Some(*caller),
                        module: None,
                        pid: self.adapter.record(*caller).map(|record| record.pid),
                        subject: "native inventory scan failed".into(),
                        reason: format!("{error:#}"),
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        // Scan-lane projection for every inventoried member, including
        // native callers (the catalog carries admission verdicts the
        // registry needs either way).
        let project_start = crate::attach::monotonic_ns();
        self.project_catalog(&catalog, &verdicts, now_ns);
        timings.span(
            crate::timing::StageKind::Projection,
            "project",
            project_start,
            crate::attach::monotonic_ns(),
        );
        // Owners that never committed a complete receipt cannot back
        // absence claims: absences for their callers stay uncertain, and
        // the gap says so.
        for (caller, owner) in &native {
            match self.engine.inventory_last_complete(*owner) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    self.registry.record_gap(RegistryGap {
                        caller: Some(*caller),
                        module: None,
                        pid: self.adapter.record(*caller).map(|record| record.pid),
                        subject: "no complete inventory scan".into(),
                        reason: "only partial receipts committed for this owner; absences for its caller are uncertain"
                            .into(),
                        budget: None,
                        units: None,
                    });
                }
                Err(error) => {
                    self.registry.record_gap(RegistryGap {
                        caller: Some(*caller),
                        module: None,
                        pid: self.adapter.record(*caller).map(|record| record.pid),
                        subject: "native owner lost".into(),
                        reason: format!("{error:#}"),
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        self.reconcile_count_eligibility(identity, &mut RecoveryWorkBudget::new());
        let native_callers = native.len();
        let pass = self.passes;
        self.passes += 1;
        // The scan completed: hooks that drained before it are covered
        // (or pre-pass), so only later arrivals count as post-pass.
        // Hooks drained between this collection's end and this apply
        // (a pending publication's service window) clear as covered
        // though the catalog could not hold them — a known narrow miss.
        self.post_pass_exec_newcomers.clear();
        // This pass's examined tasks seed the next pass's freshness
        // selection, so a rotated-out newcomer gets priority next time.
        self.note_applied_scan_tasks(&catalog);
        // The scan completed: reconcile hooks that drained before it
        // against this pass's examination instead of clearing them.
        // Admitted pids are covered (their fate is tracked); examined
        // pids were disclosed elsewhere (admission verdicts, skip gaps,
        // the unexamined record). A pid neither admitted nor examined
        // may have exec'd after this pass's listing and still be alive,
        // so it earns a second miss before it counts: only two
        // consecutive misses prove no scan ever examined it. (Pid reuse
        // inside the two-pass window would misread a dead pid as
        // covered; the window is seconds on a four-million pid space, so
        // the count treats examination as authoritative.) Hooks drained
        // between this collection's end and this apply reconcile the
        // same way next pass.
        self.reconcile_exec_newcomers(&catalog);
        self.prune_departed_native_state(now_ns);
        // Release the collected catalog (objects, observations, processes)
        // on the reclaim worker: it was allocated on the collector
        // thread, and freeing it here would leave its arena's pages
        // resident. The handoff never waits (D3): a busy worker keeps
        // it in custody for the next pass.
        self.pass_reclaim.hand_off(catalog);
        self.completed_scan_pass = true;
        PassReport {
            pass,
            scanned,
            maps_matched,
            native_callers,
            scan_callers: observed.len().saturating_sub(native_callers),
            engine_changed,
            pending_refresh,
            events,
            timings,
        }
    }

    /// Project one catalog pass into the registry, per member: its
    /// mappings (deep-scanned or maps-matched) carrying the attach set's
    /// admission verdicts, its absences (authoritative only for a complete
    /// deep scan — never for a maps match), unscanned-member uncertainty,
    /// and the catalog gaps. A member projects only when the generation it
    /// was collected under joins the caller incarnation reconcile holds
    /// for its pid (start time, both present; and the exe identity), so a
    /// reused pid or a later exec never inherits mappings. Each caller's
    /// edges come from a per-caller range query, never a scan of all edges.
    pub(super) fn project_catalog(
        &mut self,
        catalog: &crate::inspect_system::Catalog,
        verdicts: &BTreeMap<AttachModuleKey, AttachVerdict>,
        now_ns: u64,
    ) {
        use crate::inspect_system::{MemberStatus, ObservationEvidence};
        self.count_ownership.begin_catalog_pass();
        self.count_ownership
            .invalidate_memberships(self.attach_set.count_revision());
        let mut by_pid: BTreeMap<u32, Vec<(usize, usize)>> = BTreeMap::new();
        for (object_index, object) in catalog.objects.iter().enumerate() {
            for (observation_index, observation) in object.observations.iter().enumerate() {
                by_pid
                    .entry(observation.pid)
                    .or_default()
                    .push((object_index, observation_index));
            }
        }
        let mut join_losses: BTreeMap<AttributionLoss, usize> = BTreeMap::new();
        // A pass that bound no provider key while member maps are unchanged
        // proves nothing new: established edges are retained below (one
        // transient proof failure never discards them) and the pass's
        // vacuous unexamined gaps are not forwarded as new unknowns.
        let bound_provider_key = catalog
            .objects
            .iter()
            .any(|object| object.admission.feeds_watch());
        let mut retained: BTreeSet<u32> = BTreeSet::new();
        let mut retained_edges: usize = 0;
        // Members whose own scan a truncating gap cut short. The
        // catalog's `skipped` list holds exactly the truncating gaps
        // (scan vocabulary), each member gap with its pid.
        let cut_short: BTreeSet<u32> = catalog
            .skipped
            .iter()
            .filter(|gap| {
                !crate::discovery::overlay_witness::witness_unavailable_refusal(&gap.reason)
            })
            .filter_map(|gap| gap.pid)
            .collect();
        for process in &catalog.processes {
            let Some(caller) = self.adapter.live_id(process.pid) else {
                // Never admitted, but carrying a loss: a refused member
                // (pass-0 attribution refusal, never scanned) has no
                // caller row, so without this gap the miss is silent —
                // no row, no edge, no record. File its pid-keyed gap
                // with no caller endpoint, mirroring the admitted
                // demotion arm below; members the sweep already gapped
                // keep exactly their sweep gap.
                if let MemberStatus::NotSelected { loss: Some(loss) } = &process.status
                    && !catalog.skipped.iter().any(|gap| {
                        gap.pid == Some(process.pid) && gap.subject == "maps attribution"
                    })
                {
                    self.registry.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: Some(process.pid),
                        subject: "maps attribution".into(),
                        reason: loss.clone(),
                        budget: None,
                        units: None,
                    });
                }
                continue;
            };
            if !process.status.attributable() {
                // Live members only: an exited member's caller endpoint
                // has ended, so a kept `Mapped` edge would be
                // live-looking. Exits retire through the adapter's
                // reconcile, not the scan status; until then the
                // ordinary uncertain path below is the honest read.
                if !bound_provider_key
                    && !matches!(process.status, MemberStatus::Exited)
                    && self.maps_identity_unchanged(process.pid, catalog)
                    && self.registry.edges_of(caller).next().is_some()
                {
                    retained.insert(process.pid);
                    retained_edges += self
                        .registry
                        .edges_of(caller)
                        .filter(|edge| edge.mapping == MappingState::Mapped)
                        .count();
                    self.tail_uncertain.insert(caller);
                    self.count_ownership
                        .queue_observation(caller, Vec::new(), None);
                    continue;
                }
                // A refused rematch with no sweep-filed per-pid record must
                // still be counted: without this gap the demotion below is
                // the only trace (an uncertain edge with no gap and no
                // loss row — the sm1-254/run75 silence). The member's own
                // loss names the refusal; members the sweep already
                // gapped keep exactly their sweep gap.
                if let MemberStatus::NotSelected { loss: Some(loss) } = &process.status
                    && !catalog.skipped.iter().any(|gap| {
                        gap.pid == Some(process.pid) && gap.subject == "maps attribution"
                    })
                {
                    self.registry.record_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: Some(process.pid),
                        subject: "maps attribution".into(),
                        reason: loss.clone(),
                        budget: None,
                        units: None,
                    });
                }
                self.registry.note_member_unscanned(caller);
                self.tail_uncertain.insert(caller);
                self.count_ownership
                    .queue_observation(caller, Vec::new(), None);
                continue;
            }
            if let Err(loss) = self.generation_join(caller, process) {
                *join_losses.entry(loss).or_default() += 1;
                // The collected mappings belong to another generation or
                // image: they neither confirm nor refute this caller's.
                self.registry.note_member_unscanned(caller);
                self.tail_uncertain.insert(caller);
                self.count_ownership
                    .queue_observation(caller, Vec::new(), None);
                continue;
            }
            let mut retirement_admission_known = true;
            let mut deep_scanned = false;
            // One mapping note per observation (not per object path):
            // aliased objects are observed under several paths and the
            // registry accumulates every spelling.
            for &(object_index, observation_index) in by_pid.get(&process.pid).into_iter().flatten()
            {
                let object = &catalog.objects[object_index];
                let observation = &object.observations[observation_index];
                let attach_key = object.sha256.as_ref().map(|sha256| AttachModuleKey {
                    object: object.key,
                    sha256: sha256.clone(),
                });
                let verdict = attach_key.as_ref().and_then(|key| verdicts.get(key));
                retirement_admission_known &= !observation.double_loaded
                    && matches!(verdict, Some(AttachVerdict::Admitted { reasons, .. }) if reasons.is_empty());
                let mut info = catalog_module_info(object, verdict);
                info.path = observation.path.clone();
                info.double_loaded = observation.double_loaded;
                let key = info.key.clone();
                match observation.evidence {
                    ObservationEvidence::DeepScan => {
                        self.registry
                            .note_mapping(caller, process.pid, info, now_ns);
                        deep_scanned = true;
                    }
                    ObservationEvidence::MapsMatch => {
                        self.registry
                            .note_maps_match(caller, process.pid, info, now_ns);
                    }
                }
                self.stage_capture_coverage(
                    caller,
                    process.pid,
                    &key,
                    attach_key.as_ref(),
                    verdict,
                );
            }
            let scanned = matches!(process.status, MemberStatus::Scanned);
            // Only a complete deep scan makes absence authoritative: a
            // maps match decoded nothing, so its absences read uncertain.
            // Scanned alone is not enough: a scan cut short by a
            // truncating gap (a provider replaced mid-capture mints
            // none) or narrowed by `--module` hints carries no receipt,
            // and ending edges from it would report collected data
            // unloaded. The receipt is the absence-authority token, and
            // it gates absence only.
            let complete = scanned && process.complete_scan.is_some();
            // Member proof is separate from absence authority: a hinted
            // deep scan that ran to completion still proves the member,
            // so its edges never read "not scanned". A member cut short
            // by a truncating gap of its own (the replaced-file skip
            // among them) proves nothing; a diagnosed witness-unavailable
            // refusal cut nothing short and stays a per-caller note.
            if scanned && deep_scanned && !cut_short.contains(&process.pid) {
                // Complete same-custody caller/provider/full-image proof:
                // the generation join held above, the member image
                // scanned completely, and provider mappings re-observed.
                self.complete_scanned.insert(caller);
            }
            let shown: BTreeSet<ModuleKey> = process
                .objects
                .iter()
                .filter_map(|index| catalog.objects.get(*index))
                .map(catalog_module_key)
                .collect();
            let mut absent = false;
            for (module, mapping) in self
                .registry
                .edges_of(caller)
                .filter(|edge| {
                    matches!(edge.mapping, MappingState::Mapped | MappingState::Uncertain)
                })
                .map(|edge| (edge.module, edge.mapping))
                .collect::<Vec<_>>()
            {
                let shown = self
                    .registry
                    .module(module)
                    .is_some_and(|record| shown.contains(&record.key));
                if !shown {
                    self.registry
                        .note_module_absent(caller, module, complete, now_ns);
                    if !complete {
                        self.tail_uncertain.insert(caller);
                    }
                    absent = complete && mapping == MappingState::Mapped;
                }
            }
            let complete_scan = process
                .complete_scan
                .as_ref()
                .filter(|receipt| {
                    retirement_admission_known
                        && matches!(process.status, MemberStatus::Scanned)
                        && process.generation.as_ref() == Some(receipt.generation())
                        && self.adapter.record(caller).is_some_and(|record| {
                            !record.retired
                                && record.start_time.is_some()
                                && record.start_time == receipt.generation().start_time
                                && record.exe.is_some()
                                && record.exe == receipt.generation().exe
                                && record.first_seen_ns <= receipt.started_ns()
                        })
                        && receipt.started_ns() > 0
                        && receipt.finished_ns() > receipt.started_ns()
                })
                .cloned();
            // This projection's mappings are staged above, unpublished: the
            // observation is judged against the publication that carries
            // them, never against the committed snapshot before it.
            if !self.count_ownership.queue_projected_observation(
                caller,
                shown.into_iter().collect(),
                complete_scan,
                self.registry.published_revision(),
            ) {
                self.registry.record_gap(RegistryGap { caller: Some(caller), module: None, pid: Some(process.pid), subject: "current count ownership storage refused".into(), reason: "the bounded ownership observation could not be retained; historical evidence remains, current count eligibility is unknown".into(), budget: Some(BudgetRefusal { resource: "inventory_count_observations", limit: self.registry.limits().max_edges, requested: self.registry.limits().max_edges.saturating_add(1) }) , units: None, });
            }
            if absent && let Some(owner) = self.owners.get(&caller).copied() {
                self.churned_owners.insert(owner);
            }
        }
        if !join_losses.is_empty() {
            let parts: Vec<String> = join_losses
                .iter()
                .map(|(loss, count)| format!("{count} {}", loss.label()))
                .collect();
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "caller generation join refused".into(),
                reason: format!(
                    "members whose collected generation is not the admitted caller incarnation \
                     were not projected (their edges read uncertain): {}",
                    parts.join(", ")
                ),
                budget: None,
                units: None,
            });
        }
        let examining: BTreeSet<u32> = catalog
            .processes
            .iter()
            .filter(|process| process.hints_examined)
            .map(|process| process.pid)
            .collect();
        let object_paths: BTreeSet<&str> = catalog
            .objects
            .iter()
            .map(|object| object.path.as_str())
            .collect();
        if !retained.is_empty() {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "transient pass retained established edges".into(),
                reason: format!(
                    "pass {} bound no provider key while {} members' maps were unchanged since \
                     the prior applied pass; their established edges were kept ({} mapped) and \
                     this pass proved nothing new",
                    self.passes,
                    retained.len(),
                    retained_edges,
                ),
                budget: None,
                units: None,
            });
        }
        let notes = collapse_hint_misses(&examining, &object_paths, &catalog.notes);
        // Vacuous unexamined gaps of a retained transient pass: every named
        // member was examined by the prior applied pass and has not changed,
        // so per-pid gaps for retained members drop, and the scope capped
        // loss drops only when every unexamined pid it summarizes was
        // retained and the pass carries no other maps loss.
        let unexamined_pids: BTreeSet<u32> = catalog
            .skipped
            .iter()
            .filter(|gap| crate::inspect_system::is_unexamined_maps_gap(gap))
            .filter_map(|gap| gap.pid)
            .collect();
        let other_maps_loss = catalog.skipped.iter().any(|gap| {
            gap.subject == "maps attribution" && !crate::inspect_system::is_unexamined_maps_gap(gap)
        });
        let capped_vacuous = !retained.is_empty()
            && !unexamined_pids.is_empty()
            && unexamined_pids.iter().all(|pid| retained.contains(pid))
            && !other_maps_loss;
        let mut staged_capped_loss = false;
        for gap in catalog.skipped.iter().chain(notes.iter()) {
            if gap.subject == "maps attribution"
                && let Some(pid) = gap.pid
                && crate::inspect_system::is_unexamined_maps_gap(gap)
                && retained.contains(&pid)
            {
                continue;
            }
            if capped_vacuous
                && gap.pid.is_none()
                && gap.subject == "discovery capped"
                && !gap.reason.starts_with("attribution complete")
            {
                continue;
            }
            self.registry.record_gap(RegistryGap {
                caller: gap.pid.and_then(|pid| self.adapter.live_id(pid)),
                module: None,
                pid: gap.pid,
                subject: gap.subject.clone(),
                reason: gap.reason.clone(),
                budget: None,
                units: None,
            });
            if gap.pid.is_none()
                && gap.subject == "discovery capped"
                && !gap.reason.starts_with("attribution complete")
            {
                staged_capped_loss = true;
            }
        }
        // A capped loss supersedes earlier completeness claims: an
        // "attribution complete" row standing beside a later capped-loss
        // row would falsely claim final completeness (run75/run17), so
        // earlier rows render as notes instead. History is kept (the
        // note carries the pass's verdict); the final verdict is
        // withdrawn. Final completeness holds only when every observed
        // caller has its edge.
        if staged_capped_loss {
            let stale: Vec<RegistryGap> = self
                .registry
                .gaps()
                .iter()
                .zip(self.registry.gap_classes())
                .filter(|(gap, class)| {
                    **class == crate::discovery::caller_registry::GapClass::Loss
                        && gap.pid.is_none()
                        && gap.subject == "discovery capped"
                        && gap.reason.starts_with("attribution complete")
                })
                .map(|(gap, _)| (*gap).clone())
                .collect();
            for gap in stale {
                self.registry.classify_gap(
                    gap,
                    crate::discovery::caller_registry::GapClass::Note(
                        crate::discovery::caller_registry::NoteKind::CoverageSuperseded,
                    ),
                );
            }
        }
    }

    /// Whether a member's collected generation is the caller incarnation
    /// reconcile holds: equal start times, both present (both lanes); for a
    /// maps match also equal exe identities, both present; for a deep scan
    /// unequal exe identities refuse when both were read.
    pub(super) fn generation_join(
        &self,
        caller: CallerId,
        process: &crate::inspect_system::ProcessRecord,
    ) -> Result<(), AttributionLoss> {
        let record = self
            .adapter
            .record(caller)
            .ok_or(AttributionLoss::GenerationChanged)?;
        let generation = process
            .generation
            .as_ref()
            .ok_or(AttributionLoss::GenerationChanged)?;
        match (generation.start_time, record.start_time) {
            (Some(collected), Some(admitted)) if collected == admitted => {}
            _ => return Err(AttributionLoss::GenerationChanged),
        }
        let matched = process.status == crate::inspect_system::MemberStatus::MapsMatched;
        match (&generation.exe, &record.exe) {
            (Some(collected), Some(admitted)) if collected != admitted => {
                Err(AttributionLoss::ExecChanged)
            }
            (Some(_), Some(_)) => Ok(()),
            _ if matched => Err(AttributionLoss::ConfirmUnreadable),
            _ => Ok(()),
        }
    }

    /// Whether this pass re-proved a member's mappings byte-identical to
    /// the prior applied pass: the sweep digest and its beside-read
    /// generation both match. Both sides must be present — the same proof
    /// the deep-scan skip set trusts — so a first pass retains nothing.
    pub(super) fn maps_identity_unchanged(
        &self,
        pid: u32,
        catalog: &crate::inspect_system::Catalog,
    ) -> bool {
        match (self.maps_prior.get(&pid), catalog.sweep_digests.get(&pid)) {
            (Some(prior), Some(current)) => prior == current,
            _ => false,
        }
    }

    /// The admitted modules a count update's endpoint resolves to (F7):
    /// the update-side twin of [`Self::witness_modules`] — the
    /// endpoint must be in the attach set and name the update's
    /// object. `Err` fails closed (the pair re-resolves pending with
    /// no modules and finalizes dropped).
    pub(super) fn update_modules_for_endpoint(
        &self,
        endpoint: EndpointId,
        object: AttachObjectId,
    ) -> Result<Vec<ModuleKey>, ()> {
        let entry = self.attach_set.endpoint(endpoint).ok_or(())?;
        if entry.object != object {
            return Err(());
        }
        self.admitted_modules_for_endpoint(endpoint).map_err(|_| ())
    }

    /// The registry modules a row witnesses: every admitted module whose
    /// recorded membership holds the row's endpoint (the same endpoint set
    /// a watch negates). The endpoint must be the attach set's, in the
    /// row's object. No key equality is joined here: endpoints and their
    /// memberships come from the attach set's retained pins.
    pub(super) fn witness_modules(&self, row: &WitnessRow) -> Result<Vec<ModuleKey>, String> {
        let endpoint = self
            .attach_set
            .endpoint(row.endpoint)
            .ok_or_else(|| format!("endpoint {} is not in the attach set", row.endpoint.0))?;
        if endpoint.object != row.object {
            return Err(format!(
                "endpoint {} belongs to another attach object than the row names",
                row.endpoint.0
            ));
        }
        self.admitted_modules_for_endpoint(row.endpoint)
    }

    /// The admitted modules recording `endpoint` as a member: distinct
    /// registry keys — one module never counts as two sharers. Shared
    /// by witness rows ([`Self::witness_modules`]) and count updates
    /// ([`Self::update_modules_for_endpoint`]).
    pub(super) fn admitted_modules_for_endpoint(
        &self,
        endpoint: EndpointId,
    ) -> Result<Vec<ModuleKey>, String> {
        let modules: BTreeSet<ModuleKey> = self
            .attach_set
            .modules_with_member(endpoint)
            .filter(|key| {
                key.object.device.major != 0
                    || key.object.device.minor != 0
                    || key.object.inode != 0
            })
            .map(|key| {
                ModuleKey::physical(
                    key.object.device.major,
                    key.object.device.minor,
                    key.object.inode,
                    Some(key.sha256.clone()),
                    "",
                )
            })
            .collect();
        if modules.is_empty() {
            return Err(format!(
                "no admitted module records endpoint {} as a member",
                endpoint.0
            ));
        }
        Ok(modules.into_iter().collect())
    }
}
