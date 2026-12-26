//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// The pre-armed modules: their pins, watches and frozen stop.
    pub(crate) struct PrearmWatch {
        /// Retained `--prearm-module` pins (packet 6.13 round-2, F5): startup
        /// validation, pin and held-FD custody for supported auto/native
        /// Inventory capture. Proved offsets lower into the run's attach set
        /// through [`Self::absorb_prearm_plan`].
        prearm: Option<crate::discovery::identity::PrearmPinning>,
        /// The retained pre-arm pins' object/byte usage (packet 6.13 round-3,
        /// finding 3): manifests pin after pre-arm in inventory, so both the
        /// semantic and the count readers charge this usage against the one
        /// shared capture-level manifest+pre-arm budget.
        prearm_prior: (usize, u64),
        /// Pre-arm watch state: one watch per pre-armed object over its frozen
        /// declared proved set, armed from the lane's own attach receipts.
        /// Reuses `PrearmState`, never a forked machine.
        prearm_state: crate::prearm_module::PrearmState,
        /// The watches of inputs whose path leads to another file by now, or may
        /// do so. They ended there; the file itself stays watched for the other
        /// inputs that name it.
        ended_inputs: BTreeMap<(ObjectKey, String), crate::prearm_module::PrearmWatch>,
        /// The capture's scope start for pre-arm window bounds: the run start,
        /// never absorb time (which would understate the unobserved outer
        /// bound). Set by [`Self::absorb_prearm_plan`].
        prearm_scope_start_ns: Option<u64>,
        /// Declared pre-arm keys (prearm-pin id space) to the attach-set
        /// endpoint ids their absorb minted: how receipt stamps address
        /// watches. Populated by [`Self::absorb_prearm_plan`].
        prearm_endpoints: BTreeMap<crate::plan::AttachKey, EndpointId>,
        /// Frozen pre-arm stop boundary: set once, first wins, by
        /// `end_capture_coverage` (native lane) or `freeze_prearm_stop`
        /// (scan/no-lane path). `None` means not yet frozen (the terminal
        /// close uses its passed instant); `Some(bound)` is frozen, with a
        /// `None` bound meaning the stop instant is unknown (the blind tail
        /// is never backfilled).
        prearm_stop: Option<Option<u64>>,
    }
}

impl PrearmWatch {
    pub(crate) fn new() -> Self {
        Self {
            prearm: None,
            prearm_prior: (0, 0),
            prearm_state: crate::prearm_module::PrearmState::empty(),
            ended_inputs: BTreeMap::new(),
            prearm_scope_start_ns: None,
            prearm_endpoints: BTreeMap::new(),
            prearm_stop: None,
        }
    }

    /// Objects and bytes the pins charge against the shared pin budget.
    pub(crate) fn charged(&self) -> (usize, u64) {
        self.prearm_prior
    }

    /// Coverage ended at `at_ns`, unless an earlier end was recorded.
    pub(crate) fn coverage_ended(&mut self, at_ns: u64) {
        self.prearm_stop.get_or_insert(Some(at_ns));
    }

    pub(crate) fn pinning(&self) -> Option<&crate::discovery::identity::PrearmPinning> {
        self.prearm.as_ref()
    }

    /// Remembers which of the named paths lead to another file now.
    pub(crate) fn look_at_named_paths(&mut self) {
        if let Some(prearm) = &mut self.prearm {
            crate::discovery::identity::look_at_named_paths(&prearm.pins, &mut prearm.inputs);
        }
    }

    pub(crate) fn state(&self) -> &crate::prearm_module::PrearmState {
        &self.prearm_state
    }

    pub(crate) fn watch_mut(
        &mut self,
        object: PinnedObjectId,
    ) -> Option<&mut crate::prearm_module::PrearmWatch> {
        self.prearm_state.get_mut(object)
    }

    /// Ends the watch of one input, as far as it was proven. A first end stays.
    pub(crate) fn end_input(
        &mut self,
        object: PinnedObjectId,
        lost: &crate::discovery::identity::LostPath,
    ) {
        let input = (lost.key, lost.path.clone());
        let Some(watch) = self.prearm_state.get(object) else {
            return;
        };
        self.ended_inputs.entry(input).or_insert_with(|| {
            let mut watch = watch.clone();
            // The path was looked at only now. When it began to lead elsewhere
            // is not known, so nothing is claimed after the start.
            watch.cap_verified_to(watch.render().since_ns);
            match lost.unknown {
                None => watch.end(crate::render::PrearmWatchEnd::ObjectChanged, None),
                Some(_) => watch.end(crate::render::PrearmWatchEnd::ScopeUncertain, None),
            }
            watch
        });
    }

    /// The pins beside the watches over them.
    pub(crate) fn pins_and_watches(
        &mut self,
    ) -> Option<(
        &crate::discovery::identity::PrearmPinning,
        &mut crate::prearm_module::PrearmState,
    )> {
        Some((self.prearm.as_ref()?, &mut self.prearm_state))
    }
}

/// Subject of the scope gap staged per unpinnable `--prearm-module`
/// path (never-stop): the path resolved to no retained object, so it
/// carries no `prearm[]` row; the gap's reason names it as
/// `{operator path}: {pin cause}`. Inventory has no PARTIAL verdict —
/// `gaps[]` is the incompleteness signal.
pub(crate) const PREARM_UNAVAILABLE_SUBJECT: &str = "inventory prearm input unavailable";

/// One `--prearm-module` input's assembled report row: operator spelling
/// plus file identity, whether any scope member maps it, and the 6.13
/// interval keys (`watch`, `attached_at_ns`, `unobserved_windows`) merged
/// from this lane's own attach stamps. The presentation builder renders one
/// JSON row per input from these, in flag order.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PrearmReportRow {
    /// Normalized operator spelling: messages and the module path only,
    /// never identity.
    pub path: String,
    pub dev: (u64, u64),
    pub ino: u64,
    /// Whole-file digest of the retained pin, `None` when unproven.
    pub sha256: Option<String>,
    /// Whether any registry module record names this object (observed mapped
    /// by a scope member during the capture; records are never removed).
    pub mapped: bool,
    /// The watch interval; `None` only when the input resolved to no
    /// retained object (defensive: retained pins always resolve).
    pub watch: Option<crate::render::PrearmWatch>,
    /// Declared-set attach instant (`None` renders null): the max over the
    /// declared set's real stamps, only when every member carries one.
    pub attached_at_ns: Option<u64>,
    /// Explicit unobserved intervals; absent when undisclosed (never-mapped
    /// pre-arm, unattached modules). An explicitly empty list reads as
    /// exact only with an R2-D1-6 proof (no producer in this packet, so
    /// attached modules always disclose their window).
    pub unobserved_windows: Option<Vec<crate::render::UnobservedWindow>>,
}

/// Sticky first health loss for pre-arm truncation: the first witness
/// batch carrying a counter rise, unreadable health, or lifecycle loss.
/// Records the loss baseline (the earliest instant of the drop) and the
/// last clean read before it, so a later clean sweep cannot wash the loss
/// away. The terminal close truncates at `min(clean_before, baseline)`,
/// floored at the arm instant.
#[derive(Debug, Clone, Copy)]
pub(super) struct PrearmFirstLoss {
    pub(super) cause: crate::render::PrearmWatchEnd,
    pub(super) baseline_ns: u64,
    pub(super) clean_before_ns: Option<u64>,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Retains an already-validated `--prearm-module` pinning for the run's
    /// lifetime (F5). The pins hold their FDs until the coordinator drops.
    /// Their object/byte usage is also the manifest-side prior (packet 6.13
    /// round-3, finding 3): semantic and count readers charge it against
    /// the one shared capture-level budget.
    pub(crate) fn set_prearm_pinning(
        &mut self,
        proved: crate::discovery::identity::PrearmProvedPinning,
    ) {
        // Each proved object acquires into the lane table without
        // reopening; the excess takes the permanent trusted gap while
        // good pins continue. Reserve this phase's share around the
        // filing (no scan interleaves, so the window is uniform rather
        // than load-bearing).
        let share = self.engine.reserve_trusted_rows(proved.proved.len());
        let mut pinning =
            crate::discovery::identity::file_prearm_proved(proved, self.engine.row_filer());
        let lost = crate::discovery::identity::fold_named(
            &mut pinning.pins,
            self.engine.inputs.may_ask_kernel(),
        );
        for skip in lost {
            self.note_scope_gap(skip.subject, skip.reason);
        }
        self.engine.release_trusted_rows(share);
        let usage = (
            pinning.pins.pinned().count(),
            pinning.pins.pinned_object_bytes(),
        );
        self.prearm_watch.prearm_prior = usage;
        self.scan_mint
            .inputs_mut()
            .set_prearm_prior(usage.0, usage.1);
        // Never-stop: each unpinnable path publishes one scope gap while
        // good pins continue. Staged at retention, before the first
        // commit, so the first pass already carries it (like the plan
        // refusals `absorb_prearm_plan` stages below).
        for skip in &pinning.skipped {
            self.note_scope_gap(
                PREARM_UNAVAILABLE_SUBJECT.to_string(),
                format!("{}: {}", skip.subject, skip.reason),
            );
        }
        self.prearm_watch.prearm = Some(pinning);
    }

    /// The operator chose an identity backend that loads no BPF.
    pub(crate) fn do_not_ask_kernel_about_files(&mut self) {
        self.engine.inputs.do_not_ask_kernel();
    }

    /// Lowers the retained `--prearm-module` pinning into the run's attach
    /// set: resolves proved-offset pieces fresh against the
    /// retained pins (never a stale id), builds a prearm-only plan under
    /// the run's own Inventory budget through the shared merge, and absorbs
    /// it. Called before passes, so operator intent wins budget ties; the
    /// budget itself is unchanged and refusals name it as today. Creates
    /// one watch per pre-armed object over its frozen declared set and
    /// records the scope start for window bounds. No-op without retained
    /// pinning. Entry-only, retained-FD, count-only: capture attaches the
    /// absorbed delta through the existing facade like every other delta.
    pub(crate) fn absorb_prearm_plan(&mut self, scope_start_ns: u64) {
        let Some(prearm) = self.prearm_watch.prearm.as_ref() else {
            return;
        };
        let pins = prearm.pins.clone();
        let pieces: Vec<crate::plan::PrearmPlanPiece> = prearm
            .inputs
            .iter()
            .filter_map(|input| {
                pins.id_for_prearm(input.key, &input.path).map(|object| {
                    crate::plan::PrearmPlanPiece {
                        object,
                        key: input.key,
                        path: input.path.clone(),
                        proved: input.proved.clone(),
                        non_executable: input.non_executable.clone(),
                    }
                })
            })
            .collect();
        let declared = crate::plan::operator_target_keys(&[], &pieces, &pins);
        let plan = crate::plan::build_from_sources_for_policy_scoped_with_prearm(
            &[],
            &[],
            &pieces,
            &pins,
            crate::plan::AdmissionPolicy::Inventory(self.attach_set.budget()),
            crate::plan::AdmissionScope::Shared,
        );
        let absorbed = self.attach_set.absorb(&plan, &pins);
        // Declared-key → endpoint-id map, before the delta joins the pending
        // targets: match the fresh endpoints by (retained identity, offset),
        // indexed by offset so the per-endpoint scan stays small.
        let mut by_offset: BTreeMap<u64, Vec<crate::plan::AttachKey>> = BTreeMap::new();
        for key in declared.values().flatten() {
            by_offset.entry(key.file_offset).or_default().push(*key);
        }
        for endpoint in &absorbed.delta.endpoints {
            let (Some(target), Some(keys)) = (
                self.attach_set.target(endpoint.object),
                by_offset.get(&endpoint.file_offset),
            ) else {
                continue;
            };
            for key in keys {
                if target.same_object_as(&pins, key.object) {
                    self.prearm_watch.prearm_endpoints.insert(*key, endpoint.id);
                }
            }
        }
        for module in absorbed.verdicts.keys() {
            self.attach_set.put_first(module);
        }
        self.record_absorbed(absorbed);
        self.prearm_watch.prearm_scope_start_ns = Some(scope_start_ns);
        // Plan-level refusals never reach the attach set as modules (the
        // set still verdicts them refused), but the operator declaration
        // stands: disclose each by name with the run's refusal vocabulary
        // and keep its declared watch over zero linked endpoints. The
        // synthetic summaries below carry only the refused objects through
        // `create_watches`, which reads just `.object`; the sentinel id is
        // never rendered.
        let mut refused_watches: Vec<crate::plan::ModuleSummary> = Vec::new();
        for (object, skipped) in plan.refused_modules() {
            let piece = pieces.iter().find(|piece| piece.object == object);
            let path = piece.map_or("<unresolved pre-arm object>", |piece| piece.path.as_str());
            let proved = piece.map_or(0, |piece| piece.proved.len());
            self.note_scope_gap(
                crate::discovery::inventory_attach_set::REFUSED_SUBJECT.to_string(),
                format!(
                    "{path}: the inventory plan refused {proved} proved offsets ({})",
                    skipped.reason
                ),
            );
            if let Some(piece) = piece {
                refused_watches.push(crate::plan::ModuleSummary {
                    id: crate::plan::ModuleId(u32::MAX),
                    object,
                    key: piece.key,
                    path: piece.path.clone(),
                    tables: Vec::new(),
                    interfaces: 0,
                    source: "prearm",
                    corroborated: false,
                    skipped: Vec::new(),
                    admission_class: None,
                });
            }
        }
        let mut watched = plan.modules.clone();
        watched.extend(refused_watches);
        self.prearm_watch
            .prearm_state
            .create_watches(&watched, &declared, &pins);
    }

    /// Freezes the pre-arm stop boundary for runs without native coverage
    /// (scan lane, failed startup): the terminal close uses this instead of
    /// a later publication read. First wins: a native `end_capture_coverage`
    /// freeze (if any) stands. A `None` bound means the stop instant is
    /// unknown: the blind tail is never backfilled.
    pub(crate) fn freeze_prearm_stop(&mut self, stop_ns: Option<u64>) {
        self.prearm_watch.prearm_stop.get_or_insert(stop_ns);
    }

    /// Whether this run retains any `--prearm-module` pinning (the terminal
    /// close and its guarded scan commit run only then, never on every run).
    pub(crate) fn has_prearm(&self) -> bool {
        self.prearm_watch.prearm.is_some()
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
        let Some(capture) = self.coverage.capture() else {
            return links_by_object;
        };
        for (key, id) in &self.prearm_watch.prearm_endpoints {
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
        let Some(prearm) = self.prearm_watch.prearm.as_ref() else {
            return Vec::new();
        };
        let undeclared_max = self.prearm_undeclared_max_all();
        let mut rows = Vec::with_capacity(prearm.inputs.len());
        for input in &prearm.inputs {
            let object = prearm.pins.id_for_prearm(input.key, &input.path);
            let ended = &self.prearm_watch.ended_inputs;
            let watch = ended
                .get(&(input.key, input.path.clone()))
                .or_else(|| object.and_then(|id| self.prearm_watch.prearm_state.get(id)))
                .map(|watch| watch.render());
            let attached_at = object.and_then(|id| self.prearm_attached_at(id));
            let mapped = object.is_some_and(|id| self.prearm_object_mapped(&prearm.pins, id));
            let mut windows = Vec::new();
            if mapped
                && let (Some(start), Some(end)) =
                    (self.prearm_watch.prearm_scope_start_ns, attached_at)
            {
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
    fn prearm_attached_at(
        &self,
        object: crate::discovery::identity::PinnedObjectId,
    ) -> Option<u64> {
        let watch = self.prearm_watch.prearm_state.get(object)?;
        let capture = self.coverage.capture()?;
        let mut latest: Option<u64> = None;
        for key in watch.declared().iter() {
            let stamped = self
                .prearm_watch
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
    fn prearm_undeclared_max_all(
        &self,
    ) -> BTreeMap<crate::discovery::identity::PinnedObjectId, u64> {
        let mut max_by_object: BTreeMap<crate::discovery::identity::PinnedObjectId, u64> =
            BTreeMap::new();
        let (Some(capture), Some(prearm)) =
            (self.coverage.capture(), self.prearm_watch.prearm.as_ref())
        else {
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
        for (key, endpoint_id) in &self.prearm_watch.prearm_endpoints {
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
                        .prearm_watch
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
            let Some(watch) = self.prearm_watch.prearm_state.get(pin) else {
                continue;
            };
            let key = crate::plan::AttachKey {
                object: pin,
                file_offset: endpoint.file_offset,
            };
            if watch.declared().contains(&key)
                || self.prearm_watch.prearm_endpoints.contains_key(&key)
            {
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
    fn prearm_object_mapped(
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
        self.prearm_watch
            .prearm_state
            .get(object)
            .map(|watch| watch.declared().clone())
    }

    #[cfg(test)]
    pub(crate) fn prearm_prior(&self) -> (usize, u64) {
        self.prearm_watch.prearm_prior
    }

    #[cfg(test)]
    pub(crate) fn semantic_prearm_prior(&self) -> (usize, u64) {
        self.scan_mint.inputs().prearm_prior()
    }

    /// Evaluates pre-arm arming from the lane's current attach stamps:
    /// every declared key with a live link and a real stamp feeds its watch;
    /// partial attachment stays unarmed for the declared set. Called after
    /// each receipt's stamps land. In this lane attach always carries its
    /// stamp (the facade stamps every attach), so a fully attached declared
    /// set always arms with a known instant.
    pub(super) fn note_prearm_receipt(&mut self) {
        if self.prearm_watch.prearm_state.is_empty() {
            return;
        }
        let Some(capture) = self.coverage.capture() else {
            return;
        };
        let mut links_by_object: BTreeMap<
            crate::discovery::identity::PinnedObjectId,
            Vec<crate::prearm_module::DeclaredLink>,
        > = BTreeMap::new();
        for (key, id) in &self.prearm_watch.prearm_endpoints {
            let stamped = capture.attached_at.get(id).copied();
            links_by_object.entry(key.object).or_default().push(
                crate::prearm_module::DeclaredLink {
                    key: *key,
                    linked: stamped.is_some(),
                    stamped_at: stamped,
                },
            );
        }
        for (object, links) in &links_by_object {
            if let Some(watch) = self.prearm_watch.prearm_state.get_mut(*object) {
                watch.evaluate_arm(links);
            }
        }
    }

    /// Terminal pre-arm close: final link evaluation, a last held-fd refresh
    /// (an exact change bracket, or `scope_uncertain` for unproven identity),
    /// health truncation at the last proven-clean bound, then every watch
    /// ends for `cause` exactly once, clamped to the frozen first stop. The
    /// frozen boundary (`end_capture_coverage` or `freeze_prearm_stop`) wins
    /// over the passed instant, so the published interval excludes the blind
    /// tail past the detach. A `None` boundary means the stop instant is
    /// unknown: coverage ends stay unknown. The run loop stages this before
    /// its final commit; the final view reads the rows directly.
    pub(crate) fn finish_prearm_watches(
        &mut self,
        cause: crate::render::PrearmWatchEnd,
        now: Option<u64>,
    ) {
        if self.prearm_watch.prearm_state.is_empty() {
            return;
        }
        // The frozen first-stop boundary wins over any later read.
        let stop = self.prearm_watch.prearm_stop.unwrap_or(now);
        let unknown_stop = stop.is_none();
        // Health state before any link verification: a final link-only
        // snapshot must not advance the proven-clean bound when the
        // counters already show loss. The sticky first loss counts too: a
        // mid-run counter rise or unreadable health truncates even when a
        // later sweep reads clean.
        let (health_dirty, loss_cause) = match self.coverage.capture() {
            Some(capture) if capture.unproven.is_some() => {
                (true, crate::render::PrearmWatchEnd::ScopeUncertain)
            }
            Some(capture)
                if capture.prearm_first_loss.as_ref().is_some_and(|loss| {
                    loss.cause == crate::render::PrearmWatchEnd::ScopeUncertain
                }) =>
            {
                (true, crate::render::PrearmWatchEnd::ScopeUncertain)
            }
            Some(capture)
                if capture.health_unproven.is_some()
                    || capture.pairs_unproven.is_some()
                    || capture.pairs_uncounted.is_some()
                    || capture.prearm_first_loss.is_some() =>
            {
                (true, crate::render::PrearmWatchEnd::HealthLoss)
            }
            _ => (false, cause),
        };
        // Final link evaluation: unarmed watches arm from the landed
        // stamps; armed watches verify their links stay up. A dirty
        // terminal or unproven identity verifies presence without advancing the bound.
        let (identity, lost_paths, links_by_object) = self.prearm_links_with_identity();
        for (object, links, proven) in links_by_object {
            if let Some(watch) = self.prearm_watch.prearm_state.get_mut(object) {
                watch.evaluate_arm(&links);
                watch.verify_links(&links, if health_dirty || !proven { None } else { stop });
            }
        }
        self.close_prearm_identity(&identity, &lost_paths, unknown_stop, stop);
        // A health-dirty armed watch truncates at the last proven-clean
        // bound instead of riding to the natural end. When a mid-run loss
        // latched the sticky first loss, the bound is the earlier of that
        // first loss (`min(clean_before, baseline)`) and the terminal clean
        // read, so a later clean sweep cannot extend past the loss. The
        // bound never falls below the arm instant: no clean proof after
        // arming caps the claim to the arm itself, never to an end before
        // its start.
        if health_dirty {
            let (clean, first_loss) = self
                .coverage
                .capture()
                .map(|capture| (capture.last_clean_ns, capture.prearm_first_loss))
                .unwrap_or((None, None));
            let ids: Vec<crate::discovery::identity::PinnedObjectId> = self
                .prearm_watch
                .prearm_state
                .watches()
                .keys()
                .copied()
                .collect();
            for id in ids {
                let armed_since = self.prearm_watch.prearm_state.get(id).and_then(|watch| {
                    (watch.render().state == crate::render::PrearmWatchState::Armed)
                        .then(|| watch.render().since_ns)
                        .flatten()
                });
                let Some(since) = armed_since else {
                    continue;
                };
                let first_bound = first_loss.map(|loss| {
                    let base = loss
                        .clean_before_ns
                        .map_or(loss.baseline_ns, |clean| clean.min(loss.baseline_ns));
                    base.max(since)
                });
                let current_bound = clean.map(|proven| proven.max(since));
                let bound = match (first_bound, current_bound) {
                    (Some(first), Some(current)) => Some(first.min(current)),
                    (Some(first), None) => Some(first),
                    (None, Some(current)) => Some(current),
                    (None, None) => None,
                };
                if let Some(watch) = self.prearm_watch.prearm_state.get_mut(id) {
                    watch.cap_verified_to(bound);
                    watch.end(loss_cause, stop);
                }
            }
        }
        self.prearm_watch.prearm_state.end_all(cause, stop);
        self.prearm_watch.prearm_state.clamp_all_to_stop(stop);
    }
}
