//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;

impl InventoryAttachSet {
    /// Absorbs one pass's Inventory lowering. `pins` must be the aggregate
    /// the plan was lowered from: plan object IDs index it and nothing else.
    pub(crate) fn absorb(&mut self, plan: &AttachPlan, pins: &PinnedObjects) -> AbsorbOutcome {
        self.absorb_with(plan, pins, None)
    }

    pub(super) fn absorb_with(
        &mut self,
        plan: &AttachPlan,
        pins: &PinnedObjects,
        mut prepared: Option<&mut PreparedProviderFacts>,
    ) -> AbsorbOutcome {
        self.second_readings_until = None;
        let mut outcome = AbsorbOutcome::default();
        let refused: BTreeMap<PinnedObjectId, String> = plan
            .refused_modules()
            .map(|(object, skip)| (object, skip.reason.clone()))
            .collect();
        if plan.admission_policy() != AdmissionPolicy::Inventory(self.budget) {
            for object in plan
                .modules
                .iter()
                .map(|module| module.object)
                .chain(refused.keys().copied())
            {
                if let Some(key) = module_key(pins, object) {
                    outcome.verdicts.insert(
                        key,
                        AttachVerdict::Refused {
                            reason: POLICY_MISMATCH.into(),
                        },
                    );
                }
            }
            return outcome;
        }

        // Keys sharing this pass's aggregate with a witness-proven
        // pre-copy-up observation: verdicts and Known matches note
        // under these, so pair-module decisions read per pass while
        // steady modules stay quiet.
        let pair_keys: BTreeSet<ObjectKey> = pins
            .pinned()
            .filter(|summary| summary.pre_copy_up)
            .map(|summary| summary.key)
            .collect();
        // Every object an active slot attaches into, resolved once.
        let mut resolved: BTreeMap<PinnedObjectId, Resolution> = BTreeMap::new();
        for slot in plan.slots.iter().filter(|slot| plan.is_active(slot.index)) {
            if let std::collections::btree_map::Entry::Vacant(entry) = resolved.entry(slot.object) {
                entry.insert(self.resolve(
                    pins,
                    slot.object,
                    &mut outcome.gaps,
                    prepared.as_deref(),
                    &mut outcome.decisions,
                    &pair_keys,
                ));
            }
        }
        // An object marked changed later in this same resolution loop
        // (another plan object reaching it by raw key) is never extended,
        // whichever plan object resolved to it first.
        for resolution in resolved.values_mut() {
            if let Resolution::Known(object) = *resolution
                && let Some(reason) = &self.objects[object.0 as usize].changed
            {
                *resolution = Resolution::Blocked {
                    reason: reason.clone(),
                    recorded: true,
                };
            }
        }
        // Joint same-digest pairs: two fresh identities under a key
        // that holds no live member, one witness-proven pre-copy-up
        // and one plain, naming one digest. Each resolved Fresh
        // against the empty key, so the pair-proof gate never ran —
        // but no proof can link one digest, and sequential passes
        // refuse the plain side. The plain side is refused here too,
        // whichever plan order it resolved in, and its premature
        // fresh note is recalled; the pass then reads exactly like
        // the sequential one it converges to. Anything else keeps
        // today's routing: divergent digests with the split are what
        // the proof links (sequential passes admit both too), and a
        // live member anchors the key through the paths above.
        {
            let mut fresh_by_key: BTreeMap<ObjectKey, Vec<(PinnedObjectId, String, String, bool)>> =
                BTreeMap::new();
            for slot in plan.slots.iter().filter(|slot| plan.is_active(slot.index)) {
                if matches!(resolved.get(&slot.object), Some(Resolution::Fresh))
                    && let Some(summary) = pins.summary(slot.object)
                {
                    // Slots are per endpoint; the arbitration below is
                    // per object, so each object joins its key once —
                    // otherwise one plain object earns a refusal note
                    // per endpoint and can fill the note cap alone.
                    let fresh = fresh_by_key.entry(summary.key).or_default();
                    if !fresh.iter().any(|(id, _, _, _)| *id == slot.object) {
                        fresh.push((
                            slot.object,
                            summary.path.to_string(),
                            summary.sha256.to_string(),
                            summary.pre_copy_up,
                        ));
                    }
                }
            }
            for (key, fresh) in &fresh_by_key {
                if fresh.len() < 2
                    || self
                        .by_raw
                        .get(key)
                        .is_some_and(|members| !members.is_empty())
                {
                    continue;
                }
                let digest = fresh[0].2.clone();
                if fresh.iter().any(|(_, _, sha, _)| *sha != digest) {
                    continue;
                }
                let plains: Vec<(PinnedObjectId, String)> = fresh
                    .iter()
                    .filter(|(_, _, _, pre)| !pre)
                    .map(|(id, path, _, _)| (*id, path.clone()))
                    .collect();
                if plains.is_empty() || plains.len() == fresh.len() {
                    continue;
                }
                outcome.decisions.recall_fresh(*key, &digest, false);
                for (id, path) in plains {
                    resolved.insert(
                        id,
                        Resolution::Blocked {
                            reason: Self::no_companion_reason(&path),
                            recorded: false,
                        },
                    );
                    outcome.decisions.push(AttachDecisionNote {
                        key: *key,
                        path,
                        branch: "blocked-no-companion",
                        retained: Some(digest.clone()),
                        incoming: digest.clone(),
                        incoming_pre: false,
                        direction: None,
                        endpoints: None,
                    });
                }
            }
        }
        // Each module's demand: the exact targets of the active slots it
        // owns. A target two modules claim is one endpoint in both.
        let owners: BTreeMap<ModuleId, PinnedObjectId> = plan
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        let mut demand: BTreeMap<PinnedObjectId, BTreeSet<(PinnedObjectId, u64)>> = BTreeMap::new();
        // Keymeta Task 7 (spec §17.4): the union of names resolving
        // at each target, for the single-info-function rule. Slots
        // sharing a target union their names.
        let mut slot_names: BTreeMap<(PinnedObjectId, u64), Vec<String>> = BTreeMap::new();
        for slot in plan.slots.iter().filter(|slot| plan.is_active(slot.index)) {
            for module in &slot.module_ids {
                if let Some(object) = owners.get(module) {
                    demand
                        .entry(*object)
                        .or_default()
                        .insert((slot.object, slot.file_offset));
                }
            }
            let entry = slot_names
                .entry((slot.object, slot.file_offset))
                .or_default();
            for name in &slot.names {
                if !entry.contains(name) {
                    entry.push(name.clone());
                }
            }
        }

        // Refused by this pass's lowering: nothing is added. A module that
        // already holds endpoints keeps them, and the refusal is disclosed.
        for (object, reason) in &refused {
            let Some(key) = module_key(pins, *object) else {
                continue;
            };
            let verdict = match self.modules.get(&key).map(|record| record.endpoints) {
                Some(kept) if kept > 0 => AttachVerdict::Admitted {
                    endpoints: kept,
                    reasons: vec![format!(
                        "this pass's Inventory lowering refused the module ({reason}); \
                         the attach set keeps the {kept} retained {} it holds and adds none",
                        endpoint_noun(kept)
                    )],
                },
                _ => AttachVerdict::Refused {
                    reason: reason.clone(),
                },
            };
            if pair_keys.contains(&key.object)
                && let Some(summary) = pins.summary(*object)
            {
                let (branch, endpoints) = match &verdict {
                    AttachVerdict::Admitted { endpoints, .. } => {
                        ("verdict-admitted", Some(*endpoints))
                    }
                    AttachVerdict::Refused { .. } => ("verdict-refused", None),
                };
                outcome.decisions.push(AttachDecisionNote {
                    key: key.object,
                    path: summary.path.to_string(),
                    branch,
                    retained: None,
                    incoming: key.sha256.clone(),
                    incoming_pre: summary.pre_copy_up,
                    direction: None,
                    endpoints,
                });
            }
            Self::insert_verdict(&mut outcome.verdicts, key, verdict);
        }
        // Admitted by the lowering: decided in plan order against the
        // capture-lifetime budget.
        let none = BTreeSet::new();
        let mut decided = BTreeSet::new();
        for module in &plan.modules {
            if refused.contains_key(&module.object) || !decided.insert(module.object) {
                continue;
            }
            let Some(key) = module_key(pins, module.object) else {
                continue;
            };
            let wanted = demand.get(&module.object).unwrap_or(&none);
            let verdict = self.admit(
                &key,
                &module.path,
                wanted,
                &slot_names,
                &mut resolved,
                pins,
                &mut outcome,
                prepared.as_deref_mut(),
                &pair_keys,
            );
            Self::insert_verdict(&mut outcome.verdicts, key, verdict);
        }
        outcome.slot_matches = self.slot_matches_for_outcome(plan, &resolved);
        outcome
    }

    /// Matches this absorb's endpoints against its plan's active
    /// slots: slot `S` matches endpoint `(R, O)` when `S` is active,
    /// names offset `O`, resolved to retained object `R`, and `R`
    /// carries an endpoint at `O` (freshly minted or reused from an
    /// earlier pass). Resolution to `Known` already proved the
    /// same-object identity (by raw key or by content, through live
    /// reads or already-prepared facts), so this performs no reads
    /// of its own on either path.
    fn slot_matches_for_outcome(
        &self,
        plan: &AttachPlan,
        resolved: &BTreeMap<PinnedObjectId, Resolution>,
    ) -> Vec<(EndpointId, Vec<usize>)> {
        let mut by_endpoint: BTreeMap<EndpointId, Vec<usize>> = BTreeMap::new();
        for (position, slot) in plan.slots.iter().enumerate() {
            if !plan.is_active(slot.index) {
                continue;
            }
            let Some(Resolution::Known(retained)) = resolved.get(&slot.object) else {
                continue;
            };
            if let Some(endpoint) = self.by_endpoint.get(&(*retained, slot.file_offset)) {
                by_endpoint.entry(*endpoint).or_default().push(position);
            }
        }
        by_endpoint.into_iter().collect()
    }

    /// Inserts a module verdict, merging same-key collisions so an
    /// admission is never overwritten by a refusal: the joint pair's
    /// pre and plain modules share one module key, and the pre
    /// side's admission must stand with the plain side's refusal
    /// disclosed — like the sequential passes, where the refusal
    /// arrives a pass later and is noted beside the standing
    /// admission. Same-kind collisions keep today's last-wins.
    fn insert_verdict(
        verdicts: &mut BTreeMap<AttachModuleKey, AttachVerdict>,
        key: AttachModuleKey,
        verdict: AttachVerdict,
    ) {
        match verdicts.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(verdict);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let merged = match (entry.get(), &verdict) {
                    (
                        AttachVerdict::Admitted { endpoints, reasons },
                        AttachVerdict::Refused { reason },
                    ) => {
                        let mut reasons = reasons.clone();
                        reasons.push(format!(
                            "a same-pass verdict read refused ({reason}) and was not applied: \
                             the admitted verdict stands"
                        ));
                        AttachVerdict::Admitted {
                            endpoints: *endpoints,
                            reasons,
                        }
                    }
                    (
                        AttachVerdict::Refused { reason },
                        AttachVerdict::Admitted { endpoints, reasons },
                    ) => {
                        let mut reasons = reasons.clone();
                        reasons.push(format!(
                            "a same-pass verdict read refused ({reason}) and was not applied: \
                             the admitted verdict stands"
                        ));
                        AttachVerdict::Admitted {
                            endpoints: *endpoints,
                            reasons,
                        }
                    }
                    _ => verdict,
                };
                entry.insert(merged);
            }
        }
    }

    /// Whether any of a module's demand carries the witness-proven
    /// pre-copy-up mark: the verdict note's `pre` flag.
    fn demand_pre(wanted: &BTreeSet<(PinnedObjectId, u64)>, pins: &PinnedObjects) -> bool {
        wanted.iter().any(|(object, _)| {
            pins.summary(*object)
                .is_some_and(|summary| summary.pre_copy_up)
        })
    }

    /// Admits one module's demand whole, or refuses its growth whole.
    #[allow(clippy::too_many_arguments)] // Optional prepared provider custody adds one internal argument.
    pub(super) fn admit(
        &mut self,
        key: &AttachModuleKey,
        path: &str,
        wanted: &BTreeSet<(PinnedObjectId, u64)>,
        slot_names: &BTreeMap<(PinnedObjectId, u64), Vec<String>>,
        resolved: &mut BTreeMap<PinnedObjectId, Resolution>,
        pins: &PinnedObjects,
        outcome: &mut AbsorbOutcome,
        prepared: Option<&mut PreparedProviderFacts>,
        pair_keys: &BTreeSet<ObjectKey>,
    ) -> AttachVerdict {
        let mut kept = 0usize;
        let mut fresh: Vec<(PinnedObjectId, u64)> = Vec::new();
        let mut blocked: Option<(String, bool, RefusalKind)> = None;
        let mut blocked_count = 0usize;
        for &(object, offset) in wanted {
            match resolved.get(&object) {
                Some(Resolution::Known(retained))
                    if self.by_endpoint.contains_key(&(*retained, offset)) =>
                {
                    kept += 1;
                    // Keymeta Task 7 (spec §17.4): a later pass can add
                    // names at a retained endpoint. When this pass
                    // explicitly names the target with a set that no
                    // longer resolves to the retained kind, revoke INFO
                    // there: clear to usage-only (irreversible, usage
                    // intact), report the endpoint for capture
                    // revocation and count the alias gap once. A
                    // usage-only endpoint never upgrades.
                    if let Some(names) = slot_names.get(&(object, offset)) {
                        let current = info_kind_for_slot_names(names);
                        let id = self.by_endpoint[&(*retained, offset)];
                        let kept_endpoint = &mut self.endpoints[id.0 as usize];
                        if kept_endpoint.info_kind.is_some() && current != kept_endpoint.info_kind {
                            kept_endpoint.info_kind = None;
                            outcome.info_revoked.push(id);
                            outcome.info_aliased = outcome.info_aliased.saturating_add(1);
                        }
                    }
                }
                Some(Resolution::Known(_) | Resolution::Fresh) => fresh.push((object, offset)),
                Some(Resolution::Blocked { reason, recorded }) => {
                    blocked_count += 1;
                    blocked.get_or_insert_with(|| {
                        (reason.clone(), *recorded, RefusalKind::Unresolvable)
                    });
                }
                None => {
                    blocked_count += 1;
                    blocked.get_or_insert_with(|| {
                        (
                            format!("plan object {} was never resolved", object.0),
                            false,
                            RefusalKind::Unresolvable,
                        )
                    });
                }
            }
        }
        let limit = self.limit();
        let needed = fresh.len() + blocked_count;
        let refusal = if let Some((cause, recorded, kind)) = blocked {
            Some(Refusal {
                cause,
                recorded,
                kind,
                budget: None,
            })
        } else if !self.modules.contains_key(key) && self.modules.len() >= limit {
            Some(Refusal {
                cause: format!(
                    "the inventory attach set holds {} of {limit} module records",
                    self.modules.len()
                ),
                recorded: false,
                kind: RefusalKind::ModuleRecords,
                budget: Some((MODULE_RESOURCE, limit, self.modules.len() + 1)),
            })
        } else if self.endpoints.len() + fresh.len() > limit {
            Some(Refusal {
                cause: format!(
                    "the inventory attach set holds {} of {limit} capture-lifetime \
                     endpoints and never reuses an endpoint ID",
                    self.endpoints.len()
                ),
                recorded: false,
                kind: RefusalKind::Endpoints,
                budget: Some((ENDPOINT_RESOURCE, limit, self.endpoints.len() + fresh.len())),
            })
        } else {
            match self.add(
                &fresh,
                slot_names,
                resolved,
                pins,
                &mut outcome.delta,
                prepared,
            ) {
                Ok(aliased) => {
                    outcome.info_aliased = outcome.info_aliased.saturating_add(aliased);
                    None
                }
                Err(cause) => Some(Refusal {
                    cause,
                    recorded: false,
                    kind: RefusalKind::Retention,
                    budget: None,
                }),
            }
        };
        match refusal.as_ref().map(|refusal| refusal.kind) {
            Some(RefusalKind::Endpoints) => {
                self.endpoint_refusals = self.endpoint_refusals.saturating_add(1);
            }
            Some(RefusalKind::ModuleRecords) => {
                self.module_record_refusals = self.module_record_refusals.saturating_add(1);
            }
            _ => {}
        }
        let Some(Refusal {
            cause,
            recorded,
            kind,
            budget,
        }) = refusal
        else {
            let endpoints = kept + fresh.len();
            let members = self.members_of(wanted, resolved);
            self.record_module(key, endpoints, members);
            if pair_keys.contains(&key.object) {
                outcome.decisions.push(AttachDecisionNote {
                    key: key.object,
                    path: path.to_string(),
                    branch: "verdict-admitted",
                    retained: None,
                    incoming: key.sha256.clone(),
                    incoming_pre: Self::demand_pre(wanted, pins),
                    direction: None,
                    endpoints: Some(endpoints),
                });
            }
            return AttachVerdict::Admitted {
                endpoints,
                reasons: Vec::new(),
            };
        };
        // Partial coverage belongs only to a module this set admitted
        // before: `kept` alone can count targets another module added.
        let verdict = if kept > 0 && self.modules.contains_key(key) {
            let members = self.members_of(wanted, resolved);
            self.record_module(key, kept, members);
            // The plan's growth-omission prefix, so
            // `plan::growth_omitted_count` reads the omitted count.
            AttachVerdict::Admitted {
                endpoints: kept,
                reasons: vec![format!(
                    "admitted module needs {needed} more; {cause} - {needed} {} not added; \
                     kept its {kept} retained {}",
                    endpoint_noun(needed),
                    endpoint_noun(kept)
                )],
            }
        } else {
            AttachVerdict::Refused {
                reason: format!(
                    "{path} needs {needed} more {}; {cause} - refusing to add a prefix",
                    endpoint_noun(needed)
                ),
            }
        };
        if pair_keys.contains(&key.object) {
            let (branch, endpoints) = match &verdict {
                AttachVerdict::Admitted { endpoints, .. } => ("verdict-admitted", Some(*endpoints)),
                AttachVerdict::Refused { .. } => ("verdict-refused", None),
            };
            outcome.decisions.push(AttachDecisionNote {
                key: key.object,
                path: path.to_string(),
                branch,
                retained: None,
                incoming: key.sha256.clone(),
                incoming_pre: Self::demand_pre(wanted, pins),
                direction: None,
                endpoints,
            });
        }
        if !recorded {
            let reason = match &verdict {
                AttachVerdict::Refused { reason } => reason.clone(),
                AttachVerdict::Admitted { reasons, .. } => format!("{path}: {}", reasons[0]),
            };
            self.report(key, kind, reason, budget, &mut outcome.gaps);
        }
        verdict
    }

    /// Records a refusal gap once per `(module, kind)`: a different kind of
    /// refusal for one module is its own gap. The memo is bounded by the
    /// endpoint budget; past it one overflow gap is recorded and later
    /// refusals stay visible in module verdicts only.
    fn report(
        &mut self,
        key: &AttachModuleKey,
        kind: RefusalKind,
        reason: String,
        budget: Option<(&'static str, usize, usize)>,
        gaps: &mut Vec<AttachGap>,
    ) {
        let memo = (key.clone(), kind);
        if self.reported.contains(&memo) {
            return;
        }
        if self.reported.len() >= self.limit() {
            if !self.reported_overflow {
                self.reported_overflow = true;
                gaps.push(AttachGap {
                    subject: GAP_OVERFLOW_SUBJECT.into(),
                    reason: format!(
                        "{} distinct attach-set refusals were recorded; further refusals \
                         are reported in module admission verdicts only",
                        self.reported.len()
                    ),
                    budget: None,
                });
            }
            return;
        }
        self.reported.insert(memo);
        gaps.push(AttachGap {
            subject: REFUSED_SUBJECT.into(),
            reason,
            budget,
        });
    }

    /// Retains every new object first, so a failed retention adds nothing,
    /// then appends the new endpoints in demand order.
    fn add(
        &mut self,
        fresh: &[(PinnedObjectId, u64)],
        slot_names: &BTreeMap<(PinnedObjectId, u64), Vec<String>>,
        resolved: &mut BTreeMap<PinnedObjectId, Resolution>,
        pins: &PinnedObjects,
        delta: &mut TargetDelta,
        mut prepared: Option<&mut PreparedProviderFacts>,
    ) -> Result<u64, String> {
        let mut aliased = 0u64;
        let mut retained: Vec<(PinnedObjectId, RetainedInventoryTarget)> = Vec::new();
        for &(object, _) in fresh {
            if matches!(resolved.get(&object), Some(Resolution::Fresh))
                && !retained.iter().any(|(id, _)| *id == object)
            {
                let target = if let Some(facts) = prepared.as_deref() {
                    facts
                        .inputs
                        .get(&object)
                        .ok_or_else(|| "cgroup provider input was not prepared".to_string())?
                        .share()
                } else {
                    let target = pins.retain_inventory_target(object);
                    #[cfg(test)]
                    provider_read_test::retention_returned();
                    target?
                };
                retained.push((object, target));
            }
        }
        for (object, target) in retained {
            let id = AttachObjectId(self.objects.len() as u32);
            if let Some(facts) = prepared.as_deref_mut() {
                facts.origins.insert(id, object);
            }
            self.by_raw.entry(target.object_key()).or_default().push(id);
            self.by_content
                .entry(target.content_key())
                .or_default()
                .push(id);
            self.objects.push(RetainedObject {
                target,
                changed: None,
            });
            resolved.insert(object, Resolution::Known(id));
            delta.objects.push(id);
        }
        for &(object, file_offset) in fresh {
            let Some(Resolution::Known(retained)) = resolved.get(&object).cloned() else {
                return Err(format!("plan object {} was not retained", object.0));
            };
            if self.by_endpoint.contains_key(&(retained, file_offset)) {
                continue;
            }
            let names = slot_names.get(&(object, file_offset));
            // Keymeta Task 7 (spec §17.7): info capture is off
            // unless the operator opts in — unrecognized info
            // functions stay plain usage endpoints and count no
            // alias gap.
            let info_kind = if self.info_capture {
                names.and_then(|names| info_kind_for_slot_names(names))
            } else {
                None
            };
            // Keymeta Task 7 (spec §17.4): names involving an info
            // function without resolving to exactly one keep the
            // usage entry and count the aliased gap.
            if self.info_capture
                && info_kind.is_none()
                && names.is_some_and(|names| {
                    names.iter().any(|name| {
                        p11scope_ebpf_common::inventory_info::info_kind_for_function(name).is_some()
                    })
                })
            {
                aliased = aliased.saturating_add(1);
            }
            let endpoint = AttachEndpoint {
                id: EndpointId(self.endpoints.len() as u32),
                object: retained,
                file_offset,
                abi: self.objects[retained.0 as usize].target.abi(),
                info_kind,
            };
            self.by_endpoint
                .insert((retained, file_offset), endpoint.id);
            self.invalidate_count_memberships();
            self.endpoints.push(endpoint);
            self.drain_hint.push(usize::MAX);
            delta.endpoints.push(endpoint);
        }
        Ok(aliased)
    }

    pub(super) fn limit(&self) -> usize {
        usize::try_from(self.budget.endpoint_limit()).unwrap_or(usize::MAX)
    }
}
