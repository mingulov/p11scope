//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

mod admission;
mod shared_shapes;
use self::admission::admit_group;
use self::shared_shapes::shared_unstable_targets;

#[allow(clippy::too_many_arguments)]
pub(super) fn merge(
    discovered: Vec<Discovered<'_>>,
    vendor_interfaces: usize,
    interface_list: String,
    new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    allocated: ExistingAllocation<'_>,
    broad_admit: bool,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    let capacity = admission_policy.endpoint_limit();
    let existing_slots = allocated.active;
    // Reuse (Detailed only): cleared retired keys reoccupy their old
    // positions at extend, so they cost no new slot. Counters publish by
    // position and Inventory owns its own budget — neither reuses, and
    // their revivable input stays empty. Cross-ID same-file reclaim reads
    // the same clearance plus the prior plan's known identities: a new pin
    // for the same file reuses a revivable retired index with the same
    // file offset, path, names/descriptor and a positive identity match.
    let revival_allowed = matches!(admission_policy, AdmissionPolicy::Detailed(_));
    let memory = RetiredMemory {
        revivable: allocated.revivable,
        retired_keys: allocated.retired_keys,
        retired_slots: allocated.retired_slots,
        slots: allocated.prior_slots,
        identities: allocated.prior_identities,
    };
    let retired_index = memory.cross_index();
    let mut claimed_positions: BTreeSet<usize> = BTreeSet::new();
    let mut reclaimed: BTreeMap<AttachKey, usize> = BTreeMap::new();
    let mut groups: Vec<Vec<Discovered<'_>>> = Vec::new();
    let mut group_positions: BTreeMap<PinnedObjectId, usize> = BTreeMap::new();
    for module in without_guesses_beside_proven(discovered) {
        let position = *group_positions.entry(module.object).or_insert_with(|| {
            let position = groups.len();
            groups.push(Vec::new());
            position
        });
        groups[position].push(module);
    }

    // Admission is decided first — in value order for a shared scope — and
    // modules are built afterwards in discovery order, so module IDs, slot
    // order and record order stay what discovery saw whichever order decided
    // admission. A named scope decides in discovery order: first-come.
    let shared = admission_scope == AdmissionScope::Shared;
    let classes: Vec<(AdmissionClass, usize)> =
        groups.iter().map(|group| admission_class(group)).collect();
    // Gross fresh demand per group: distinct exact targets not already
    // active. Computed once before ordering and ignoring cross-group
    // claiming, so it is order-independent. Small providers decide
    // first within their class, so more of the machine stays watched
    // when slots get scarce.
    let demands: Vec<usize> = groups
        .iter()
        .map(|group| {
            group
                .iter()
                .flat_map(|module| &module.targets)
                .map(|target| AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .filter(|key| !existing_slots.contains_key(key))
                .collect::<BTreeSet<_>>()
                .len()
        })
        .collect();
    let mut order: Vec<usize> = (0..groups.len()).collect();
    if shared {
        order.sort_by_key(|&position| {
            (
                classes[position],
                demands[position],
                groups[position][0].key,
                position,
            )
        });
    } else {
        // Named scope keeps first-come discovery order for providers, but a
        // recognized proxy closure array is decided last in every scope, so
        // providers claim the room first; the first-plan rule plus the
        // reserve cap below keep an early prefix from crowding out a
        // provider decoded later. Stable, so discovery order holds within
        // each partition.
        order.sort_by_key(|&position| classes[position].0 == AdmissionClass::ClosureArray);
    }
    let reserve = shared_scope_reserve(capacity);
    let shared_unstable = shared_unstable_targets(&groups, admission_policy);
    // PA-9/C1: the late-start prefix is granted only when the capture's
    // first plan also admitted a non-closure provider onto at least one
    // slot. An initial build IS the first plan: closures decide after every
    // provider in each scope, so this is known when a closure decides, and
    // it is set below as providers are admitted. A provider refused whole,
    // or one with nothing attachable, does not count. A rebuild carries
    // what its first plan held. A closure without such a provider in the
    // first plan is treated like a mid-capture one below (published tables
    // only, or the named exception), so a backend decoded later still fits.
    let mut first_plan_had_provider = match allocated.first_plan {
        Some(_) => allocated.first_plan_had_provider,
        None => false,
    };
    // PA-5 C1 plus the operator-named exception: the heuristic closure
    // prefix is allowed only for a closure object already mapped when the
    // capture's first plan was built (the late-start case), or whose
    // opened file matched an operator-named `--module` input. Any other
    // closure first mapped during the capture never gets the prefix; it
    // admits only its publication-authorized tables below. Generic object
    // identity only — no provider names, offsets or symbols.
    // Retired slots stay allocated for the capture lifetime; cleared
    // ones are reoccupied by same-target revival, and refusals say the
    // running retired count apart from the active endpoints.
    let retired = allocated.slots.saturating_sub(existing_slots.len());
    // Retired cells whose exact targets departed this discovery. A failed
    // attach also leaves an inactive cell, but its endpoint is still listed
    // and is retried; that is not the churn the named reserve protects a
    // later corroborated arrival from. Named scope arms the reserve only on
    // departed endpoints; Shared always reserves.
    let discovered_keys: BTreeSet<AttachKey> = groups
        .iter()
        .flat_map(|group| group.iter())
        .flat_map(|module| &module.targets)
        .map(|target| AttachKey {
            object: target.object,
            file_offset: target.file_offset,
        })
        .collect();
    let retired_churn = allocated
        .retired_keys
        .iter()
        .flat_map(|(key, remembered)| remembered.iter().map(move |position| (key, position)))
        .filter(|(key, position)| {
            allocated.retired_slots.contains(position) && !discovered_keys.contains(key)
        })
        .count();
    let paths: BTreeMap<PinnedObjectId, &str> = groups
        .iter()
        .map(|group| (group[0].object, group[0].path))
        .collect();
    // Active endpoints by provider object, for refusal messages: what the
    // current plan holds, updated as each module of this merge is decided.
    let mut holding: BTreeMap<PinnedObjectId, usize> = allocated
        .owned
        .iter()
        .map(|(object, keys)| (*object, keys.len()))
        .collect();
    // Exact targets an earlier-decided module of this merge admitted fresh.
    let mut claimed: BTreeSet<AttachKey> = BTreeSet::new();
    let mut decisions: Vec<Option<AdmissionDecision>> = (0..groups.len()).map(|_| None).collect();
    let mut uncorroborated_candidates = 0u64;
    let mut allocated_slots = allocated.slots;
    // Revived keys un-retire as groups admit: later refusals in this
    // merge report the running retired count, not the pre-merge one.
    let mut revived_total = 0usize;
    // PA-5 C1+M3: a closure array takes heuristic room only when no real
    // provider was refused whole or omitted its growth ahead of it. Closures
    // decide last, so this is known. A prefix never hides a loss.
    let mut provider_refused = false;
    let mut provider_omitted = false;
    for position in order {
        let group = &groups[position];
        let object = group[0].object;
        let path = group[0].path;
        let (class, table_count) = classes[position];
        let is_detailed_closure = class == AdmissionClass::ClosureArray
            && matches!(admission_policy, AdmissionPolicy::Detailed(_))
            && !broad_admit;
        // Late-start when the object was in the capture's first plan input
        // and that plan also held a non-closure provider (PA-9/C1). An
        // initial build's input IS its first plan; a rebuild compares
        // against the carried set and the carried provider flag. A closure
        // alone in the first plan reads as mid-capture everywhere below.
        let closure_late_start = match allocated.first_plan {
            None => true,
            Some(first) => first.contains(&object),
        } && first_plan_had_provider;
        // Operator-named exception: any scan piece of this object matched an
        // operator-named `--module` input at scan time. Generic object
        // identity only — no provider names, offsets or symbols.
        let closure_named = group.iter().any(|module| module.module_named);
        // PA-5 C1+M3 plus the operator-named exception, extended to every
        // scope by JK-22a: a Detailed closure array, late-start (PA-9/C1:
        // beside a provider in the first plan) or operator-named, with no
        // provider refused or omitted ahead of it, may take its
        // leading-templates prefix — a late-start named closure falls back
        // to it when whole does not fit, a mid-capture named one starts at
        // it — outside the reserve, so at least the reserve (128 of 512
        // slots) stays free and one later standard function list (at most
        // 104 entries) always fits; a second later provider may be refused
        // by name. Closures decide last in every scope, so backends claim
        // room first and keep attaching exactly; an unnamed closure admits
        // only its published tables below.
        let closure_prefix_allowed = is_detailed_closure
            && (closure_late_start || closure_named)
            && !provider_refused
            && !provider_omitted;
        // PA-5 C2+M4 as amended by JK-22a: shared scope admits every
        // non-operator, non-closure module whole or not at all; a Detailed
        // closure keeps whole only when late-start — an unnamed one still
        // skips whole for published-only below, a mid-capture named one
        // starts at its prefix attempt — and a prefix-allowed closure
        // retries as its reserve-capped prefix before published-only,
        // like a named scope.
        // Inventory/Counters and broad admit keep their complete-union whole.
        let whole_original = broad_admit
            || admission_policy.admits_complete_validated_union()
            || (class == AdmissionClass::ClosureArray
                && (!is_detailed_closure || closure_late_start))
            || (shared && class != AdmissionClass::Operator);
        // G-03: the exact targets this module already has attached — active
        // in the current plan with this module among their owners — that its
        // sources still list. Empty for a module new to the capture.
        let kept: BTreeSet<AttachKey> = allocated
            .owned
            .get(&object)
            .map(|owned| {
                group
                    .iter()
                    .flat_map(|module| &module.targets)
                    .map(|target| AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    })
                    .filter(|key| owned.contains(key))
                    .collect()
            })
            .unwrap_or_default();
        // A Detailed closure's whole and prefix budgets leave the reserve
        // free (M4); its published-only retry below uses the full budget, as
        // do corroborated tables. Detailed uncorroborated modules keep the
        // reserve in Shared always, and in Named once churn has retired
        // slots, so a provider corroborated later still fits; initial Named
        // builds keep first-come full capacity. Inventory/Counters keep
        // their scoped rule (Shared reserves, Named does not).
        let reserved = if is_detailed_closure {
            // A late-start named closure starts whole (reserve-capped,
            // M4); anything else starts published-only (full budget,
            // corroborated tables), except a mid-capture named closure,
            // which starts at the reserve-capped prefix attempt. The
            // passes below re-cap accordingly.
            closure_late_start
        } else if matches!(admission_policy, AdmissionPolicy::Detailed(_)) {
            // The reserve holds room for a *new* corroborated arrival. An
            // already-admitted heuristic module keeps its active endpoints
            // — they are already allocated, so re-admitting them adds
            // nothing to the budget — but its *new* growth still stops at
            // capacity - reserve. Letting a rescan grow into the reserve
            // would starve the corroborated provider the reserve protects;
            // the kept-only retry preserves the active footprint when that
            // growth is refused.
            class.leaves_reserve() && (shared || retired_churn > 0)
        } else {
            shared && class.leaves_reserve()
        };
        // Route A (publication-driven admission): an unnamed Detailed
        // closure admits published tables only, never a heuristic prefix,
        // in every scope and arrival order — except the bounded whole
        // below. Publication evidence is a live return, interface linkage,
        // a manifest, or export agreement
        // (`table_observation_authorized`); unpublished templates take no
        // slots, so a forwarding layer can never crowd out a provider.
        // Sole prefix exception, proven by the remote-client cell: an
        // operator-named closure (`--module <path>`) keeps its
        // reserve-capped prefix (whole first when late-start), because a
        // remote client's tables are only ever handed out before any
        // export probe can observe the return (the client module is
        // classed as a closure array).
        let closure_named_exception =
            is_detailed_closure && closure_named && closure_prefix_allowed;
        // Bounded whole: an unnamed Detailed closure already loaded beside
        // a provider when the capture started (PA-9/C1) tries whole first
        // when no provider was refused or omitted ahead of it (via
        // `closure_prefix_allowed`); the whole pass below admits it only
        // when its complete fresh target union fits one standard function
        // list. Generic object size only — no provider names. Decided
        // after every provider and outside the reserve, so a forwarding
        // layer can never crowd one out; anything bigger falls through to
        // published-only.
        let closure_bounded_whole =
            is_detailed_closure && closure_late_start && !closure_named && closure_prefix_allowed;
        let closure_published_only_first =
            is_detailed_closure && !closure_named_exception && !closure_bounded_whole;
        let budget = GroupBudget {
            policy: admission_policy,
            ceiling: if reserved {
                capacity.saturating_sub(reserve)
            } else {
                capacity
            },
        };
        // The one reclaim assignment this group's budget may ride free on:
        // computed here from the prior plan's cleared retired memory and the
        // returning targets' robust predicted shape, then committed on
        // admission. Merge, capacity validation and extend all apply this
        // exact set, one position per key and one key per position.
        let tickets = if revival_allowed {
            reclaim_tickets(
                group,
                &memory,
                &retired_index,
                new_identities,
                existing_slots,
                &claimed,
                &claimed_positions,
                admission_policy,
                &shared_unstable,
            )
        } else {
            BTreeMap::new()
        };
        let (outcome, refused_growth, awaiting_publication) = admit_group(
            group,
            class,
            admission_policy,
            budget,
            capacity,
            reserve,
            whole_original,
            shared,
            broad_admit,
            revival_allowed,
            is_detailed_closure,
            closure_late_start,
            closure_named,
            closure_prefix_allowed,
            closure_bounded_whole,
            closure_published_only_first,
            &kept,
            &claimed,
            existing_slots,
            &tickets,
            allocated_slots,
            &mut uncorroborated_candidates,
        );
        let (
            fresh,
            admitted,
            closure_prefix,
            closure_published_partial,
            provider_prefix,
            revived,
            partial_pick,
        ) = match outcome {
            Ok(admission) => admission,
            Err(refused) => {
                if class != AdmissionClass::ClosureArray {
                    provider_refused = true;
                }
                holding.remove(&object);
                let refusal = CapacityRefusal {
                    policy: admission_policy,
                    needed: refused.len(),
                    capacity,
                    in_use: allocated_slots,
                    retired: retired.saturating_sub(revived_total),
                    holders: slot_holders(&holding, &paths),
                    reserve: reserved.then_some(reserve),
                    closure_tables: (class == AdmissionClass::ClosureArray).then_some(table_count),
                    aim_hint: shared,
                    naming_hint: is_detailed_closure
                        && !shared
                        && !closure_late_start
                        && !closure_named,
                    counter_hint,
                    unpublished: awaiting_publication,
                    broad_admit,
                };
                let reason = refusal.reason();
                let kind = if awaiting_publication {
                    RefusalKind::AwaitingPublication
                } else {
                    RefusalKind::CapacityWhole
                };
                // The kind and the wording agree at construction; later
                // rewordings keep the kind. One direction only: whole
                // refusals interpolate holder paths verbatim, so the text
                // oracle is not a whole-refusal invariant.
                debug_assert!(
                    kind != RefusalKind::AwaitingPublication
                        || is_closure_awaiting_publication(&reason),
                    "awaiting kind without awaiting wording: {reason}"
                );
                decisions[position] = Some(AdmissionDecision::Refused {
                    skipped: Skipped {
                        subject: path.to_string(),
                        reason,
                    },
                    kind,
                });
                continue;
            }
        };
        // PA-5 M3: a provider growth omission blocks the closure prefix
        // below — a prefix never hides a loss. Zero-demand preservation
        // (no record) does not block. A JK-22a provider prefix does not
        // block either: its remainder is a named partial gap beside the
        // closure's, and closures decide last, so providers already claimed
        // room first.
        if class != AdmissionClass::ClosureArray
            && let Some(demand) = &refused_growth
            && !demand.is_empty()
        {
            provider_omitted = true;
        }
        if allocated.first_plan.is_none()
            && class != AdmissionClass::ClosureArray
            && kept.len() + fresh.len() > 0
        {
            first_plan_had_provider = true;
        }
        allocated_slots = admission_policy
            .checked_required(allocated_slots, fresh.len())
            .expect("admitted target union was checked before allocation");
        revived_total += revived.len();
        // Commit only the tickets this admission revived: a spilled or
        // otherwise unbuilt table's ticket stays an unused claim, so it
        // cannot consume the retired position or mark its key claimed for
        // a later group of this merge.
        for (key, position) in tickets.iter().filter(|(key, _)| revived.contains(*key)) {
            claimed_positions.insert(*position);
            reclaimed.insert(*key, *position);
        }
        claimed.extend(fresh.iter().copied());
        claimed.extend(revived.iter().copied());
        holding.insert(object, kept.len() + fresh.len() + revived.len());
        decisions[position] = Some(AdmissionDecision::Admitted {
            admitted,
            refused_growth,
            kept,
            allocated_slots,
            closure_prefix,
            closure_published_partial,
            provider_prefix,
            partial_keys: partial_pick.as_ref().map(|(keys, _, _)| keys.clone()),
            provider_partial: partial_pick.map(|(_, attached, needed)| (attached, needed)),
        });
    }

    let mut positions: BTreeMap<(PinnedObjectId, u64), usize> = BTreeMap::new();
    let mut building: Vec<Building> = Vec::new();
    let mut slot_ordinals: BTreeMap<AttachKey, BTreeSet<SlotOrdinal>> = BTreeMap::new();
    let mut modules = Vec::new();
    let mut modules_skipped = Vec::new();
    let mut refused_module_objects = Vec::new();
    let mut skipped = Vec::new();
    let mut surfaces = Vec::new();
    let mut entries_seen = 0usize;
    for (position, (group, decision)) in groups.into_iter().zip(decisions).enumerate() {
        let key = group[0].key;
        let object = group[0].object;
        let path = group[0].path;
        let source = group[0].source;
        let (class, _) = classes[position];
        entries_seen += decoded_occurrence_count(&group);
        let (
            admitted,
            refused_growth,
            kept,
            allocated_slots,
            closure_prefix,
            closure_published_partial,
            provider_prefix,
            partial_keys,
            provider_partial,
        ) = match decision.expect("merge decides every module before building it") {
            AdmissionDecision::Refused { skipped, kind } => {
                refused_module_objects.push((object, skipped.clone(), kind));
                modules_skipped.push(skipped);
                continue;
            }
            AdmissionDecision::Admitted {
                admitted,
                refused_growth,
                kept,
                allocated_slots,
                closure_prefix,
                closure_published_partial,
                provider_prefix,
                partial_keys,
                provider_partial,
            } => (
                admitted,
                refused_growth,
                kept,
                allocated_slots,
                closure_prefix,
                closure_published_partial,
                provider_prefix,
                partial_keys,
                provider_partial,
            ),
        };
        // Part 0: a prefix-admitted closure names its covered templates.
        // The module is admitted (its prefix counts), but calls through the
        // other templates are not observed — a partial gap, never silent.
        // The `closure_prefix` name travels in the reason so JSON carries it;
        // it is appended, so start-anchored `N of M` readers still match.
        if let Some((covered, total)) = closure_prefix {
            let prefix = Skipped {
                subject: path.to_string(),
                reason: format!(
                    "{covered} of {total} template tables attached; calls through the others are not counted (closure_prefix)"
                ),
            };
            refused_module_objects.push((object, prefix.clone(), RefusalKind::ClosurePrefix));
            modules_skipped.push(prefix);
        }
        // An already-loaded unnamed closure admitted published-only
        // names its covered tables when it spilled unpublished
        // templates. The module is admitted (its published tables
        // count), but calls through the other templates — handed out
        // before the capture started — are not observed: a partial
        // gap, never silent. The `closure_published_only` name travels
        // in the reason so JSON carries it; it is appended, so
        // start-anchored `N of M` readers still match, and the shared
        // `template tables attached` phrasing keeps the partial oracles
        // exact.
        if let Some((covered, total)) = closure_published_partial {
            let partial = Skipped {
                subject: path.to_string(),
                reason: format!(
                    "{covered} of {total} template tables attached; calls through the others are not counted (closure_published_only)"
                ),
            };
            refused_module_objects.push((object, partial.clone(), RefusalKind::ClosurePrefix));
            modules_skipped.push(partial);
        }
        // JK-22a: a prefix-admitted provider names its attached endpoints
        // beside its needed endpoints. The module is admitted (its prefix
        // counts), but calls through the other endpoints are not observed —
        // a partial gap, never silent. The reserve clause travels with the
        // record when the module was held out of the reserve, as in a whole
        // refusal; the `provider_prefix` name is appended, like
        // `closure_prefix` above.
        if let Some((attached, needed)) = provider_prefix {
            let mut reason = format!(
                "{attached} of {needed} endpoints attached; calls through the others are not counted"
            );
            if shared && class.leaves_reserve() {
                reason.push_str(&format!(
                    "; {reserve} are reserved for providers with a corroborated function table"
                ));
            }
            reason.push_str(" (provider_prefix)");
            let prefix = Skipped {
                subject: path.to_string(),
                reason,
            };
            refused_module_objects.push((object, prefix.clone(), RefusalKind::ProviderPrefix));
            modules_skipped.push(prefix);
        }
        // Function-level partial: the module is admitted on its most
        // important endpoints, but calls through the others are not
        // observed — a partial gap, never silent. Same reserve clause
        // and appended tag shape as the table prefix above.
        if let Some((attached, needed)) = provider_partial {
            let mut reason = format!(
                "{attached} of {needed} endpoints attached; calls through the others are not counted"
            );
            if shared && class.leaves_reserve() {
                reason.push_str(&format!(
                    "; {reserve} are reserved for providers with a corroborated function table"
                ));
            }
            reason.push_str(" (provider_partial)");
            let partial = Skipped {
                subject: path.to_string(),
                reason,
            };
            refused_module_objects.push((object, partial.clone(), RefusalKind::ProviderPartial));
            modules_skipped.push(partial);
        }
        // Per scan piece, per table index: admitted above. Manifest pieces
        // carry `None` and admit every target.
        let admitted_instance: Vec<Option<Vec<bool>>> = group
            .iter()
            .enumerate()
            .map(|(piece, module)| {
                module.scan_evidence.as_ref().map(|evidence| {
                    evidence
                        .tables
                        .iter()
                        .enumerate()
                        .map(|(index, table)| admitted.contains(&table_key(piece, index, table)))
                        .collect()
                })
            })
            .collect();

        // One object is one module however many sources described it. A manifest
        // corroborating a scanned module must not read as two rivals claiming the same
        // target: that would make every corroborated slot COUNT_ONLY (§4.7) and turn
        // the fallback `--manifest` of §4.12 into a trapdoor.
        let id = ModuleId(modules.len() as u32);
        modules.push(ModuleSummary {
            id,
            object,
            key,
            path: path.to_string(),
            tables: Vec::new(),
            interfaces: 0,
            source,
            corroborated: false,
            skipped: Vec::new(),
            admission_class: Some(class.label()),
        });
        let mut seen_skips = BTreeSet::new();
        let mut seen_tables = Vec::new();
        let mut seen_surfaces = Vec::new();
        let mut group_surfaces = Vec::new();
        let mut group_skips = Vec::new();
        // A refused growth's endpoints no other module attaches, and the kept
        // endpoints this module stays attached through.
        let mut omitted = BTreeSet::new();
        let mut kept_attached = BTreeSet::new();
        for (piece, module) in group.into_iter().enumerate() {
            debug_assert_eq!(
                module.entries_seen,
                module.targets.len() + module.skipped.len()
            );
            for target in &module.targets {
                if let Some(admit) = admitted_instance.get(piece).and_then(|slot| slot.as_ref()) {
                    // Spilled heuristic tables are evidence, never slots. A
                    // scan target naming no admitted table fails closed.
                    let admitted_table = target
                        .table
                        .and_then(|index| admit.get(index).copied())
                        .unwrap_or(false);
                    if !admitted_table {
                        continue;
                    }
                }
                if let Some(chosen) = partial_keys.as_ref() {
                    // Function-level partial: only the chosen subset
                    // builds. Manifest pieces admit whole and never
                    // carry a subset.
                    if module.scan_evidence.is_some() {
                        let target_key = AttachKey {
                            object: target.object,
                            file_offset: target.file_offset,
                        };
                        if !chosen.contains(&target_key) {
                            continue;
                        }
                    }
                }
                if refused_growth.is_some() {
                    let target_key = AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    };
                    if !kept.contains(&target_key) {
                        // Never a new claim, not even on a target another
                        // module attaches: kept endpoints keep their owners.
                        if !positions.contains_key(&(target.object, target.file_offset))
                            && !existing_slots.contains_key(&target_key)
                        {
                            omitted.insert(target_key);
                        }
                        continue;
                    }
                    kept_attached.insert(target_key);
                }
                let position = *positions
                    .entry((target.object, target.file_offset))
                    .or_insert_with(|| {
                        building.push(Building {
                            object: target.object,
                            object_path: target.object_path.to_string(),
                            file_offset: target.file_offset,
                            name_authority: BTreeMap::new(),
                            unproven: BTreeSet::new(),
                            fork_safe: true,
                            module_ids: Vec::new(),
                            standard_layout_evidence: None,
                            confirmed_authority: false,
                            reproven_unfinished: false,
                        });
                        building.len() - 1
                    });
                let slot = &mut building[position];
                // A module reaching one target under two names is aliasing, not module
                // ambiguity, so each module is recorded at most once per slot.
                if !slot.module_ids.contains(&id) {
                    slot.module_ids.push(id);
                }
                for name in std::iter::once(presented_name(target.name_authorized, target.name))
                    .chain(target.aliases.iter().copied())
                {
                    slot.name_authority
                        .entry(name.to_string())
                        .and_modify(|authorized| *authorized |= target.semantic_authorized)
                        .or_insert(target.semantic_authorized);
                }
                if let Some(reason) = target.unproven {
                    slot.unproven.insert(reason);
                }
                slot.fork_safe &= target.fork_safe;
                if target.semantic_authorized && target.standard_layout_evidence.is_none() {
                    slot.confirmed_authority = true;
                }
                if slot.standard_layout_evidence.is_none() {
                    slot.standard_layout_evidence = target.standard_layout_evidence;
                }
                if target.table.is_some() {
                    // One table that proves the function is enough, as it is on a
                    // finished scan: another row beside it withdraws nothing.
                    slot.reproven_unfinished |= target.reproven_unfinished;
                }
                if let Some(ordinal) = target.ordinal {
                    slot_ordinals
                        .entry(AttachKey {
                            object: target.object,
                            file_offset: target.file_offset,
                        })
                        .or_default()
                        .insert(ordinal);
                }
            }
            let summary = &mut modules[id.0 as usize];
            if summary.source != module.source {
                summary.source = join_source(summary.source, module.source);
            }
            let seen_source = seen_as(module.source);
            let mut module_tables = Vec::new();
            for table in module.tables {
                let occurrence = module_tables
                    .iter()
                    .filter(|known| *known == &table)
                    .count();
                module_tables.push(table.clone());
                if !seen_tables.iter().any(|(source, known, known_occurrence)| {
                    *source == seen_source && known == &table && *known_occurrence == occurrence
                }) {
                    seen_tables.push((seen_source, table.clone(), occurrence));
                    summary.tables.push(table);
                }
            }
            // Never summed across sources: the scan and a manifest describing one
            // provider both count *its* interfaces, so adding them reports two where
            // there is one — on exactly the corroborated path this slice is built
            // around. Each source sees a subset (the scan only records an interface
            // whose table it decoded), so the most any one saw is the honest number.
            summary.interfaces = summary.interfaces.max(module.interfaces);
            let mut module_surfaces = Vec::new();
            for surface in module.surfaces {
                let occurrence = module_surfaces
                    .iter()
                    .filter(|known| *known == &surface)
                    .count();
                module_surfaces.push(surface.clone());
                if !seen_surfaces
                    .iter()
                    .any(|(source, known, known_occurrence)| {
                        *source == seen_source
                            && known == &surface
                            && *known_occurrence == occurrence
                    })
                {
                    seen_surfaces.push((seen_source, surface.clone(), occurrence));
                    group_surfaces.push(surface);
                }
            }
            let mut skip_occurrences = BTreeMap::new();
            for skip in module.skipped.into_iter().chain(module.table_notes) {
                let record = (skip.subject.clone(), skip.reason.clone());
                let occurrence = skip_occurrences.entry(record.clone()).or_insert(0usize);
                if seen_skips.insert((seen_source, record.0, record.1, *occurrence)) {
                    summary.skipped.push(skip.clone());
                    group_skips.push(skip);
                }
                *occurrence += 1;
            }
        }
        surfaces.extend(group_surfaces);
        skipped.extend(group_skips);
        if let Some(demand) = refused_growth {
            omitted.extend(demand);
            // A zero-demand kept table routes only for preservation: with
            // nothing omitted there is no refusal to record, and the
            // snapshot stays COMPLETE. Non-empty demand always leaves the
            // total non-empty, so explicit refusals are unchanged.
            if !omitted.is_empty() {
                // PA-5 M5: the holder list names what holds the room the
                // growth needed — never the omitted module's own kept
                // endpoints.
                let mut holders_map = holding.clone();
                holders_map.remove(&object);
                let omission = Skipped {
                    subject: path.to_string(),
                    reason: growth_omission_reason(&GrowthOmission {
                        omitted: omitted.len(),
                        capacity,
                        in_use: allocated_slots,
                        retired: retired.saturating_sub(revived_total),
                        kept: kept_attached.len(),
                        policy: admission_policy,
                        holders: &slot_holders(&holders_map, &paths),
                        provider_remedies: class != AdmissionClass::ClosureArray,
                        counter_hint,
                    }),
                };
                refused_module_objects.push((
                    object,
                    omission.clone(),
                    RefusalKind::GrowthOmission,
                ));
                modules_skipped.push(omission);
            }
        }
    }

    let mut standard_layout_slots = BTreeSet::new();
    let mut standard_layout_evidence = BTreeSet::new();
    let mut reproven_unfinished_slots = BTreeSet::new();
    let mut slot_unnamed_reasons = BTreeMap::new();
    let slots: Vec<Slot> = building
        .into_iter()
        .enumerate()
        .map(|(index, mut slot)| {
            // `unknown` is the absence of a name claim, not a rival one: an
            // authorized name (manifest, linked table) always wins over it,
            // so a corroborated slot is never "C_Sign|unknown (aliased)".
            if slot.name_authority.len() > 1 {
                slot.name_authority.remove(UNKNOWN_FUNCTION_NAME);
            }
            let names: Vec<_> = slot.name_authority.keys().cloned().collect();
            // Reasons survive only beside a final `unknown`: an authorized
            // name displaced them together with the unknown claim.
            if names.as_slice() == [UNKNOWN_FUNCTION_NAME] && !slot.unproven.is_empty() {
                slot_unnamed_reasons.insert(
                    AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    },
                    std::mem::take(&mut slot.unproven),
                );
            }
            let semantic_authorized = !admission_policy.forces_count_only()
                && slot.name_authority.values().all(|value| *value);
            let (descriptor_index, semantic_ambiguous) = crate::kinds::descriptor_index(&names);
            let semantics = crate::kinds::DESCRIPTORS[descriptor_index as usize];
            // Counts through a target two modules both publish cannot be attributed
            // to either, so the slot may not carry semantics — it is counted, and the
            // report says it was not attributed.
            let shared = slot.module_ids.len() >= 2;
            if semantic_authorized
                && !shared
                && !slot.confirmed_authority
                && let Some(evidence) = slot.standard_layout_evidence
            {
                standard_layout_slots.insert(index as u32);
                standard_layout_evidence.insert(evidence);
            }
            // Carry permission, never a grant: a claiming scan table
            // re-proved the layout except for finished-ness, and the slot
            // is otherwise unremarkable (unshared, unconfirmed).
            if !shared && !slot.confirmed_authority && slot.reproven_unfinished {
                reproven_unfinished_slots.insert(index as u32);
            }
            Slot {
                index: index as u32,
                descriptor_index: if shared || !semantic_authorized {
                    0
                } else {
                    descriptor_index
                },
                object: slot.object,
                object_path: slot.object_path,
                file_offset: slot.file_offset,
                aliased: names.len() >= 2,
                names,
                semantics: if shared || !semantic_authorized {
                    SlotSemantics::COUNT_ONLY
                } else {
                    semantics
                },
                semantic_authorized,
                semantic_ambiguous: semantic_ambiguous || shared,
                fork_safe: slot.fork_safe,
                module_ids: slot.module_ids,
            }
        })
        .collect();
    let mut plan = AttachPlan::from_slots_with_policy(slots, admission_policy)
        .expect("merge enforces its immutable admission policy");
    plan.slot_ordinals = slot_ordinals;
    plan.slot_unnamed_reasons = slot_unnamed_reasons;
    plan.modules = modules;
    plan.uncorroborated_candidates = uncorroborated_candidates;
    plan.skipped = skipped;
    plan.modules_skipped = modules_skipped;
    plan.refused_module_objects = refused_module_objects;
    plan.entries_seen = entries_seen;
    plan.surfaces = surfaces;
    plan.vendor_interfaces = vendor_interfaces;
    plan.interface_list = interface_list;
    plan.admission_scope = admission_scope;
    plan.counter_hint = counter_hint;
    plan.first_plan_objects = match allocated.first_plan {
        Some(first) => first.clone(),
        None => paths.keys().copied().collect(),
    };
    plan.first_plan_had_provider = first_plan_had_provider;
    plan.standard_layout_slots = standard_layout_slots;
    plan.standard_layout_evidence = standard_layout_evidence;
    plan.reproven_unfinished_slots = reproven_unfinished_slots;
    // Only tickets whose returning key actually built a slot are applied at
    // extend; a ticket whose table spilled stays an unused claim.
    plan.reclaimed = reclaimed
        .into_iter()
        .filter(|(key, _)| positions.contains_key(&(key.object, key.file_offset)))
        .collect();
    plan
}
