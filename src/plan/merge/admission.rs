//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/plan/merge.rs
//! One provider's admission: the forms tried in order (whole, leading
//! prefix, published tables only, function by function) until one fits the
//! slot budget or the provider is refused.
use super::*;
use p11scope_file_functions::MOST_FIELDS;

/// What an admitting pass took: fresh targets, admitted tables, the closure
/// prefix, published-only and provider prefix records, revived keys and the
/// function-level pick.
type Admitted = (
    BTreeSet<AttachKey>,
    BTreeSet<TableKey>,
    Option<(usize, usize)>,
    Option<(usize, usize)>,
    Option<(usize, usize)>,
    BTreeSet<AttachKey>,
    Option<(BTreeSet<AttachKey>, usize, usize)>,
);

/// Returns the admission or the refused demand, the growth refused while the
/// kept endpoints stayed, and whether only publication is missing.
#[allow(clippy::too_many_arguments)]
pub(super) fn admit_group(
    group: &[Discovered<'_>],
    class: AdmissionClass,
    admission_policy: AdmissionPolicy,
    budget: GroupBudget,
    capacity: usize,
    reserve: usize,
    whole_original: bool,
    shared: bool,
    broad_admit: bool,
    revival_allowed: bool,
    is_detailed_closure: bool,
    closure_late_start: bool,
    closure_named: bool,
    closure_prefix_allowed: bool,
    closure_bounded_whole: bool,
    closure_published_only_first: bool,
    kept: &BTreeSet<AttachKey>,
    claimed: &BTreeSet<AttachKey>,
    existing_slots: &BTreeMap<AttachKey, usize>,
    tickets: &BTreeMap<AttachKey, usize>,
    allocated_slots: usize,
    uncorroborated_total: &mut u64,
) -> (
    Result<Admitted, BTreeSet<AttachKey>>,
    Option<BTreeSet<AttachKey>>,
    bool,
) {
    let mut uncorroborated_candidates = *uncorroborated_total;
    // The demand a capacity check refused this module while it has
    // endpoints to keep. Admission then runs once more over `kept` alone:
    // the module keeps every endpoint it has, no prefix of its growth is
    // attached, and the growth is reported as omitted below. A module
    // with nothing to keep is refused whole, as before — unless Part 0
    // prefix fallback retries it as a leading-templates prefix below.
    let mut refused_growth: Option<BTreeSet<AttachKey>> = None;
    // The refused table — the strongest one, or a non-leading one that
    // holds kept endpoints: its endpoints are all in the omission
    // record, never also counted as spill.
    let mut refused_top: Option<TableKey> = None;
    // Spill accounting is per admission pass: the kept-only retry
    // recounts this module's spill from scratch, so the first pass's
    // counts are discarded before retrying. Otherwise every table the
    // first pass spilled before the refusal would be counted again on
    // the retry — a double spill alongside the omission.
    let spill_baseline = uncorroborated_candidates;
    // Route A: a Detailed closure starts published-only and never
    // retries as a heuristic prefix — except an operator-named
    // mid-capture closure, which starts at its reserve-capped prefix
    // attempt (the remote-client exception), and an unnamed
    // bounded-whole closure, which starts at whole and falls through
    // to published-only when whole is refused.
    let mut use_prefix_fallback =
        is_detailed_closure && !closure_late_start && closure_prefix_allowed;
    let mut use_published_fallback = false;
    // JK-22a: a shared-scope Detailed ordinary provider refused whole
    // retries as its leading-tables prefix (the same strongest-first
    // per-table path a named scope admits by) under its unchanged
    // reserve-aware budget. Operator (manifest) modules stay whole —
    // operator-attested targets are admitted whole or refused whole —
    // and Inventory/Counters/broad keep their complete-union whole.
    let provider_prefix_allowed = matches!(admission_policy, AdmissionPolicy::Detailed(_))
        && shared
        && !broad_admit
        && matches!(
            class,
            AdmissionClass::Corroborated | AdmissionClass::Heuristic
        );
    let mut use_provider_prefix_fallback = false;
    // Function-level partial is the last resort before a whole
    // refusal: a provider that fits neither whole nor as a table
    // prefix still attaches its most important functions. Same
    // scope as the table prefix — operator modules stay whole.
    let provider_partial_allowed = provider_prefix_allowed;
    let mut use_provider_partial_fallback = false;
    // Set when this pass refuses an unpublished closure limited to its
    // published tables: no capacity check failed, so the refusal states
    // no demand and leaves a named capture free to start.
    let mut awaiting_publication;
    let outcome = 'admission: loop {
        awaiting_publication = false;
        let published_only = closure_published_only_first || use_published_fallback;
        let whole = if published_only
            || (closure_prefix_allowed && use_prefix_fallback)
            || use_provider_prefix_fallback
            || use_provider_partial_fallback
        {
            false
        } else {
            whole_original
        };
        let kept_only = refused_growth.is_some();
        // A closure prefix never takes the reserve's slots, so at least
        // the reserve stays free and one later standard function list
        // (at most 104 entries) always fits (M4: whole respects the cap
        // too); a second later provider may be refused by name. The published-only retry uses the full
        // budget: corroborated tables are not held out of the reserve.
        let budget = if published_only {
            GroupBudget {
                policy: admission_policy,
                ceiling: capacity,
            }
        } else if closure_prefix_allowed && use_prefix_fallback {
            GroupBudget {
                policy: admission_policy,
                ceiling: budget.ceiling.min(capacity.saturating_sub(reserve)),
            }
        } else {
            budget
        };
        let admissible = |key: &AttachKey| !kept_only || kept.contains(key);
        let refused: BTreeSet<AttachKey> = 'refused: {
            // Manifest targets are operator-authoritative: admitted whole, and the
            // module is refused whole when even they exceed the remaining budget
            // (a module with endpoints to keep keeps them instead, above).
            let manifest_wanted: BTreeSet<AttachKey> = group
                .iter()
                .filter(|module| module.scan_evidence.is_none())
                .flat_map(|module| &module.targets)
                .map(|target| AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .filter(|target| {
                    admissible(target)
                        && !claimed.contains(target)
                        && !existing_slots.contains_key(target)
                        && !tickets.contains_key(target)
                })
                .collect();
            if budget
                .checked_required(allocated_slots, manifest_wanted.len())
                .is_err()
            {
                break 'refused manifest_wanted;
            }
            // Scan tables admit in publication-evidence order. Corroborated tables
            // (interface-linked, manifest/live-return supported) bypass the
            // per-object cap, subject only to the global budget with atomic
            // whole-module refusal; unresolved heuristic tables admit until the
            // per-object cap, and their spill is counted, never slotted. Linkage
            // is preferred, never gated: unlinked tables still admit in turn, so
            // scan-only capture of never-called legacy providers keeps working.
            // One object seen from several views decodes the same tables
            // repeatedly: distinct tables admit once, scored by the strongest
            // instance. Publication is retained independently: a weaker
            // opaque observation must survive a stronger unobserved view.
            let mut distinct: BTreeMap<TableKey, (TableEvidenceScore, usize, bool)> =
                BTreeMap::new();
            let mut sequence = 0usize;
            for (piece, module) in group.iter().enumerate() {
                let Some(evidence) = &module.scan_evidence else {
                    continue;
                };
                for index in order_tables_by_evidence(
                    evidence.tables,
                    evidence.interfaces,
                    &[],
                    &[],
                    &evidence.exports,
                ) {
                    let score = table_evidence_score(
                        index,
                        evidence.tables,
                        evidence.interfaces,
                        &[],
                        &[],
                        &evidence.exports,
                    );
                    let key = table_key(piece, index, &evidence.tables[index]);
                    let observed = table_observation_authorized(&evidence.tables[index], &score);
                    distinct
                        .entry(key)
                        .and_modify(|slot| {
                            slot.0 = slot.0.max(score);
                            slot.2 |= observed;
                        })
                        .or_insert_with(|| {
                            let slot = (score, sequence, observed);
                            sequence += 1;
                            slot
                        });
                }
            }
            let mut ordered: Vec<(TableKey, TableEvidenceScore, usize, bool)> = distinct
                .into_iter()
                .map(|(key, (score, sequence, observed))| (key, score, sequence, observed))
                .collect();
            // Actual observations precede heuristics even when their API
            // names are uncertain. Remaining ties retain evidence order.
            ordered.sort_by(|left, right| {
                right
                    .3
                    .cmp(&left.3)
                    .then_with(|| right.1.cmp(&left.1))
                    .then_with(|| left.2.cmp(&right.2))
            });
            // Every scan target of this group, by distinct table, for marginal
            // budget accounting across views of one object.
            let mut keys_of: BTreeMap<TableKey, BTreeSet<AttachKey>> = BTreeMap::new();
            for (piece, module) in group.iter().enumerate() {
                let Some(evidence) = &module.scan_evidence else {
                    continue;
                };
                for target in &module.targets {
                    let Some(index) = target.table else { continue };
                    let Some(table) = evidence.tables.get(index) else {
                        continue;
                    };
                    let key = AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    };
                    if admissible(&key) {
                        keys_of
                            .entry(table_key(piece, index, table))
                            .or_default()
                            .insert(key);
                    }
                }
            }
            // Reclaim tickets ride free: the shared predicate already
            // matched each to one retired position (same target, or new
            // pin of the same file with a positive identity match).
            let is_fresh = |key: &AttachKey| {
                !claimed.contains(key)
                    && !existing_slots.contains_key(key)
                    && !tickets.contains_key(key)
            };
            // A table the module already has attached must never spill:
            // its kept endpoints would vanish from the snapshot and
            // retire. Its fresh demand, when it holds any kept endpoint,
            // routes to the refused-growth retry instead (G-03).
            let kept_demand = |key: &TableKey| -> Option<BTreeSet<AttachKey>> {
                let keys = keys_of.get(key)?;
                keys.iter()
                    .any(|candidate| kept.contains(candidate))
                    .then(|| {
                        keys.iter()
                            .filter(|candidate| is_fresh(candidate))
                            .copied()
                            .collect()
                    })
            };
            // All-or-nothing refusal survives only here: when even the strongest
            // table exceeds the remaining global budget, the module — scan and
            // manifest parts alike — is refused whole (or, with endpoints to keep,
            // kept on them alone, above). A manifest subset must not reattach an
            // oversized scan as a prefix.
            // Route A: under published-only the strongest heuristic
            // table is irrelevant — it never attaches. The published
            // union check below is the only capacity gate. The
            // function-level pass skips both: it subsets tables.
            if !published_only
                && !use_provider_partial_fallback
                && let Some((top, _, _, _)) = ordered.first()
            {
                let top_fresh: BTreeSet<AttachKey> = keys_of
                    .get(top)
                    .map(|keys| keys.iter().filter(|key| is_fresh(key)).copied().collect())
                    .unwrap_or_default();
                if budget
                    .checked_required(allocated_slots, top_fresh.len())
                    .is_err()
                {
                    refused_top = Some(*top);
                    break 'refused top_fresh;
                }
            }
            // Published tables bypass the per-object cap but stay atomic: their
            // union with the manifest subset must fit the remaining global budget,
            // else the whole module is refused. A published spill would be neither
            // an honest refusal nor an honest uncorroborated count, so it never
            // spills — it refuses.
            let mut fresh: BTreeSet<AttachKey> = manifest_wanted;
            let mut admitted: BTreeSet<TableKey> = BTreeSet::new();
            let published: Vec<TableKey> = ordered
                .iter()
                .filter(|(_, _, _, observed)| *observed)
                .map(|(key, _, _, _)| *key)
                .collect();
            let mut published_union = fresh.clone();
            for key in &published {
                if let Some(keys) = keys_of.get(key) {
                    published_union.extend(keys.iter().filter(|key| is_fresh(key)).copied());
                }
            }
            if !use_provider_partial_fallback
                && budget
                    .checked_required(allocated_slots, published_union.len())
                    .is_err()
            {
                break 'refused published_union;
            }
            // Published-union atomicity is replaced on the
            // function-level pass only: it subsets tables, so nothing
            // is pre-admitted here.
            if !use_provider_partial_fallback {
                fresh = published_union;
                // Empty published tables cost nothing: admitted, never spilled, never
                // counted — they are corroborated, not uncorroborated.
                admitted.extend(published.iter().copied());
            }
            // Unresolved heuristic tables admit strongest-first until the
            // per-object cap or the remaining global budget; the spill is
            // uncorroborated evidence, never slots.
            //
            // Broad (Task 1.6 experiment) instead demands the complete validated
            // set: every table's targets must fit the remaining global budget or
            // the module refuses whole, like a published over-budget module. A
            // strongest-prefix plus spill would break the dormant-activation
            // promise (spill is informational, never PARTIAL), so broad never
            // spills — it refuses, loudly, with the same shape. Empty tables cost
            // nothing either way and admit, never spilling.
            // Part 0: prefix fallback reports its covered templates; whole
            // admission and provider K4 spill report nothing here. The
            // JK-22a provider fallback reports its attached endpoints
            // beside its needed endpoints instead.
            let mut closure_prefix: Option<(usize, usize)> = None;
            let mut closure_published_partial: Option<(usize, usize)> = None;
            let mut provider_prefix: Option<(usize, usize)> = None;
            let mut partial_pick: Option<(BTreeSet<AttachKey>, usize, usize)> = None;
            if use_provider_partial_fallback {
                // Function-level partial: the tier-greedy subset under
                // the same reserve-aware budget. Tier 0 of every table
                // first, then tier-1 families (globally atomic — an
                // Init is never split from its continuations) and
                // singletons, then tier 2; table order, then ordinal,
                // inside each phase. Revivable keys ride free.
                let table_pos: BTreeMap<TableKey, usize> = ordered
                    .iter()
                    .enumerate()
                    .map(|(pos, (key, _, _, _))| (*key, pos))
                    .collect();
                // Key -> (table position, importance, ordinal, table).
                let mut key_info: BTreeMap<AttachKey, (usize, Importance, u16, TableKey)> =
                    BTreeMap::new();
                for (piece, module) in group.iter().enumerate() {
                    let Some(evidence) = &module.scan_evidence else {
                        continue;
                    };
                    for target in &module.targets {
                        let Some(index) = target.table else {
                            continue;
                        };
                        let Some(table) = evidence.tables.get(index) else {
                            continue;
                        };
                        let key = AttachKey {
                            object: target.object,
                            file_offset: target.file_offset,
                        };
                        if !admissible(&key) {
                            continue;
                        }
                        let chargeable = is_fresh(&key);
                        let free = tickets.contains_key(&key) && !claimed.contains(&key);
                        if !chargeable && !free {
                            continue;
                        }
                        let tkey = table_key(piece, index, table);
                        let Some(pos) = table_pos.get(&tkey).copied() else {
                            continue;
                        };
                        // A name outside the catalogue matters least; the
                        // partial record still counts it.
                        let rank =
                            importance(canonical_partial_name(target)).unwrap_or(Importance::Other);
                        let ordinal = target.ordinal.map(|o| o.ordinal).unwrap_or(u16::MAX);
                        key_info.entry(key).or_insert((pos, rank, ordinal, tkey));
                    }
                }
                let mut needed_set = fresh.clone();
                needed_set.extend(key_info.keys().filter(|key| is_fresh(key)).copied());
                if key_info.is_empty() {
                    break 'refused needed_set;
                }
                // If tier 0 of the strongest table alone does not fit,
                // the module is refused whole — never "3 of 104" noise.
                let tier0_cost: usize = key_info
                    .iter()
                    .filter(|(key, (pos, rank, _, _))| {
                        *pos == 0 && *rank == Importance::Lifecycle && is_fresh(key)
                    })
                    .count();
                if budget
                    .checked_required(allocated_slots, tier0_cost)
                    .is_err()
                {
                    break 'refused needed_set;
                }
                let fits = |spent: usize, cost: usize| {
                    budget
                        .checked_required(allocated_slots + spent, cost)
                        .is_ok()
                };
                let mut tier0: Vec<(usize, u16, AttachKey)> = Vec::new();
                let mut families: BTreeMap<Family, Vec<(usize, u16, AttachKey)>> = BTreeMap::new();
                let mut singletons: Vec<(usize, u16, AttachKey)> = Vec::new();
                let mut tier2: Vec<(usize, u16, AttachKey)> = Vec::new();
                for (key, (pos, rank, ordinal, _)) in &key_info {
                    let place = (*pos, *ordinal, *key);
                    match rank {
                        Importance::Lifecycle => tier0.push(place),
                        Importance::Operation(family) => {
                            families.entry(*family).or_default().push(place);
                        }
                        Importance::Single => singletons.push(place),
                        Importance::Other => tier2.push(place),
                    }
                }
                tier0.sort();
                singletons.sort();
                tier2.sort();
                let mut family_order: Vec<(usize, u16, Family)> = families
                    .iter()
                    .map(|(family, members)| {
                        let (pos, ordinal, _) = members
                            .iter()
                            .min()
                            .copied()
                            .expect("families hold members");
                        (pos, ordinal, *family)
                    })
                    .collect();
                family_order.sort();
                let mut chosen: BTreeSet<AttachKey> = BTreeSet::new();
                let mut spent_fresh = 0usize;
                for (_, _, key) in &tier0 {
                    let cost = usize::from(is_fresh(key));
                    if fits(spent_fresh, cost) {
                        chosen.insert(*key);
                        spent_fresh += cost;
                    }
                }
                for (_, _, family) in &family_order {
                    let members = &families[family];
                    let cost: usize = members.iter().filter(|(_, _, key)| is_fresh(key)).count();
                    if fits(spent_fresh, cost) {
                        for (_, _, key) in members {
                            chosen.insert(*key);
                        }
                        spent_fresh += cost;
                    }
                }
                for (_, _, key) in singletons.iter().chain(tier2.iter()) {
                    let cost = usize::from(is_fresh(key));
                    if fits(spent_fresh, cost) {
                        chosen.insert(*key);
                        spent_fresh += cost;
                    }
                }
                if chosen.is_empty() {
                    break 'refused needed_set;
                }
                fresh.extend(chosen.iter().filter(|key| is_fresh(key)).copied());
                for key in &chosen {
                    if let Some((_, _, _, tkey)) = key_info.get(key) {
                        admitted.insert(*tkey);
                    }
                }
                partial_pick = Some((chosen, fresh.len(), needed_set.len()));
            } else if whole {
                let mut scan_union = fresh.clone();
                for (key, _, _, _) in &ordered {
                    if let Some(keys) = keys_of.get(key) {
                        scan_union.extend(keys.iter().filter(|key| is_fresh(key)).copied());
                    }
                }
                // Bounded whole: an unnamed already-loaded layer admits
                // whole only when its complete fresh target union fits
                // one standard function list; anything bigger is
                // refused here and retried published-only below, so a
                // forwarding layer can never crowd out a provider.
                if closure_bounded_whole && scan_union.len() > MOST_FIELDS {
                    break 'refused scan_union;
                }
                if budget
                    .checked_required(allocated_slots, scan_union.len())
                    .is_err()
                {
                    break 'refused scan_union;
                }
                fresh = scan_union;
                admitted.extend(ordered.iter().map(|(key, _, _, _)| *key));
            } else {
                let mut heuristic_admitted = 0usize;
                let mut spent = false;
                for (key, _, _, observed) in &ordered {
                    if *observed {
                        continue;
                    }
                    // A heuristic table with no attachable target costs nothing either
                    // way: counted as spill, never consuming the cap — unless it is
                    // the refused strongest table of a growth, whose endpoints the
                    // omission record already reports.
                    if keys_of.get(key).is_none_or(|keys| keys.is_empty()) {
                        if refused_top != Some(*key) {
                            uncorroborated_candidates += 1;
                        }
                        continue;
                    }
                    // Published-only admits no new heuristic table: every
                    // template spills as uncorroborated evidence, never
                    // slots — except a table holding kept endpoints,
                    // which routes to the kept-only retry (G-03) like any
                    // other kept table. Kept-only retries skip this block
                    // and preserve kept tables through the normal logic
                    // below.
                    if published_only && !kept_only {
                        if let Some(demand) = kept_demand(key) {
                            refused_top = Some(*key);
                            break 'refused demand;
                        }
                        if refused_top != Some(*key) {
                            uncorroborated_candidates += 1;
                        }
                        continue;
                    }
                    // The kept-only retry after a refused growth admits
                    // every table that still lists a kept endpoint: kept
                    // endpoints need no new slot, so the cap must not
                    // spill one of their tables and retire it (G-03).
                    if !kept_only && (spent || heuristic_admitted >= MAX_TABLES_PER_OBJECT) {
                        // A spent budget or a full cap still must not
                        // drop a table the module has attached: route
                        // to the refused-growth retry like a direct
                        // budget failure. Attached is not
                        // surviving-in-admitted-tables: a kept table
                        // with zero fresh demand still loses its kept
                        // endpoints when it spills, so empty demand
                        // routes too — the retry bypasses the cap and
                        // preserves them, while the omission below is
                        // suppressed for an empty total (an unchanged
                        // provider stays COMPLETE). Tables with
                        // nothing to keep still spill, counted once
                        // as uncorroborated.
                        if let Some(demand) = kept_demand(key) {
                            refused_top = Some(*key);
                            break 'refused demand;
                        }
                        uncorroborated_candidates += 1;
                        continue;
                    }
                    let marginal = keys_of.get(key).map_or(0, |keys| {
                        keys.iter()
                            .filter(|key| is_fresh(key) && !fresh.contains(key))
                            .count()
                    });
                    if budget
                        .checked_required(allocated_slots, fresh.len())
                        .and_then(|required| budget.checked_required(required, marginal))
                        .is_err()
                    {
                        // A table the module already has attached must not
                        // spill: its kept endpoints would vanish from the
                        // snapshot and retire. Route to the refused-growth
                        // retry like the leading table, so the kept
                        // endpoints stay and any growth is omitted
                        // explicitly — for empty demand too, as above:
                        // the retry preserves what a spill would drop,
                        // and the omission below is suppressed for an
                        // empty total. Tables with nothing to keep still
                        // spill, counted once as uncorroborated.
                        if !kept_only && let Some(demand) = kept_demand(key) {
                            refused_top = Some(*key);
                            break 'refused demand;
                        }
                        // The budget is spent: this table and every weaker one spill.
                        // Admission stays a strongest-evidence prefix — a strong
                        // table is never skipped to admit a weaker one.
                        uncorroborated_candidates += 1;
                        spent = true;
                        continue;
                    }
                    if let Some(keys) = keys_of.get(key) {
                        fresh.extend(keys.iter().filter(|key| is_fresh(key)).copied());
                    }
                    admitted.insert(*key);
                    heuristic_admitted += 1;
                }
                // PA-5 I4+M1: a prefix fallback that attaches nothing falls
                // through to the whole refusal below, never a "0 of M"
                // partial and never a panic. M counts every distinct
                // table, published and heuristic alike.
                if use_prefix_fallback && !published_only {
                    if admitted.is_empty() {
                        let full_union: BTreeSet<AttachKey> = keys_of
                            .values()
                            .flat_map(|keys| keys.iter().filter(|key| is_fresh(key)).copied())
                            .collect();
                        break 'refused full_union;
                    }
                    closure_prefix = Some((admitted.len(), ordered.len()));
                }
                // An already-loaded unnamed closure admitted
                // published-only names its covered tables when it
                // spills unpublished templates: templates handed
                // out before the capture started can still be
                // called. M counts every distinct table, published
                // and heuristic alike, as in the prefix record
                // above; K counts the attached (published) ones. A
                // pass that attaches nothing refuses whole below
                // (awaiting-publication), never "0 of M".
                if published_only
                    && closure_late_start
                    && !closure_named
                    && admitted.len() < ordered.len()
                {
                    closure_published_partial = Some((admitted.len(), ordered.len()));
                }
                // JK-22a: a provider fallback that attaches nothing falls
                // through to the whole refusal below — the strongest
                // table did not fit — never a "0 of N" partial. Tables
                // vary in size, so the record counts endpoints.
                if use_provider_prefix_fallback {
                    if fresh.is_empty() {
                        let full_union: BTreeSet<AttachKey> = keys_of
                            .values()
                            .flat_map(|keys| keys.iter().filter(|key| is_fresh(key)).copied())
                            .collect();
                        break 'refused full_union;
                    }
                    let mut needed = fresh.clone();
                    for keys in keys_of.values() {
                        needed.extend(keys.iter().filter(|key| is_fresh(key)).copied());
                    }
                    provider_prefix = Some((fresh.len(), needed.len()));
                }
                // A published-only pass that admits nothing (no published
                // tables) is a whole refusal, never an empty admission:
                // the heuristic set stays refused whole with its demand.
                if published_only && admitted.is_empty() {
                    // Route A: published-only from the start (never a
                    // fallback after a failed whole or prefix) and
                    // unnamed: nothing published is the only reason —
                    // as is a bounded whole refused for size, which
                    // retried here. A named closure lands here only
                    // when a loss ahead blocked its prefix, keeping
                    // its refusal.
                    awaiting_publication =
                        (closure_published_only_first || closure_bounded_whole) && !closure_named;
                    let full_union: BTreeSet<AttachKey> = keys_of
                        .values()
                        .flat_map(|keys| keys.iter().filter(|key| is_fresh(key)).copied())
                        .collect();
                    break 'refused full_union;
                }
            }
            // Revivable keys this pass admits: they reoccupy retired
            // indices at extend, so they cost no new slot — but they
            // are claimed and held like fresh ones. Only admitted
            // tables (and whole-admitted manifest targets) revive; a
            // spilled table's keys stay retired. The kept-only retry
            // preserves kept endpoints alone and revives nothing.
            let revived: BTreeSet<AttachKey> = if kept_only || !revival_allowed {
                BTreeSet::new()
            } else {
                let mut revived = BTreeSet::new();
                for key in &admitted {
                    if let Some(keys) = keys_of.get(key) {
                        revived.extend(
                            keys.iter()
                                .filter(|key| {
                                    tickets.contains_key(key)
                                        && partial_pick
                                            .as_ref()
                                            .is_none_or(|(chosen, _, _)| chosen.contains(key))
                                })
                                .copied(),
                        );
                    }
                }
                for module in group.iter().filter(|module| module.scan_evidence.is_none()) {
                    for target in &module.targets {
                        let key = AttachKey {
                            object: target.object,
                            file_offset: target.file_offset,
                        };
                        if tickets.contains_key(&key) {
                            revived.insert(key);
                        }
                    }
                }
                revived
            };
            break 'admission Ok((
                fresh,
                admitted,
                closure_prefix,
                closure_published_partial,
                provider_prefix,
                revived,
                partial_pick,
            ));
        };
        // Over `kept` alone nothing is fresh, so only the first pass
        // refuses; were that ever broken, the module is refused whole
        // rather than retried.
        debug_assert!(!kept_only, "kept endpoints alone need no new slot");
        // A whole-union policy refuses the group's complete fresh demand,
        // even when its manifest or strongest table failed first. Scan
        // targets without a valid table never enter that admission union.
        // A provider-prefix pass that refuses falls through to the whole
        // refusal below, so it reports the same complete demand.
        let refused = if whole || use_provider_prefix_fallback {
            group
                .iter()
                .flat_map(|module| {
                    module.targets.iter().filter(move |target| {
                        module.scan_evidence.as_ref().is_none_or(|evidence| {
                            target
                                .table
                                .is_some_and(|index| evidence.tables.get(index).is_some())
                        })
                    })
                })
                .map(|target| AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .filter(|key| {
                    !claimed.contains(key)
                        && !existing_slots.contains_key(key)
                        && !tickets.contains_key(key)
                })
                .collect()
        } else {
            refused
        };
        if !kept_only && !kept.is_empty() {
            refused_growth = Some(refused);
            uncorroborated_candidates = spill_baseline;
            continue 'admission;
        }
        // Route A: an unnamed Detailed closure that started
        // published-only already ran it, so its refusal is terminal;
        // a bounded-whole one tried whole instead and falls through
        // to published-only below, never a prefix. An
        // operator-named closure walks the remote-client exception
        // chain instead: a late-start one tries whole, then its
        // prefix, then published-only, while a mid-capture one
        // starts at its prefix (`use_prefix_fallback` is already
        // set) and falls through to published-only.
        if is_detailed_closure
            && !closure_published_only_first
            && kept.is_empty()
            && (closure_late_start || use_prefix_fallback)
        {
            if closure_named
                && closure_prefix_allowed
                && !use_prefix_fallback
                && !use_published_fallback
            {
                use_prefix_fallback = true;
                uncorroborated_candidates = spill_baseline;
                refused_top = None;
                continue 'admission;
            }
            if !use_published_fallback {
                use_published_fallback = true;
                uncorroborated_candidates = spill_baseline;
                refused_top = None;
                continue 'admission;
            }
        }
        // JK-22a: a shared-scope ordinary provider with nothing to keep
        // retries whole, then its leading-tables prefix; a prefix that
        // attaches nothing falls through to the whole refusal below, so
        // whole refusal stays exactly for a provider whose strongest
        // table does not fit within its reserve-aware budget, or whose
        // corroborated (published) tables together do not fit (the
        // published-union check above runs in both passes). Prefix and
        // whole never spill, so the baseline reset is exact.
        if provider_prefix_allowed && kept.is_empty() && !use_provider_prefix_fallback {
            use_provider_prefix_fallback = true;
            uncorroborated_candidates = spill_baseline;
            refused_top = None;
            continue 'admission;
        }
        if provider_partial_allowed && kept.is_empty() && !use_provider_partial_fallback {
            use_provider_partial_fallback = true;
            uncorroborated_candidates = spill_baseline;
            refused_top = None;
            continue 'admission;
        }
        break 'admission Err(refused);
    };
    *uncorroborated_total = uncorroborated_candidates;
    (outcome, refused_growth, awaiting_publication)
}
