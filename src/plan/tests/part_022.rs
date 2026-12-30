// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// Rebuild work: the plan is the one the key-by-key accounting builds from
// every scan, and the work grows with the distinct targets only.

/// The key-by-key accounting `reclaim_tickets` replaced: for each key it
/// walks every target of the group again. Kept as the differential reference.
fn reference_reclaim_shape<'a>(
    group: &'a [Discovered<'a>],
    key: &AttachKey,
    policy: AdmissionPolicy,
) -> Option<(&'a str, &'a str, u32, bool)> {
    let mut name: Option<&str> = None;
    let mut path: Option<&str> = None;
    let mut authorized: Option<bool> = None;
    let mut seen = false;
    for module in group {
        for target in &module.targets {
            reclaim_visits::note();
            if target.object != key.object || target.file_offset != key.file_offset {
                continue;
            }
            seen = true;
            if !target.aliases.is_empty() {
                return None;
            }
            let presented = presented_name(target.name_authorized, target.name);
            if let Some(known) = name {
                if known != presented {
                    return None;
                }
            } else {
                name = Some(presented);
            }
            if let Some(known) = path {
                if known != target.object_path {
                    return None;
                }
            } else {
                path = Some(target.object_path);
            }
            if let Some(known) = authorized {
                if known != target.semantic_authorized {
                    return None;
                }
            } else {
                authorized = Some(target.semantic_authorized);
            }
        }
    }
    if !seen {
        return None;
    }
    let name = name?;
    let path = path?;
    let authorized = authorized.unwrap_or(false);
    let names = [name.to_string()];
    let (descriptor, _) = crate::kinds::descriptor_index(&names);
    let descriptor = if policy.forces_count_only() || !authorized {
        0
    } else {
        descriptor
    };
    Some((name, path, descriptor, authorized))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn reference_reclaim_tickets(
    group: &[Discovered<'_>],
    memory: &RetiredMemory<'_>,
    new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    existing: &BTreeMap<AttachKey, usize>,
    claimed: &BTreeSet<AttachKey>,
    claimed_positions: &BTreeSet<usize>,
    policy: AdmissionPolicy,
    shared_unstable: &BTreeSet<AttachKey>,
) -> BTreeMap<AttachKey, usize> {
    let index = memory.cross_index();
    let mut keys = BTreeSet::new();
    for module in group {
        for target in &module.targets {
            keys.insert(AttachKey {
                object: target.object,
                file_offset: target.file_offset,
            });
        }
    }
    let mut tickets = BTreeMap::new();
    let mut claimed_here = BTreeSet::new();
    for key in keys {
        if existing.contains_key(&key) || claimed.contains(&key) {
            continue;
        }
        // A target a second group also names may build count-only or not
        // depending on whether that group is admitted: the solo shape decides
        // it. Only a proof that every claiming group builds the same
        // count-only shape on its own lets the key ride free; anything else
        // is charged fresh, so a full budget refuses it as a counted gap
        // instead of overrunning the merge charge at extend.
        if shared_unstable.contains(&key) {
            continue;
        }
        let Some((name, path, descriptor, semantic_authorized)) =
            reference_reclaim_shape(group, &key, policy)
        else {
            continue;
        };
        let names = [name.to_string()];
        let target = ReclaimTarget {
            key,
            path,
            names: &names,
            descriptor_index: descriptor,
            semantic_authorized,
            identity: new_identities.get(&key.object),
        };
        let semantic = descriptor != 0;
        let free = |position: usize| {
            !claimed_positions.contains(&position) && !claimed_here.contains(&position)
        };
        // The key's own exact-shape generation first.
        let mut found = memory
            .facts(&key, semantic)
            .filter(|facts| free(facts.position) && reclaimable(facts, &target))
            .map(|facts| facts.position);
        // Then a same-file exact-shape generation.
        if found.is_none()
            && let Some(candidates) = index.get(&(key.file_offset, path))
        {
            for (old_key, old_semantic) in candidates {
                if *old_semantic != semantic {
                    continue;
                }
                let Some(facts) = memory.facts(old_key, *old_semantic) else {
                    continue;
                };
                if free(facts.position) && reclaimable(&facts, &target) {
                    found = Some(facts.position);
                    break;
                }
            }
        }
        // Then the key's own other-shape generation: a count-only return
        // forward-flips onto its retired semantic cells (lossless, direct);
        // a semantic return reverse-flips (extend prefers a fresh index).
        if found.is_none()
            && let Some(facts) = memory.facts(&key, !semantic)
            && free(facts.position)
        {
            let flip = if semantic {
                reclaimable_reverse_flip(&facts, &target)
            } else {
                reclaimable(&facts, &target)
            };
            if flip {
                found = Some(facts.position);
            }
        }
        // Finally a same-file other-shape generation: a semantic
        // return reverse-flips (extend prefers a fresh index), while a
        // count-only return forward-flips onto a retired semantic cell
        // (lossless, direct).
        if found.is_none()
            && let Some(candidates) = index.get(&(key.file_offset, path))
        {
            for (old_key, old_semantic) in candidates {
                if *old_semantic == semantic {
                    continue;
                }
                let Some(facts) = memory.facts(old_key, *old_semantic) else {
                    continue;
                };
                let flip = if semantic {
                    reclaimable_reverse_flip(&facts, &target)
                } else {
                    reclaimable(&facts, &target)
                };
                if free(facts.position) && flip {
                    found = Some(facts.position);
                    break;
                }
            }
        }
        if let Some(position) = found {
            claimed_here.insert(position);
            tickets.insert(key, position);
        }
    }
    tickets
}

/// A small deterministic generator (xorshift64*).
struct ReclaimRandom(u64);

impl ReclaimRandom {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) % limit
    }

    fn one_in(&mut self, limit: u64) -> bool {
        self.below(limit) == 0
    }
}

/// One provider file seen by one process: the pin names the file
/// (`pin % 5`), so different pins can be the same file.
fn random_reclaim_module(random: &mut ReclaimRandom, pin: u32) -> ReconciledModule {
    const NAMES: [&str; 4] = ["C_Sign", "C_Verify", "C_Login", "C_Digest"];
    let tables = 1 + random.below(2) as usize;
    let entries = 1 + random.below(8) as usize;
    let mut module = provider_with_tables(
        pin,
        &format!("/opt/file{}.so", pin % 5),
        tables,
        entries,
        random.one_in(2),
    );
    for table in 0..tables {
        let targets: Vec<(&'static str, u32, u64)> = (0..entries)
            .map(|_| {
                let object = if random.one_in(8) {
                    200 + random.below(10) as u32
                } else {
                    pin
                };
                let offset = 0x1000 + random.below(12) * 8;
                // Mostly one name per offset, sometimes a disagreeing one.
                let name = if random.one_in(6) {
                    NAMES[random.below(4) as usize]
                } else {
                    NAMES[(offset / 8 % 4) as usize]
                };
                (name, object, offset)
            })
            .collect();
        replace_table_targets(&mut module, table, &targets);
    }
    module
}

#[test]
fn a_rebuild_equals_the_plan_built_from_every_scan_key_by_key() {
    let mut random = ReclaimRandom(0x9e37_79b9_7f4a_7c15);
    let (mut rebuilds, mut with_tickets, mut with_refusals) = (0, 0, 0);
    for case in 0..60 {
        let scope = if random.one_in(2) {
            AdmissionScope::Shared
        } else {
            AdmissionScope::Named
        };
        // Some captures run at capacity, where a ticket decides admission.
        let filler = random.one_in(2).then(|| {
            let room = random.below(24) as usize;
            provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - room, true)
        });
        let mut plan = scoped_plan(filler.as_slice(), scope);
        for step in 0..12 {
            let mut modules: Vec<_> = filler.iter().cloned().collect();
            for _ in 0..random.below(6) {
                let pin = 200 + random.below(10) as u32;
                let module = random_reclaim_module(&mut random, pin);
                // The same provider mapped by several processes: elsewhere in
                // memory, and now and then with one fact that differs.
                for copy in 0..random.below(4) {
                    let mut other = module.clone();
                    other.scanned.view = ProcessViewId::for_test(1000 + copy as u32);
                    for table in &mut other.scanned.tables {
                        table.address += 0x10_0000 * (copy + 1);
                    }
                    match random.below(16) {
                        0 => other.scanned.tables[0].live_return ^= true,
                        1 => other.scanned.tables[0].file_offset = None,
                        2 => other.scanned.tables[0].entries[0].name = "C_Wrap",
                        3 => other.scanned.tables[0].manifest_supported ^= true,
                        4 => other.scanned.tables[0].null_entries.push("C_Seed"),
                        5 => other.scanned.path = "/opt/other-name.so".into(),
                        6 => other.witness_fault ^= true,
                        _ => {}
                    }
                    modules.push(other);
                }
                modules.push(module);
            }
            let identities: BTreeMap<_, _> = (200..210u32)
                .filter(|_| !random.one_in(5))
                .map(|pin| {
                    let file = u64::from(pin % 5);
                    (
                        PinnedObjectId(pin),
                        test_identity(file, &format!("sha-{file}")),
                    )
                })
                .collect();
            let rebuilt = plan.rebuild_from_sources_with_identities(&modules, &[], &identities);
            let reference = reclaim_visits::with_reference(|| {
                plan.rebuild_from_sources_with_identities(&modules, &[], &identities)
            });
            assert_eq!(rebuilt, reference, "case {case}, step {step}");
            rebuilds += 1;
            with_tickets += usize::from(!rebuilt.reclaimed.is_empty());
            with_refusals += usize::from(!rebuilt.modules_skipped.is_empty());
            // The rebuild is compared above; a set the extension refuses
            // just leaves the committed plan as it was.
            let mut next = plan.clone();
            if next.extend_exact(rebuilt).is_ok() {
                plan = next;
            }
            if !random.one_in(4) {
                plan.revivable.clone_from(&plan.retired_keys);
            }
        }
    }
    assert_eq!(rebuilds, 60 * 12);
    assert!(with_tickets > 60, "reclaims are exercised: {with_tickets}");
    assert!(
        with_refusals > 60,
        "refusals are exercised: {with_refusals}"
    );
}

#[test]
fn a_rebuild_visits_each_distinct_target_once_however_many_processes_map_it() {
    let visits = |keys: usize, processes: usize, located: bool| {
        let mut provider = provider_with_tables(82, "/opt/provider.so", 1, keys, true);
        if !located {
            provider.scanned.tables[0].file_offset = None;
        }
        let modules: Vec<_> = (0..processes)
            .map(|process| {
                let mut module = provider.clone();
                module.scanned.view = ProcessViewId::for_test(process as u32 + 1);
                module.scanned.tables[0].address += process as u64 * 0x10_0000;
                module
            })
            .collect();
        let plan = scoped_plan(&[], AdmissionScope::Shared);
        reclaim_visits::take();
        plan.rebuild_from_sources(&modules, &[], &PinnedObjects::empty());
        reclaim_visits::take()
    };
    // New keys each: the case where the old accounting walked every target
    // again for every key.
    assert_eq!(visits(50, 40, true), 50);
    assert_eq!(visits(100, 40, true), 100, "twice the keys, twice the work");
    assert_eq!(
        visits(100, 400, true),
        100,
        "a process that maps a known provider adds no work"
    );
    // Tables that cannot be proven the same are all kept, each visited once.
    assert_eq!(visits(100, 40, false), 100 * 40);
    // The counter sees the difference: the reference walks all targets per key.
    let quadratic = reclaim_visits::with_reference(|| visits(100, 4, true));
    assert_eq!(quadratic, 100 * 100 * 4);
}

/// One proven list and beside it a table that nothing but its shape speaks
/// for. Its functions are in the file `object`.
fn proven_and_guess(object: PinnedObjectId, change: impl Fn(&mut ScannedEntry)) -> ReconciledModule {
    let mut module = sole_complete_module();
    let mut guess = module.scanned.tables[0].clone();
    guess.address += 0x1_0000;
    guess.file_offset = Some(0x1_0000);
    for entry in &mut guess.entries {
        entry.file_offset += 0x10_0000;
        change(entry);
    }
    let ids = vec![object; guess.entries.len()];
    module.scanned.tables.push(guess);
    module.entry_objects.push(ids);
    module.forward_verified.push(vec![true; module.forward_verified[0].len()]);
    module
}

fn named_guesses(plan: &AttachPlan) -> usize {
    (plan.skipped.iter())
        .filter(|skip| skip.reason.contains("possible second function table"))
        .count()
}

#[test]
fn a_guess_into_another_file_beside_a_proven_table_is_named_and_not_attached() {
    let module = proven_and_guess(PinnedObjectId(4_711), |_| {});
    let own = module.object;
    let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
    assert!(plan.slots.iter().all(|slot| slot.object == own));
    assert_eq!((plan.slots.len(), named_guesses(&plan)), (68, 1));
    // Alone, the exports are still proven places to go by (decision 154):
    // the untied foreign guess is named and trimmed, the 67 non-getter
    // exports stay hooked.
    let mut alone = module;
    alone.scanned.tables.remove(0);
    alone.entry_objects.remove(0);
    alone.forward_verified.remove(0);
    let plan = build_from_reconciled_modules(&[alone]);
    assert_eq!((plan.slots.len(), named_guesses(&plan)), (67, 1));
}

#[test]
fn a_second_table_tied_to_the_provider_stays_attached() {
    // All its functions are the provider's own, as those of a second list are
    // whose getter nobody called yet.
    let own = proven_and_guess(sole_complete_module().object, |_| {});
    // It shares one function with the proven list at the same position.
    let mut shared = proven_and_guess(PinnedObjectId(4_711), |entry| {
        if entry.name == "C_Sign" {
            entry.file_offset -= 0x10_0000;
        }
    });
    let sign = (shared.scanned.tables[1].entries.iter())
        .position(|entry| entry.name == "C_Sign")
        .unwrap();
    shared.entry_objects[1][sign] = shared.object;
    for (module, slots) in [(own, 68 + 68), (shared, 68 + 67)] {
        let plan = build_from_reconciled_modules(&[module]);
        assert_eq!((plan.slots.len(), named_guesses(&plan)), (slots, 0));
    }
}
