
/// The same sibling setup through the demotion path: a demotion
/// re-root stages with staged == base, so the shape guard alone
/// cannot tell it from a revival — only the exact evicted key
/// can. Fails while the latch ignores exec.
#[test]
fn sibling_exec_through_demotion_stages_its_growth() {
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    // Evict (41, exec 9) first; the demotion ceremony below runs
    // on (41, exec 1), a different generation of the same image.
    let fold_at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: fold_at,
                pruned_since: fold_at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    for (pass, exec) in [9u64, 10, 11].iter().enumerate() {
        native.scene.coordinator.pairs.pair_targets.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: *exec,
                object: 0,
            },
            PairTarget::Dropped {
                base: 3,
                base_since: fold_at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(fold_at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the oldest live fold drops with a counted overflow"
    );
    // Demotion ceremony for (41, exec 1): A=5 transfers to B=1 at
    // absolute 6; B carries only post-demotion growth.
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 5)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let a_path = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_b = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module_with_targets(
                &native.scene.pins,
                &b,
                &[(&a_path, 0x1000)],
            )),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(absorbed_b.verdicts);
    let shared = native.scene.delta.endpoints[0];
    native.scene.project_paths(7, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let relowered = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &a_path, &[])),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(relowered.verdicts);
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: shared.object,
        count: 6,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != "revived folded count"),
        "no fold gap for a demotion re-root that is not the evicted key"
    );
    let edge_of = |native: &NativeScene, needle: &str| {
        let registry = &native.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| (edge.entry_count, edge.entry_first_seen_ns))
    };
    let (a_count, _) = edge_of(&native, "a.so").expect("A keeps its edge");
    assert_eq!(a_count, 5, "A keeps exactly its history");
    let (b_count, _) = edge_of(&native, "b.so").expect("B keeps its edge");
    assert_eq!(b_count, 1, "B carries only post-demotion growth");
    // The evicted (41, exec 9) revives: the latch is still its
    // own, so it gaps instead of re-crediting.
    let row = native.row(41, 9, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 9, 0, 7)]);
    native.scene.coordinator.registry.publish();
    let gaps: Vec<String> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        gaps,
        vec![
            "the pair revived past a counted fold for absolute count range (0, 7] (7 unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded"
                .to_string()
        ],
        "the evicted generation gaps exactly once"
    );
}

/// Calling remember on a full map without pre-eviction still
/// holds the bound through the fallback: one entry leaves
/// counted-and-latched and the new fold inserts.
#[test]
fn remember_on_full_map_without_prep_evicts_through_the_fallback() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [41u64, 42] {
        native.scene.coordinator.folded_pairs.pair_folded.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            FoldedPair {
                caller: None,
                pid: 7,
                owner_start: None,
                folded_since: at,
                base: 3,
            },
        );
    }
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 43),
        exec: 1,
        object: 0,
    };
    native
        .scene
        .coordinator
        .remember_folded_pair(key, None, (7, None), 3, at + 1);
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_folded.len(),
        2,
        "the map holds its bound"
    );
    assert!(
        native.scene.coordinator.folded_pairs.pair_folded.contains_key(&key),
        "the new fold inserts"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the fallback eviction counts"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost.len(),
        1,
        "the fallback victim latches"
    );
}

/// Wrong-key-first over the overflow tier: a never-folded newcomer
/// keeps its full count while the evicted key still gaps and
/// stages nothing. The overflow unit belongs to its evicted key;
/// a neighbor must neither take its gap nor burn it. Fails while
/// overflow units are consumable by class.
#[test]
fn overflow_unit_fires_only_for_its_evicted_key() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    // Five folds, three live evictions: two fill the exact set,
    // the third overflows past the cap.
    for (pass, exec) in [9u64, 10, 11, 12, 13].iter().enumerate() {
        native.scene.coordinator.pairs.pair_targets.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: *exec,
                object: 0,
            },
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        3,
        "three live folds drop with counted overflows"
    );
    // Newcomer (44, 1) fires first: full count, no gap, and the
    // evicted key's protection survives.
    let row = native.row(44, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(44, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "the newcomer stages once: {staged:?}");
    assert_eq!(
        staged[0].1, 7,
        "the newcomer keeps its full count: {staged:?}"
    );
    native.scene.coordinator.registry.publish();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != "revived folded count"),
        "no fold gap for a key that never folded"
    );
    // The evicted (41, exec 11) revives: it gaps instead of
    // re-crediting, proving its unit survived the newcomer.
    let row = native.row(41, 11, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 11, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert!(
        staged.is_empty(),
        "revival past the overflow unit stages nothing: {staged:?}"
    );
    native.scene.coordinator.registry.publish();
    let gaps: Vec<String> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        gaps,
        vec![
            "the pair revived past a counted fold for absolute count range (0, 7] (7 unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded"
                .to_string()
        ],
        "the evicted key gaps exactly once"
    );
}

/// Correct-key-first over the overflow tier: the evicted key gaps
/// and consumes its own unit then a newcomer stages normally.
/// Guards the intended precision path through the redesign.
#[test]
fn evicted_key_consumes_its_own_overflow_unit_first() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    for (pass, exec) in [9u64, 10, 11, 12, 13].iter().enumerate() {
        native.scene.coordinator.pairs.pair_targets.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: *exec,
                object: 0,
            },
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    // The evicted (41, exec 11) fires first and consumes its unit.
    let row = native.row(41, 11, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(41, 11, 0, 7)]);
    native.scene.coordinator.registry.publish();
    let gaps: Vec<String> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(gaps.len(), 1, "exactly one overflow gap: {gaps:?}");
    assert!(
        !native
            .scene
            .coordinator
            .folded_pairs.pair_fold_lost_overflow
            .contains(&PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 11,
                object: 0,
            }),
        "the fired unit leaves the overflow tier"
    );
    // A newcomer after the consumption stages its full count.
    let row = native.row(44, 1, 7, at, 0);
    native.scene.coordinator.bind_pair_count(&row, caller, &[]);
    native.counts_read(Vec::new(), vec![(44, 1, 0, 7)]);
    let staged = native
        .scene
        .coordinator
        .registry
        .staged_pending_counts_for_test();
    assert_eq!(staged.len(), 1, "the newcomer stages once: {staged:?}");
    assert_eq!(
        staged[0].1, 7,
        "the newcomer keeps its full count: {staged:?}"
    );
}

/// Past the overflow tier, evictions poison their class without
/// consuming anything: every revival-shaped first staging in the
/// class gaps, and the poison stays for the next one. Fails while
/// overflow credit is transferable and consumable.
#[test]
fn past_overflow_evictions_poison_the_class_without_consuming() {
    let (mut native, caller) = NativeScene::new();
    let at = native.stamps.tick();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for ticket in [90u64, 91] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 9,
                base_since: at,
                pruned_since: at,
                pid: 7,
                owner_start: None,
            },
        );
    }
    // Seven folds, five live evictions: two fill the exact set,
    // two fill the overflow tier, the fifth poisons the class.
    for (pass, exec) in [9u64, 10, 11, 12, 13, 14, 15].iter().enumerate() {
        native.scene.coordinator.pairs.pair_targets.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: *exec,
                object: 0,
            },
            PairTarget::Dropped {
                base: 3,
                base_since: at,
                pid: 7,
                owner_start: None,
            },
        );
        native
            .scene
            .coordinator
            .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + pass as u64);
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        5,
        "five live folds drop with counted overflows"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost.len(),
        2,
        "the exact set holds its cap"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost_overflow.len(),
        2,
        "the overflow tier holds its cap"
    );
    assert!(
        native
            .scene
            .coordinator
            .folded_pairs.pair_fold_lost_poisoned
            .contains(&PairKeyClass {
                domain: native.domain,
                object: 0,
            }),
        "the fifth eviction poisons the class"
    );
    // Four newcomers in the same class all gap: the poison does
    // not deplete like a consumable credit. Distinct absolutes
    // keep the gaps from deduplicating into one.
    for (i, ticket) in [44u64, 45, 46, 47].iter().enumerate() {
        let absolute = 7 + i as u64;
        let row = native.row(*ticket, 1, 7, at, 0);
        native.scene.coordinator.bind_pair_count(&row, caller, &[]);
        native.counts_read(Vec::new(), vec![(*ticket, 1, 0, absolute)]);
        let staged = native
            .scene
            .coordinator
            .registry
            .staged_pending_counts_for_test();
        assert!(
            staged.is_empty(),
            "newcomer {ticket} stages nothing past poison: {staged:?}"
        );
    }
    native.scene.coordinator.registry.publish();
    let gaps = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "revived folded count")
        .count();
    assert_eq!(gaps, 4, "one gap per poisoned newcomer");
}

/// The poison set grows per class past both exact tiers with no
/// 1024-class cap: 1030 distinct evicted classes fill both tiers
/// (cap 2) and poison the other 1026. Pins the single-domain
/// worst case the census models (every attach object poisons).
#[test]
fn poison_set_grows_per_class_past_both_exact_tiers() {
    let (mut native, _caller) = NativeScene::new();
    native.scene.coordinator.set_pair_prune_cap_for_test(2);
    for object in 0..1030u32 {
        native.scene.coordinator.insert_fold_latch(PairKey {
            image: DomainCookie::scripted(native.domain, 41),
            exec: 9,
            object,
        });
    }
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost.len(),
        2,
        "the exact tier holds its cap"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost_overflow.len(),
        2,
        "the overflow tier holds its cap"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost_poisoned.len(),
        1026,
        "past-1024 classes poison without a cap"
    );
}

/// Devin #2: finishing a domain drops its folded pairs along
/// with its tombstones; other domains' entries stay. (Latch
/// halves arrive with the latch in GREEN.)
#[test]
fn finishing_a_domain_drops_its_folded_pairs_and_latches() {
    let (mut native, _caller) = NativeScene::new();
    let other = NativeDomainId::mint();
    for (domain, ticket) in [(native.domain, 41u64), (other, 42)] {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(domain, ticket),
                exec: 1,
                object: 0,
            },
            PrunedPairBase {
                base: 5,
                base_since: 100,
                pruned_since: 100,
                pid: 7,
                owner_start: None,
            },
        );
        native.scene.coordinator.folded_pairs.pair_folded.insert(
            PairKey {
                image: DomainCookie::scripted(domain, ticket),
                exec: 1,
                object: 1,
            },
            FoldedPair {
                caller: None,
                pid: 7,
                owner_start: None,
                folded_since: 100,
                base: 3,
            },
        );
        native.scene.coordinator.folded_pairs.pair_fold_lost.insert(PairKey {
            image: DomainCookie::scripted(domain, ticket),
            exec: 1,
            object: 1,
        });
        native
            .scene
            .coordinator
            .folded_pairs.pair_fold_lost_overflow
            .insert(PairKey {
                image: DomainCookie::scripted(domain, ticket),
                exec: 2,
                object: 1,
            });
        native
            .scene
            .coordinator
            .folded_pairs.pair_fold_lost_poisoned
            .insert(PairKeyClass { domain, object: 1 });
    }
    native.stage(NativeBatch::Finish {
        domain: native.domain,
    });
    assert!(
        !native
            .scene
            .coordinator
            .folded_pairs.pair_fold_lost
            .iter()
            .any(|key| key.image.domain() == native.domain),
        "the finished domain's fold-loss latches are gone"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost.len(),
        1,
        "the other domain's latch stays"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost_overflow.len(),
        1,
        "the other domain's overflow latch stays"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_fold_lost_poisoned.len(),
        1,
        "the other domain's poison bit stays"
    );
    assert!(
        !native
            .scene
            .coordinator
            .folded_pairs.pair_fold_lost_poisoned
            .iter()
            .any(|class| class.domain == native.domain),
        "the finished domain's poison bit is gone"
    );
    assert!(
        !native
            .scene
            .coordinator
            .folded_pairs.pair_folded
            .keys()
            .any(|key| key.image.domain() == native.domain),
        "the finished domain's folded pairs are gone"
    );
    assert_eq!(
        native.scene.coordinator.folded_pairs.pair_folded.len(),
        1,
        "the other domain's folded pair stays"
    );
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        1,
        "the other domain's tombstone stays"
    );
}

/// Devin #3: the tombstone eviction sweep resumes past its first
/// window: a gone tombstone outside the first sweep is evicted
/// on a later pass before the due row folds.
#[test]
fn tombstone_eviction_sweep_resumes_past_its_first_window() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    const EXTRA: usize = 4;
    let total = EVER_ENUMERATED_SWEEP + EXTRA;
    native.scene.coordinator.set_pair_prune_cap_for_test(total);
    for i in 0..EVER_ENUMERATED_SWEEP {
        let pid = 100_000 + i as u32;
        native.scene.source.spawn(pid, 500);
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object: i as u32,
            },
            PrunedPairBase {
                base: 1,
                base_since: at + i as u64,
                pruned_since: at + i as u64,
                pid,
                owner_start: None,
            },
        );
    }
    for i in 0..EXTRA {
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object: (EVER_ENUMERATED_SWEEP + i) as u32,
            },
            PrunedPairBase {
                base: 1,
                base_since: at + 5000 + i as u64,
                pruned_since: at + 5000 + i as u64,
                pid: 200_000 + i as u32,
                owner_start: None,
            },
        );
    }
    let due_key = PairKey {
        image: DomainCookie::scripted(native.domain, 43),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        due_key,
        PairTarget::Dropped {
            base: 3,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert!(
        !native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .contains_key(&due_key),
        "the first sweep cannot finish, so the due row folds"
    );
    native.scene.coordinator.pairs.pair_targets.insert(
        due_key,
        PairTarget::Dropped {
            base: 3,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 1);
    assert!(
        !native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .contains_key(&PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object: EVER_ENUMERATED_SWEEP as u32,
            }),
        "the resume sweep evicts the gone tombstone outside the first window"
    );
    assert!(
        native
            .scene
            .coordinator
            .pruned_pairs.pair_dropped_tombstones
            .contains_key(&due_key),
        "freed room keeps the second due row exact"
    );
}

/// Devin #3: the folded-memory victim sweep resumes past its
/// first window: a gone fold outside it evicts silently on a
/// later pass instead of counting a live eviction.
#[test]
fn folded_victim_sweep_resumes_past_its_first_window() {
    let (mut native, _caller) = NativeScene::new();
    let at = native.stamps.tick();
    const EXTRA: usize = 4;
    // One live fold past the sweep bound: the first pass evicts
    // one live fold, so without a resume cursor the second pass
    // would re-scan an all-live head window and count a second
    // live eviction instead of finding the gone folds.
    let total = EVER_ENUMERATED_SWEEP + EXTRA + 1;
    native.scene.coordinator.set_pair_prune_cap_for_test(total);
    for i in 0..total {
        let pid = 700_000 + i as u32;
        native.scene.source.spawn(pid, 500);
        native.scene.coordinator.pruned_pairs.pair_dropped_tombstones.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 90),
                exec: 1,
                object: i as u32,
            },
            PrunedPairBase {
                base: 1,
                base_since: at,
                pruned_since: at,
                pid,
                owner_start: None,
            },
        );
    }
    for i in 0..EVER_ENUMERATED_SWEEP + 1 {
        let pid = 800_000 + i as u32;
        native.scene.source.spawn(pid, 500);
        native.scene.coordinator.folded_pairs.pair_folded.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object: i as u32,
            },
            FoldedPair {
                caller: None,
                pid,
                owner_start: None,
                folded_since: at + i as u64,
                base: 1,
            },
        );
    }
    for i in 0..EXTRA {
        native.scene.coordinator.folded_pairs.pair_folded.insert(
            PairKey {
                image: DomainCookie::scripted(native.domain, 41),
                exec: 1,
                object: (EVER_ENUMERATED_SWEEP + 1 + i) as u32,
            },
            FoldedPair {
                caller: None,
                pid: 900_000 + i as u32,
                owner_start: None,
                folded_since: at + 5000 + i as u64,
                base: 1,
            },
        );
    }
    let due_key = PairKey {
        image: DomainCookie::scripted(native.domain, 43),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        due_key,
        PairTarget::Dropped {
            base: 3,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the first sweep cannot finish, so a live fold drops counted"
    );
    native.scene.coordinator.pairs.pair_targets.insert(
        due_key,
        PairTarget::Dropped {
            base: 3,
            base_since: at,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS + 1);
    assert_eq!(
        native
            .scene
            .coordinator
            .pair_fold_memory_overflow_for_test(),
        1,
        "the resume sweep finds the gone fold and counts nothing more"
    );
    assert!(
        !native.scene.coordinator.folded_pairs.pair_folded.contains_key(&PairKey {
            image: DomainCookie::scripted(native.domain, 41),
            exec: 1,
            object: (EVER_ENUMERATED_SWEEP + 1) as u32,
        }),
        "the gone fold outside the first window evicts on resume"
    );
}
