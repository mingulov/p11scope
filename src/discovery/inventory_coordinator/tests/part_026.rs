
#[test]
fn aba_ownership_return_keeps_every_call() {
    // Round 4, re-place (R4-N4b / sol-N2 cycle): A=5 transfers to
    // B=1 at absolute 6; B's membership is removed (A sole owner
    // again, B's stale edge keeps its history); the advance to 7
    // re-places onto A. A reads 6 (its 5 + the new call), B keeps 1:
    // the edges sum to 7 with no gap and no silent loss.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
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
    native.scene.project_paths(7, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    // A out, B sole owner: the transfer demotes onto B.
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
    native.counts_read(Vec::new(), vec![(41, 1, 0, 6)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // B out, A sole owner again (A rejoins the endpoint).
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let rejoined = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &a_path, &[0x1000])),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(rejoined.verdicts);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let relowered = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &b, &[])),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(relowered.verdicts);
    let shared = native.scene.delta.endpoints[0];
    let members: Vec<_> = native
        .scene
        .coordinator
        .attach_set
        .modules_with_member(shared.id)
        .collect();
    assert_eq!(
        members.len(),
        1,
        "A is the sole admitted member on the return leg: {members:?}"
    );
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge_count = |native: &NativeScene, needle: &str| {
        let registry = &native.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| edge.entry_count)
    };
    assert_eq!(
        edge_count(&native, "a.so"),
        Some(6),
        "the return leg accumulates the new call onto A's history"
    );
    assert_eq!(
        edge_count(&native, "b.so"),
        Some(1),
        "B's stale edge keeps exactly its history"
    );
    assert_eq!(
        edge_count(&native, "a.so").unwrap() + edge_count(&native, "b.so").unwrap(),
        7,
        "no duplication, no loss: the edges sum to the absolute"
    );
}

#[test]
fn demoted_edge_windows_from_the_base_read() {
    // Round 4, window anchor (R4-N2): the demoted growth executed
    // after the base read, so the demoted edge's coverage anchors
    // there — not at the demoting read (which would window genuine
    // growth out of its own ledger window).
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    // History while A is the sole owner, at an explicit read.
    let h = native.stamps.tick();
    let mut history = witness_batch();
    history.domain = native.domain;
    history.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: native.scene.delta.endpoints[0].object,
        count: 5,
    }];
    history.health.discovery_counters = Some([0; 5]);
    history.health_read_ns = h;
    history.rows_read_ns = h + 1;
    history.counts_read_ns = h + 1;
    native.stage(NativeBatch::Witness(Box::new(history)));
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
    // One advance past the history, at a later read.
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
    assert_ne!(h + 1, at + 1, "the base read predates the demoting read");
    let registry = &native.scene.coordinator.registry;
    let edge_of = |needle: &str| {
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .unwrap()
    };
    let edge_b = edge_of("b.so");
    assert_eq!(edge_b.entry_count, 1, "B carries only post-demotion growth");
    assert_eq!(
        registry.coverage(edge_b),
        UseCoverage::Counted {
            since_ns: h + 1,
            lossy: false,
            pid_exit: false
        },
        "the demoted edge windows from the base read, not the demoting read"
    );
    let edge_a = edge_of("a.so");
    assert_eq!(
        registry.coverage(edge_a),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        },
        "the history holder keeps the pair's first record as its anchor"
    );
}

#[test]
fn demoted_edge_windows_from_the_lookup_stamp() {
    // Round 5, anchor skew (astra-R5-N2): the base read's lookup
    // stamp predates its late batch stamp (the count lookup ran
    // mid-quantum, the batch stamped after it) — the demoted
    // edge's coverage anchors at the lookup, so genuine growth
    // between the lookup and the late stamp lands at or after its
    // own anchor instead of strictly before it.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    // History while A is the sole owner, at a skewed read: looked
    // up at `h`, batch-stamped after the quantum.
    let h = native.stamps.tick();
    let mut history = witness_batch();
    history.domain = native.domain;
    history.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: native.scene.delta.endpoints[0].object,
        count: 5,
    }];
    history.health.discovery_counters = Some([0; 5]);
    history.health_read_ns = h;
    history.rows_read_ns = h + 20;
    history.counts_read_ns = h;
    native.stage(NativeBatch::Witness(Box::new(history)));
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
    // One advance past the history, at a later read.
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
    let registry = &native.scene.coordinator.registry;
    let edge_of = |needle: &str| {
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .unwrap()
    };
    let edge_b = edge_of("b.so");
    assert_eq!(edge_b.entry_count, 1, "B carries only post-demotion growth");
    assert_eq!(
        registry.coverage(edge_b),
        UseCoverage::Counted {
            since_ns: h,
            lossy: false,
            pid_exit: false
        },
        "the demoted edge windows from the base lookup, not the late batch stamp"
    );
}

fn assert_demoted_read_brackets(initial_row: bool) {
    // A baseline lookup sees five calls; growth after that lookup
    // must transfer once. The pre-read anchor and post-read observation
    // bound are different instants on both first-row and refresh paths.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    if !initial_row {
        let row_a = native.row(41, 1, 7, 100, 0);
        native.witness(vec![row_a]);
    }
    // History while A is the sole owner, at a skewed read: looked
    // up at `h`, batch-stamped after the quantum.
    let h = native.stamps.tick();
    let mut history = witness_batch();
    history.domain = native.domain;
    if initial_row {
        let mut row = native.row(41, 1, 7, 100, 0);
        row.entry_count = 5;
        history.rows = vec![row];
    } else {
        history.counts = vec![crate::attach::capture::CallerCountUpdate {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 41,
                exec_id: 1,
            },
            object: native.scene.delta.endpoints[0].object,
            count: 5,
        }];
    }
    history.health.discovery_counters = Some([0; 5]);
    history.health_read_ns = h;
    history.rows_anchor_ns = h;
    let base_lookup = h + 10;
    let base_post = h + 30;
    history.rows_read_ns = base_post;
    history.counts_read_ns = if initial_row { h + 20 } else { h };
    native.stage(NativeBatch::Witness(Box::new(history)));
    if initial_row {
        // Binding needs a lifecycle drain strictly after this read's
        // POST, followed by its count horizon. The skewed POST is later
        // than the next ordinary fixture tick.
        native.stamps.0.set(base_post);
        native.drain();
        native.read(Vec::new());
    }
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
    // One advance past the history, at a later read.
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
    let growth_lookup = at + 20;
    let growth_post = at + 30;
    batch.rows_read_ns = growth_post;
    batch.counts_read_ns = at + 10;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge_of = |needle: &str| {
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .unwrap()
    };
    let edge_b = edge_of("b.so");
    assert_eq!(edge_b.entry_count, 1, "B carries only post-demotion growth");
    let edge_a = edge_of("a.so");
    assert_eq!(
        edge_a.entry_count, 5,
        "A keeps exactly its historical count"
    );
    assert_eq!(
        edge_a.entry_count + edge_b.entry_count,
        6,
        "no growth duplication"
    );
    let UseCoverage::Counted {
        since_ns, lossy, ..
    } = registry.coverage(edge_b)
    else {
        panic!("the demoted growth must retain counted coverage");
    };
    assert!(!lossy);
    assert!(
        since_ns <= base_lookup,
        "coverage cannot begin after its base lookup"
    );
    assert_eq!(
        since_ns, h,
        "coverage keeps the base PRE bound, not its observation POST"
    );
    assert!(
        edge_a.entry_last_seen_ns.unwrap() >= base_lookup,
        "the history observation cannot predate its baseline lookup"
    );
    assert_eq!(edge_a.entry_last_seen_ns, Some(base_post));
    assert!(
        edge_b.entry_first_seen_ns.unwrap() >= growth_lookup,
        "the growth observation cannot predate its own lookup"
    );
    assert_eq!(edge_b.entry_first_seen_ns, Some(growth_post));
    assert_eq!(edge_b.entry_last_seen_ns, Some(growth_post));
}

#[test]
fn demoted_initial_row_keeps_anchor_before_lookup_and_observation_after_lookup() {
    assert_demoted_read_brackets(true);
}

#[test]
fn demoted_refresh_keeps_anchor_before_lookup_and_observation_after_lookup() {
    assert_demoted_read_brackets(false);
}

#[test]
fn demoted_place_marks_its_edge() {
    // Round 4, window anchor (R4-N2): a demoted placement marks its
    // module (one counted row per module), so the oracle judges the
    // segment-relative count upper-bound-only instead of exact.
    use crate::discovery::caller_registry::DEMOTED_COUNT_PLACED;
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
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
    native.counts_read(Vec::new(), vec![(41, 1, 0, 6)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // A second demoted advance: the marker stands exactly once.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Settle through the real Finish arm: the folded placements
    // disclose one immutable row.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    // The shared finish function (what every terminal tail
    // calls) discloses the settled aggregates.
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let id_of = |needle: &str| {
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| edge.module)
            .unwrap()
    };
    let (id_a, id_b) = (id_of("a.so"), id_of("b.so"));
    let markers: Vec<_> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == DEMOTED_COUNT_PLACED)
        .collect();
    assert_eq!(
        markers.len(),
        1,
        "one demotion marker, folded across placements: {:?}",
        registry.gaps()
    );
    assert_eq!(
        (markers[0].caller, markers[0].module),
        (None, Some(id_b)),
        "the marker scopes to the demoted module: {:?}",
        markers[0]
    );
    assert!(
        markers[0].reason.contains("(2 placements)"),
        "both demoted advances merge into the one row: {}",
        markers[0].reason
    );
    assert_ne!(id_a, id_b, "the history holder carries no marker");
}

#[test]
fn confirmed_then_demoted_growth_in_one_publish_accumulates() {
    // Round 4, re-place hardening: one publish stages confirmed
    // growth (against the old base) and then, after sharing
    // appears mid-publish, demoted growth (against the new base)
    // for the same pair onto the same edge. The two segments are
    // disjoint — both must accumulate (A=3), never `max` away.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    // First advance while A is the sole owner — staged, unpublished.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 2)]);
    // Sharing appears mid-publish: B joins (admitted) but stays
    // unedged, so the demotion re-places onto A.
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
    // Second advance demotes — same publish, same edge.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 3)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge_a = registry
        .edges()
        .find(|edge| {
            edge.caller == caller
                && registry
                    .module(edge.module)
                    .is_some_and(|module| module.paths.iter().any(|path| path.contains("a.so")))
        })
        .expect("A keeps its edge");
    assert_eq!(
        edge_a.entry_count, 3,
        "disjoint same-publish segments both accumulate"
    );
}

#[test]
fn continued_confirmed_growth_installs_each_absolute() {
    // Round 5, confirmed-path base (sol-N1 + astra-R5-N1): a
    // sole-owner pair advancing 1,2,3,4 across four publishes
    // installs exactly each absolute — confirmed staging folds
    // staged into base, so no publish re-adds growth since a
    // frozen base.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    let edge_a = |native: &NativeScene| {
        let registry = &native.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains("a.so")))
            })
            .map(|edge| edge.entry_count)
    };
    assert_eq!(
        edge_a(&native),
        Some(1),
        "the first sight installs the absolute"
    );
    for absolute in [2, 3, 4] {
        native.counts_read(Vec::new(), vec![(41, 1, 0, absolute)]);
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            edge_a(&native),
            Some(absolute),
            "confirmed publish installs the absolute, never growth since a frozen base"
        );
    }
}

#[test]
fn rebound_pair_advance_conserves() {
    // Round 5, rebind continuation (sol-N1 + astra-R5-N1): the R1
    // scene (A=5 transfers to B=2 at absolute 7) advanced once
    // more — B reads 3 (its growth), A keeps 5, the edges sum to
    // the absolute 8.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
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
    native.counts_read(Vec::new(), vec![(41, 1, 0, 6)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let repeat = native.row(41, 1, 7, 100, 0);
    native.counts_read(vec![repeat], vec![(41, 1, 0, 7)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // The continuation: one more advancing refresh past the rebind.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 8)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge_count = |native: &NativeScene, needle: &str| {
        let registry = &native.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| edge.entry_count)
    };
    assert_eq!(
        edge_count(&native, "a.so"),
        Some(5),
        "A keeps exactly its history"
    );
    assert_eq!(
        edge_count(&native, "b.so"),
        Some(3),
        "the post-rebind advance stages growth, never the absolute"
    );
    assert_eq!(
        edge_count(&native, "a.so").unwrap() + edge_count(&native, "b.so").unwrap(),
        8,
        "no duplication: the edges sum to the pair's absolute count"
    );
    let _ = shared;
}

#[test]
fn aba_return_advance_conserves() {
    // Round 5, ABA continuation (sol-N1 + astra-R5-N1): the ABA
    // scene (A=6, B=1 at absolute 7) advanced twice past the
    // return — A reads 7 then 8, B keeps 1, the edges sum to each
    // absolute.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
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
    native.counts_read(Vec::new(), vec![(41, 1, 0, 6)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let rejoined = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &a_path, &[0x1000])),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(rejoined.verdicts);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let relowered = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &b, &[])),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(relowered.verdicts);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge_count = |native: &NativeScene, needle: &str| {
        let registry = &native.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| edge.entry_count)
    };
    assert_eq!(
        edge_count(&native, "a.so"),
        Some(6),
        "premise: the return leg accumulates the new call onto A's history"
    );
    // The continuation: two advancing refreshes past the return.
    for (absolute, want_a) in [(8, 7), (9, 8)] {
        native.counts_read(Vec::new(), vec![(41, 1, 0, absolute)]);
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            edge_count(&native, "a.so"),
            Some(want_a),
            "the post-return advance stages growth at absolute {absolute}"
        );
        assert_eq!(
            edge_count(&native, "b.so"),
            Some(1),
            "B's stale edge keeps exactly its history at absolute {absolute}"
        );
        assert_eq!(
            edge_count(&native, "a.so").unwrap() + edge_count(&native, "b.so").unwrap(),
            absolute,
            "no duplication, no loss at absolute {absolute}"
        );
    }
}
