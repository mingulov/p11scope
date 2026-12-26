#[test]
fn demote_then_reject_discloses_the_unattributed_growth() {
    // P3 demotion disclosure (round 3, F3-02): A commits count 1
    // sole-owned; B shares and commits; a count-only advance to 20
    // demotes and rejects ambiguous. The 19-call growth must not
    // finalize silently: a shared-endpoint gap records it (the
    // pair's witness resolved cleanly when A was sole owner, so no
    // witness gap covers this window), while history withholds on
    // the stale edge.
    use crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED;
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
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
    // Sharing appears and commits: B's edge exists alongside A's.
    native.scene.project_paths(7, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Production-shaped count-only growth, 1 -> 20.
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: shared.object,
        count: 20,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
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
        Some(1),
        "history is preserved while ambiguous growth is withheld"
    );
    assert_eq!(
        edge_count(&native, "b.so"),
        Some(0),
        "ambiguous growth never lands on B either"
    );
    let gaps: Vec<_> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == DEMOTED_COUNT_REJECTED)
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "one gap names the growth, however many modules share the file: {:?}",
        native.scene.coordinator.registry.gaps()
    );
    assert_eq!(gaps[0].units, Some(19));
    let _ = at;
}

#[test]
fn demoted_rejection_discloses_without_inventing_witness_placements() {
    // Round 4, census (sol-N1 / R4-N5): the F3-02 shape — one decided
    // row (A's first sight, edged) plus a count-only demoted
    // rejection — must keep the placement census exact: the rejected
    // count has no witness row, so disclosing it must not account
    // another witness (`ambiguous` stays 0, the total stays 1).
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, _caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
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
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: shared.object,
        count: 20,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let placement = registry.witness_placement();
    let census = registry.witness_census();
    assert_eq!(
        (
            placement.edge,
            placement.module,
            placement.ambiguous,
            placement.unresolved
        ),
        (1, 0, 0, 0),
        "one decided row accounts exactly one edge placement: {placement:?}"
    );
    assert_eq!(
        placement.total(),
        census.bound + census.unbound_total(),
        "the placement census sums to the decided rows: {placement:?} vs {census:?}"
    );
    assert!(
        registry
            .modules()
            .all(|module| module.unbound_use.is_none()),
        "a rejected count invents no module-level use row"
    );
    let _ = at;
}

#[test]
fn demoted_no_edge_rejection_discloses_without_module_rows() {
    // Round 4, census (sol-N1 / R4-N5), NoEdge-single arm: B is the
    // sole admitted member but never projected (no edge), so the
    // demoted count rejects with no edge. Disclosing it must neither
    // account a witness placement nor invent a module-level use row.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, _caller) = NativeScene::new();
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
    // A's membership is removed (re-record memberless); B stays the
    // sole admitted member but is never projected: no B edge exists.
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
        "B is the sole admitted member after A's membership is removed: {members:?}"
    );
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
    let placement = registry.witness_placement();
    let census = registry.witness_census();
    assert_eq!(
        (
            placement.edge,
            placement.module,
            placement.ambiguous,
            placement.unresolved
        ),
        (1, 0, 0, 0),
        "one decided row accounts exactly one edge placement: {placement:?}"
    );
    assert_eq!(
        placement.total(),
        census.bound + census.unbound_total(),
        "the placement census sums to the decided rows: {placement:?} vs {census:?}"
    );
    assert!(
        registry
            .modules()
            .all(|module| module.unbound_use.is_none()),
        "a rejected count invents no module-level use row"
    );
    let _ = at;
}

#[test]
fn demoted_rejection_discloses_despite_an_earlier_witness_gap() {
    // Round 4, memo (sol F3-02 hole): an earlier ambiguous witness
    // involving A and B records the generic shared-endpoint gaps; a
    // later demoted count rejecting Ambiguous must still disclose —
    // the witness memo must not swallow the count disclosure.
    use crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED;
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, _caller) = NativeScene::new();
    native.answer(7, 500, 41);
    native.answer(8, 500, 42);
    native.scene.source.spawn(8, 500);
    native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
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
    native.scene.project_paths(8, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Another caller's first-sight shared row fails closed at the
    // witness: the generic gaps memoize (module, subject),
    // caller-blind and endpoint-blind.
    let row_wit = native.row(42, 1, 8, 100, 0);
    native.witness(vec![row_wit]);
    // The demoted count rejects Ambiguous on the same modules.
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: shared.object,
        count: 20,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps: Vec<_> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.units == Some(19))
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the demoted rejection discloses despite the earlier witness gap: {:?}",
        native.scene.coordinator.registry.gaps()
    );
    assert!(
        gaps.iter().all(|gap| gap.subject == DEMOTED_COUNT_REJECTED),
        "count disclosures carry their own subject: {:?}",
        gaps.iter().map(|gap| &gap.subject).collect::<Vec<_>>()
    );
    let _ = at;
}

#[test]
fn repeated_demoted_rejections_each_disclose() {
    // Round 4, memo (R4-N3a): two demoted rejects over the same
    // modules must each disclose — the first disclosure must not
    // memoize the second away.
    use crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED;
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, _caller) = NativeScene::new();
    native.answer(7, 500, 41);
    native.answer(8, 500, 42);
    native.scene.source.spawn(8, 500);
    native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    native.scene.project(8, 60);
    // Two bound pairs on one endpoint, one per caller (one cookie
    // answers each caller).
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    let row_b = native.row(42, 1, 8, 100, 0);
    native.witness(vec![row_b]);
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
    native.scene.project_paths(8, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Both pairs advance in one window; both demote and reject.
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![
        crate::attach::capture::CallerCountUpdate {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 41,
                exec_id: 1,
            },
            object: shared.object,
            count: 20,
        },
        crate::attach::capture::CallerCountUpdate {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 42,
                exec_id: 1,
            },
            object: shared.object,
            count: 6,
        },
    ];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    for (growth, want) in [(19, 1), (5, 1)] {
        let gaps: Vec<_> = registry
            .gaps()
            .iter()
            .filter(|gap| gap.units == Some(growth))
            .collect();
        assert_eq!(
            gaps.len(),
            want,
            "each rejected demoted count discloses its own growth ({growth}): {:?}",
            registry.gaps()
        );
    }
    assert!(
        registry
            .gaps()
            .iter()
            .filter(|gap| gap.units.is_some())
            .all(|gap| gap.subject == DEMOTED_COUNT_REJECTED),
        "count disclosures carry their own subject: {:?}",
        registry.gaps()
    );
    let _ = at;
}

#[test]
fn demoted_rejection_leaves_later_witness_gaps_undisturbed() {
    // Round 4, memo (R4-N3b): a demoted rejection must not memoize
    // the witness subjects — a later first-sight ambiguous witness
    // over the same modules still records its own witness gaps.
    use crate::discovery::caller_registry::WITNESS_SHARED_ENDPOINT;
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, _caller) = NativeScene::new();
    native.answer(7, 500, 41);
    native.answer(8, 500, 42);
    native.scene.source.spawn(8, 500);
    native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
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
    native.scene.project_paths(8, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    // The demoted count rejects first.
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: shared.object,
        count: 20,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    // Then another caller's first-sight shared row fails closed
    // at the witness.
    let row_b = native.row(42, 1, 8, 100, 0);
    native.witness(vec![row_b]);
    let gaps: Vec<_> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == WITNESS_SHARED_ENDPOINT
                && gap.reason.contains("bound to a caller incarnation")
        })
        .collect();
    assert_eq!(
        gaps.len(),
        2,
        "the later witness records its own gaps: {:?}",
        native.scene.coordinator.registry.gaps()
    );
    let _ = at;
}

#[test]
fn repeated_witness_row_after_demotion_keeps_the_base() {
    // Round 4, rebind (R4-N1 R1): A=5 transfers to B=1 at absolute 6;
    // a repeated witness row plus an advance to 7 must not reset the
    // demotion base — B reads 2 (its growth), never the absolute 7.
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
    // A repeated witness row plus an advance, in one read.
    let repeat = native.row(41, 1, 7, 100, 0);
    native.counts_read(vec![repeat], vec![(41, 1, 0, 7)]);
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
        Some(2),
        "a repeated row after demote+place stages growth, never the absolute"
    );
    assert_eq!(
        edge_count(&native, "a.so").unwrap() + edge_count(&native, "b.so").unwrap(),
        7,
        "no duplication: the edges sum to the pair's absolute count"
    );
    let _ = shared;
}

#[test]
fn dropped_pair_revival_rebases_past_the_drop() {
    // Round 4, rebind (R4-N1 R2): demote (A=1) then reject over 19
    // disclosed calls; sharing resolves; a repeated row plus an
    // advance to 22 must stage only post-drop growth (B=2) — never
    // re-absorb the dropped absolute.
    use crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED;
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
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
    native.counts_read(Vec::new(), vec![(41, 1, 0, 20)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Sharing resolves: A leaves, B stays the sole admitted member.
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
    // A repeated witness row rebinds the dropped pair (its refresh
    // was skipped while dropped, so nothing stages yet).
    let repeat = native.row(41, 1, 7, 100, 0);
    native.read(vec![repeat]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // The next advance stages only post-drop growth.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 22)]);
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
        Some(1),
        "A keeps exactly its history"
    );
    assert_eq!(
        edge_count(&native, "b.so"),
        Some(2),
        "a revived pair stages post-drop growth, never the dropped absolute"
    );
    let gaps: Vec<_> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == DEMOTED_COUNT_REJECTED)
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the drop's disclosure stands exactly once: {:?}",
        native.scene.coordinator.registry.gaps()
    );
    let _ = shared;
}

#[test]
fn pruned_dropped_pair_revival_rebases_past_the_pruned_base() {
    // Round 4, rebind (R4-N1 R2): demote (A=1) then reject over 19
    // disclosed calls; sharing resolves; a repeated row plus an
    // advance to 22 must stage only post-drop growth (B=2) — never
    // re-absorb the dropped absolute.
    use crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED;
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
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
    native.counts_read(Vec::new(), vec![(41, 1, 0, 20)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Sharing resolves: A leaves, B stays the sole admitted member.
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
    // The drop's exact base moves to the bounded tombstone after the
    // grace; the dispatch and aggregate keep it available.
    native
        .scene
        .coordinator
        .prune_departed_native_state(native.stamps.tick() + EXEC_STATE_GRACE_NS);
    // A repeated witness row rebinds the pruned dropped pair (its
    // refresh was skipped while dropped, so nothing stages yet).
    let repeat = native.row(41, 1, 7, 100, 0);
    native.read(vec![repeat]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // The next advance stages only post-drop growth.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 22)]);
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
        Some(1),
        "A keeps exactly its history"
    );
    assert_eq!(
        edge_count(&native, "b.so"),
        Some(2),
        "a revival past the pruned base stages post-drop growth, never the dropped absolute"
    );
    let gaps: Vec<_> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == DEMOTED_COUNT_REJECTED)
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the drop's disclosure stands exactly once: {:?}",
        native.scene.coordinator.registry.gaps()
    );
    let _ = shared;
}

#[test]
fn same_owner_replace_accumulates_growth() {
    // Round 4, re-place (R4-N4a freeze): A=1 with B admitted but
    // unedged; advances 2, 3, 4 demote and re-place onto A each
    // time. The edge must accumulate (A=4), never freeze at `max`
    // of history against growth.
    use crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED;
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    // B joins the endpoint (admitted) but is never projected: no B
    // edge exists, so every re-resolution places back onto A.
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
    native.scene.coordinator.commit_batch(false).unwrap();
    for absolute in [2, 3, 4] {
        native.counts_read(Vec::new(), vec![(41, 1, 0, absolute)]);
        native.scene.coordinator.commit_batch(false).unwrap();
    }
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
        edge_a.entry_count, 4,
        "re-placed growth accumulates onto the history holder"
    );
    assert!(
        registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != DEMOTED_COUNT_REJECTED),
        "nothing rejects: every advance places: {:?}",
        registry.gaps()
    );
}

/// A count that waits when the counting ends can still be refused by the last
/// publication: the row then says that it is complete only through the
/// reading before that count.
#[test]
fn a_row_whose_last_count_is_refused_is_complete_only_through_the_reading_before() {
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    let key = PairKey::of(&row);
    native.witness(vec![row]);
    let coordinator = &mut native.scene.coordinator;
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    let Some(PairTarget::Bound {
        module,
        endpoint,
        staged,
        staged_ns,
        ..
    }) = coordinator.pairs.pair_targets.get(&key).cloned()
    else {
        panic!("the row is tied to its provider");
    };
    coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Pending {
            caller,
            modules: vec![module],
            endpoint,
            base: staged,
            base_since: staged_ns,
            staged: staged + 5,
            staged_ns: staged_ns + 1_000,
        },
    );
    let held = coordinator.pairs.pair_counts.get_mut(&key).unwrap();
    held.script_count(staged + 5, staged_ns + 1_000);
    let observation = held.read();
    let until = |coordinator: &InventoryCoordinator<_>| {
        let registry = coordinator.registry();
        let edge = registry.edges_of(caller).next().unwrap();
        registry.counted_until_ns(edge)
    };
    coordinator.end_capture_coverage(staged_ns + 5_000);
    coordinator.commit_batch(false).unwrap();
    assert!(until(coordinator) > Some(staged_ns));
    // The registry refuses the waiting count: no provider takes it.
    coordinator
        .placement
        .placement_generations
        .insert(key, Some(0));
    let refused = PendingCountObservation {
        key,
        caller,
        endpoint,
        observation,
        base: staged,
        generation: Some(0),
        origin: PendingCountOrigin::Untracked,
        diagnostic: None,
    };
    coordinator.placement.pending_ids.insert(9_000, refused);
    let at = staged_ns + 1_000;
    coordinator.registry.note_pending_count(None, 
        9_000,
        (caller, None),
        Vec::new(),
        5,
        at,
        at,
        staged_ns,
        0,
    );
    coordinator.commit_batch(false).unwrap();
    coordinator.commit_batch(false).unwrap();
    assert_eq!(until(coordinator), Some(staged_ns));
}
