
fn only_pair(scene: &LiveOrder) -> (PairKey, &PairRecovery) {
    let recoveries = &scene.native.scene.coordinator.recovery.recoveries;
    assert_eq!(recoveries.len(), 1);
    let (key, recovery) = recoveries.iter().next().unwrap();
    (*key, recovery)
}

fn change_only_pair(scene: &mut LiveOrder, change: impl FnOnce(&mut PairRecovery)) {
    let (key, _) = only_pair(scene);
    let recoveries = &mut scene.native.scene.coordinator.recovery.recoveries;
    change(recoveries.get_mut(&key).unwrap());
}

fn staged_in_row(scene: &LiveOrder) -> Option<u64> {
    let (key, _) = only_pair(scene);
    match scene.native.scene.coordinator.pairs.pair_targets.get(&key) {
        Some(PairTarget::Bound { staged, .. }) => Some(*staged),
        _ => None,
    }
}

fn calls_in_rows(scene: &LiveOrder) -> u64 {
    let registry = scene.native.scene.coordinator.registry();
    registry.edges().map(|edge| edge.entry_count).sum()
}

/// A living process whose row was proven a second time, and the count that is
/// told by then. Its library was loaded between the first two looks, so its
/// first count has no proven origin.
fn proven_again() -> (LiveOrder, u64) {
    let mut scene = LiveOrder::new();
    scene.loaded = false;
    scene.pass(false, None);
    scene.loaded = true;
    scene.pass(false, None);
    // No look is worked off to the end for a while, as on a busy machine.
    let budget = scene.native.scene.coordinator.attach_set.budget();
    scene.hooks_change = Some(InventoryAttachSet::new(budget).count_revision());
    scene.pass(true, None);
    let mut seen = Vec::new();
    for step in 1..=12 {
        if step == 3 {
            scene.hooks_change = None;
        }
        let count = 2_000 + 10 * step;
        scene.pass(false, Some(count));
        let (_, recovery) = only_pair(&scene);
        let fence = recovery.fence.map(|read| read.count);
        let (blocked, recovered, told) =
            (recovery.blocked, recovery.recovered, recovery.watermark);
        let staged = staged_in_row(&scene);
        if blocked
            && recovered
            && fence.is_some_and(|fence| fence < told)
            && staged == Some(told)
            && told == count
        {
            return (scene, count);
        }
        seen.push((count, blocked, recovered, fence, told, staged));
    }
    panic!("no second proof: {seen:?}");
}

/// The calls in rows and in gaps of a process that ends after `told` calls,
/// with 200 more, compared with those before.
fn calls_added_at_the_end(
    scene: &mut LiveOrder,
    after: After,
    known: bool,
    told: u64,
) -> (u64, u64) {
    let (rows, gaps) = (calls_in_rows(scene), calls_named_in_gaps(scene));
    last_calls_after(scene, after, known, [told + 150, told + 200]);
    end_the_counting(scene, vec![(41, 1, 0, told + 200)]);
    (
        calls_in_rows(scene) - rows,
        calls_named_in_gaps(scene) - gaps,
    )
}

/// The marks of a second proof stay on a row. Once it succeeded they are
/// history, and the last calls of a process that ended are its own. When it
/// runs another program, its last calls are counted for it or named with their
/// number, and the calls of the other program are never added to its row.
#[test]
fn the_last_calls_are_counted_after_a_second_proof() {
    let mut wrong = Vec::new();
    for after in [
        After::Ends,
        After::RunsAnotherProgram,
        After::RunsAnotherUnannounced,
    ] {
        for (known, ordinary_again) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let (mut scene, told) = proven_again();
            let old = scene.caller.unwrap();
            if ordinary_again {
                // Growth that went on without the proof leaves the fence.
                change_only_pair(&mut scene, |recovery| {
                    recovery.blocked = false;
                    recovery.recovered = false;
                    recovery.epoch = None;
                });
            }
            let row = |scene: &LiveOrder| -> u64 {
                let registry = scene.native.scene.coordinator.registry();
                registry.edges_of(old).map(|edge| edge.entry_count).sum()
            };
            let first = row(&scene);
            let (all, named) = calls_added_at_the_end(&mut scene, after, known, told);
            let added = row(&scene) - first;
            let right = match after {
                After::Ends => (added, named, all) == (200, 0, 200),
                _ => added + named == 200 && all - added == 50,
            };
            if !right {
                wrong.push(format!(
                    "{after:?}, known {known}, ordinary {ordinary_again}: \
                     {added} counted, {named} in gaps, {all} in all rows"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// While anything about the tie is open, the last calls are named in a gap and
/// no row takes them.
#[test]
fn the_last_calls_stay_refused_while_the_tie_is_open() {
    type Open = fn(&mut LiveOrder);
    let open: [(&str, Open); 6] = [
        ("the first reading of the proof is not told yet", |scene| {
            change_only_pair(scene, |recovery| {
                let told = recovery.watermark;
                recovery.fence.as_mut().unwrap().count = told + 1;
            });
        }),
        ("a new proof waits", |scene| {
            change_only_pair(scene, |recovery| recovery.epoch_pending = true);
        }),
        ("the proof has not succeeded", |scene| {
            change_only_pair(scene, |recovery| recovery.recovered = false);
        }),
        ("a reading was contradicted", |scene| {
            change_only_pair(scene, |recovery| recovery.receipt_refused = true);
        }),
        ("earlier calls wait for their gap", |scene| {
            change_only_pair(scene, |recovery| recovery.withheld_through += 1);
        }),
        ("a reading is placed, but the row does not know it", |scene| {
            let (key, _) = only_pair(scene);
            let targets = &mut scene.native.scene.coordinator.pairs.pair_targets;
            let Some(PairTarget::Bound { staged, .. }) = targets.get_mut(&key) else {
                panic!("the row is not tied");
            };
            *staged -= 5;
        }),
    ];
    for (case, make) in open {
        for known in [false, true] {
            let (mut scene, told) = proven_again();
            make(&mut scene);
            let added = calls_added_at_the_end(&mut scene, After::Ends, known, told);
            assert_eq!(added.0, 0, "{case}, known {known}");
            assert!(added.1 >= 200, "{case}, known {known}: {added:?}");
        }
    }
}

/// Two providers share the file of the row. The second proof found one of
/// them, but the file can belong to both again when the process ends.
#[test]
fn the_last_calls_of_a_shared_file_stay_refused_after_a_second_proof() {
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    for count in [8, 10] {
        scene.native.counts_read(Vec::new(), vec![(41, 1, 0, count)]);
        for _ in 0..20 {
            QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
            scene.native.drain();
            scene.native.read(Vec::new());
        }
    }
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(scene.counts(), (5, 2));
    let recoveries = &scene.native.scene.coordinator.recovery.recoveries;
    assert!(recoveries.values().all(|recovery| recovery.recovered));
    scene.native.scene.source.kill(7);
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "cannot inventory pid 7: the process could not be read",
        2000,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 30)]);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(scene.counts(), (5, 2));
}

/// Why the marks stay on the row of a living process: its later calls count
/// only through the second proof. When the provider changes once more, they do
/// not go to the one that was proven before.
#[test]
fn a_living_row_counts_only_through_its_second_proof() {
    let (mut scene, told) = proven_again();
    let rows = calls_in_rows(&scene);
    let object = only_pair(&scene).0.object;
    let caller = scene.caller.unwrap();
    // The proof is no longer current, and no new look has come.
    scene.native.scene.coordinator.pairs.forget_summary(&(caller, object));
    scene.read(Vec::new(), vec![(41, 1, 0, told + 20)]);
    scene.commit();
    assert_eq!(calls_in_rows(&scene), rows);
}
