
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

fn open_part(scene: &mut LiveOrder, part: OpenPart) {
    change_only_pair(scene, |recovery| recovery.script_open(part));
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
/// told by then. Its library was loaded and called while the first look, which
/// does not show it, still went on, so its first count has no proven origin.
fn proven_again() -> (LiveOrder, u64) {
    let mut scene = LiveOrder::new();
    scene.native.scene.coordinator.attach_set.forget_owners_for_test();
    scene.called_in_first_look = true;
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
        let fence = recovery.fence().map(|read| read.count);
        let (blocked, recovered, told) =
            (recovery.blocked(), recovery.recovered(), recovery.watermark());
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
                    recovery.script_ordinary();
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
            open_part(scene, OpenPart::FirstReading);
        }),
        ("a new proof waits", |scene| {
            open_part(scene, OpenPart::NewProof);
        }),
        ("the proof has not succeeded", |scene| {
            open_part(scene, OpenPart::Success);
        }),
        ("a reading was contradicted", |scene| {
            open_part(scene, OpenPart::Contradicted);
        }),
        ("earlier calls wait for their gap", |scene| {
            open_part(scene, OpenPart::Withheld);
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

/// After the second proof another provider is seen with its functions in the
/// file of the row, beside the proven one or in its place. The last calls may
/// be its own then, so they are named in a gap.
#[test]
fn the_last_calls_stay_refused_when_the_provider_changed_after_a_second_proof() {
    for beside in [true, false] {
        for known in [false, true] {
            let (mut scene, told) = proven_again();
            let a = scene.a.clone();
            let b = fx::provider(&scene.native.scene._dir, "b.so", "provider-b");
            scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
            scene.providers = Some(if beside { vec![a, b] } else { vec![b] });
            scene.pass(false, None);
            let added = calls_added_at_the_end(&mut scene, After::Ends, known, told);
            assert_eq!(added, (0, 200), "beside {beside}, known {known}");
        }
    }
}

/// Many processes ended, and one step is made after the counting ended. Every
/// last call stands in a row or, when two providers share the file, in a gap.
#[test]
fn the_last_calls_of_many_processes_are_all_told_in_one_step() {
    for (proven_again, shared) in [(false, true), (true, true), (true, false)] {
        let mut scene = LiveOrder::new();
        let pids: Vec<u32> = (7..37).collect();
        for pid in &pids[1..] {
            scene.native.scene.source.spawn(*pid, 500);
            scene.native.answer(*pid, 500, u64::from(*pid) + 34);
        }
        let coordinator = &mut scene.native.scene.coordinator;
        coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
        many_pass(&mut scene, &pids, false, None, 40);
        scene.native.scene.attach_all(70, ScopeCustody::System);
        many_pass(&mut scene, &pids, false, None, 40);
        many_pass(&mut scene, &pids, true, None, 40);
        many_pass(&mut scene, &pids, false, Some(2_100), 40);
        let rows = calls_in_rows(&scene);
        assert_eq!(rows, 2_100 * 30);
        for pid in &pids {
            scene.native.scene.source.kill(*pid);
        }
        let coordinator = &mut scene.native.scene.coordinator;
        for recovery in coordinator.recovery.recoveries.values_mut() {
            if proven_again {
                recovery.script_proven_again();
            }
        }
        if shared {
            let a = scene.a.clone();
            let b = fx::provider(&scene.native.scene._dir, "b.so", "provider-b");
            scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
            scene.providers = Some(vec![a, b]);
            let now = scene.native.stamps.tick();
            let mut catalog = scene.catalog(now, now + 1);
            catalog.processes.clear();
            scene.native.scene.coordinator.apply_catalog(
                catalog,
                &mut crate::discovery::engine::inventory::UnavailableImageGuard,
                &mut scene.native.cookies,
                now + 1_000_000,
                now,
            );
            scene.commit();
        }
        scene.native.scene.coordinator.stop();
        scene.read(Vec::new(), many_counts(&pids, 2_400));
        let coordinator = &mut scene.native.scene.coordinator;
        while coordinator.place_last_counts(&mut scene.native.cookies) {}
        scene.commit();
        let at = scene.native.stamps.tick();
        scene.native.scene.coordinator.end_capture_coverage(at);
        scene.drain();
        let coordinator = &mut scene.native.scene.coordinator;
        coordinator.disclose_settled_aggregates_for_final();
        scene.commit();
        let told = (calls_in_rows(&scene) - rows, calls_named_in_gaps(&scene));
        let right = if shared { (0, 9_000) } else { (9_000, 0) };
        assert_eq!(told, right, "proven again {proven_again}, shared {shared}");
    }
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

/// The first call of a program is read before the record of its start, and the
/// process has another task afterwards. Then no known process has the calls,
/// and the provider says how many a program made that it cannot identify.
fn an_unidentified_program() -> LiveOrder {
    let mut scene = LiveOrder::new();
    let coordinator = &mut scene.native.scene.coordinator;
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    scene.pass(false, None);
    scene.native.scene.attach_all(70, ScopeCustody::System);
    scene.pass(false, None);
    let adapter = &scene.native.scene.coordinator.adapter;
    let seen = adapter.record(adapter.live_id(7).unwrap()).unwrap().first_seen_ns;
    let at = scene.native.stamps.tick();
    let mut row = scene.native.row(41, 1, 7, at, 0);
    row.entry_count = 1;
    scene.read(vec![row], Vec::new());
    scene.commit();
    scene.native.answer(7, 500, 99);
    let at = scene.native.stamps.tick();
    let batch = DiscoveryBatch::scripted(scene.native.domain, vec![exec_of(7, seen + 1)], at);
    scene.native.stage(NativeBatch::Lifecycle(batch));
    scene.drain();
    scene.commit();
    for _ in 0..12 {
        scene.pass(false, None);
    }
    scene
}

/// The calls in rows, in gaps, and of programs that are not identified.
fn told_with_unidentified(scene: &LiveOrder) -> (u64, u64, u64) {
    let registry = scene.native.scene.coordinator.registry();
    let unidentified = registry.unidentified_pids();
    let unidentified = unidentified.iter().map(|pid| pid.calls_at_least).sum();
    (calls_in_rows(scene), calls_named_in_gaps(scene), unidentified)
}

/// The calls read later belong to the number of the unidentified program too.
#[test]
fn later_calls_of_an_unidentified_program_are_told() {
    for ended in [false, true] {
        let mut scene = an_unidentified_program();
        for count in [12, 23, 34, 43] {
            scene.pass(false, Some(count));
        }
        if ended {
            scene.stop_after_exit(44, false);
        } else {
            scene.stop(44);
        }
        assert_eq!(told_with_unidentified(&scene), (0, 0, 44), "ended {ended}");
    }
}

/// The same when its pair was put away, forgotten after its end, or could not
/// be put away for want of room.
#[test]
fn later_calls_of_a_forgotten_unidentified_program_are_told() {
    for (room, forgotten) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut scene = an_unidentified_program();
        scene.pass(false, Some(12));
        let at = scene.native.stamps.tick() + EXEC_STATE_GRACE_NS;
        let coordinator = &mut scene.native.scene.coordinator;
        if !room {
            coordinator.set_pair_prune_cap_for_test(0);
        }
        coordinator.prune_departed_native_state(at);
        assert!(coordinator.pairs.pair_targets.is_empty(), "it is put away");
        if forgotten {
            scene.native.scene.source.kill(7);
            let coordinator = &mut scene.native.scene.coordinator;
            coordinator.prune_departed_native_state(at + PAIR_TOMBSTONE_KEEP_NS + 1);
            assert_eq!(coordinator.dropped_pair_tombstones_for_test(), 0);
        }
        scene.read(Vec::new(), vec![(41, 1, 0, 43)]);
        scene.commit();
        scene.stop_after_exit(44, false);
        assert_eq!(
            told_with_unidentified(&scene),
            (0, 0, 44),
            "room {room}, forgotten {forgotten}"
        );
    }
}

/// The hooks are removed after the counting ended, and the counters are read
/// again meanwhile. Calls that only such a reading has are in no row: of a
/// living process, of one that is gone, and of a pair that is read for the
/// first time. A gap names them once.
#[test]
fn calls_read_after_the_end_are_only_in_a_gap() {
    for gone in [false, true] {
        let mut scene = LiveOrder::new();
        let pids: Vec<u32> = (7..12).collect();
        for pid in &pids[1..] {
            scene.native.scene.source.spawn(*pid, 500);
            scene.native.answer(*pid, 500, u64::from(*pid) + 34);
        }
        let coordinator = &mut scene.native.scene.coordinator;
        coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
        many_pass(&mut scene, &pids, false, None, 40);
        scene.native.scene.attach_all(70, ScopeCustody::System);
        many_pass(&mut scene, &pids, false, None, 40);
        many_pass(&mut scene, &pids, true, None, 40);
        many_pass(&mut scene, &pids, false, Some(2_100), 40);
        assert_eq!(calls_in_rows(&scene), 2_100 * 5);
        if gone {
            for pid in &pids {
                scene.native.scene.source.kill(*pid);
            }
        }
        // Read before the end: these still get into the rows.
        scene.native.scene.coordinator.stop();
        scene.read(Vec::new(), many_counts(&pids, 2_200));
        let coordinator = &mut scene.native.scene.coordinator;
        while coordinator.place_last_counts(&mut scene.native.cookies) {}
        scene.commit();
        let told = calls_in_rows(&scene) + calls_named_in_gaps(&scene);
        let before = calls_in_rows(&scene);
        let at = scene.native.stamps.tick();
        scene.native.scene.coordinator.end_capture_coverage(at);
        for count in [2_250, 2_300] {
            scene.read(Vec::new(), many_counts(&pids, count));
            scene.drain();
            scene.commit();
        }
        let coordinator = &mut scene.native.scene.coordinator;
        coordinator.disclose_settled_aggregates_for_final();
        scene.commit();
        assert_eq!(calls_in_rows(&scene), before, "gone {gone}");
        let gaps = calls_named_in_gaps(&scene);
        assert_eq!(before + gaps, 2_300 * 5, "gone {gone}, told before {told}");
    }
}

/// Calls that the end of the counting finds open, as (rows, gaps) of the
/// caller and of all others.
fn named_at_the_end(scene: &mut LiveOrder, caller: CallerId) -> [u64; 2] {
    let before = named_so_far(scene, caller);
    let coordinator = &mut scene.native.scene.coordinator;
    // Twice, as two ends of a capture may both do it.
    for _ in 0..2 {
        coordinator.disclose_settled_aggregates_for_final();
        coordinator.commit_batch(false).unwrap();
    }
    let after = named_so_far(scene, caller);
    [after[0] - before[0], after[1] - before[1]]
}

fn named_so_far(scene: &LiveOrder, caller: CallerId) -> [u64; 2] {
    use crate::discovery::caller_registry::REFUSED_COUNT_SUBJECTS;
    let registry = scene.native.scene.coordinator.registry();
    let gaps = registry.gaps().iter().zip(registry.gap_repeats());
    let mut named = [0, 0];
    for (gap, repeats) in gaps {
        if REFUSED_COUNT_SUBJECTS.contains(&&*gap.subject) {
            named[usize::from(gap.caller != Some(caller))] += gap.units.unwrap() * repeats;
        }
    }
    named
}

/// A pair has a new caller while the entry of the earlier one is still there:
/// the held count is the new caller's. The open calls of both are named, each
/// once, also when the capture ends twice.
#[test]
fn a_held_count_is_named_for_the_caller_who_has_the_pair() {
    for staged in [2_150, 2_100] {
        let (mut scene, told) = proven_again();
        let (key, recovery) = only_pair(&scene);
        let (old, endpoint, carrier) = (recovery.caller(), recovery.endpoint(), recovery.carrier());
        scene.native.scene.source.spawn(8, 500);
        let coordinator = &mut scene.native.scene.coordinator;
        let adapter = &mut coordinator.adapter;
        let new = adapter.admit(8, ImageAuthority::ScanPinned, 1).unwrap();
        let module = coordinator.registry.module(carrier).unwrap().key.clone();
        coordinator.pairs.pair_targets.insert(
            key,
            PairTarget::Bound {
                caller: new,
                module,
                endpoint,
                base: told,
                staged,
                staged_ns: 1,
                base_since: 1,
            },
        );
        let held = coordinator.pairs.pair_counts.get_mut(&key).unwrap();
        held.script_count(2_150, held.anchor_ns);
        let earlier = coordinator.recovery.recoveries.get_mut(&key).unwrap();
        earlier.script_reads(told, told + 7, told);
        assert_eq!(named_at_the_end(&mut scene, new), [2_150 - staged, 7]);
        assert_ne!(old, new);
    }
}

/// Pairs without an entry of their own: a row that takes no more calls after
/// records were lost, and a count whose provider was not admitted.
#[test]
fn open_calls_of_a_pair_without_an_entry_are_named() {
    for bound in [true, false] {
        let (mut scene, told) = proven_again();
        let (key, recovery) = only_pair(&scene);
        let caller = recovery.caller();
        let coordinator = &mut scene.native.scene.coordinator;
        coordinator.recovery.recoveries.clear();
        coordinator.recovery.recovery_order.clear();
        coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
        let capture = coordinator.coverage.capture_mut().unwrap();
        capture.unproven = Some("records were lost".into());
        if !bound {
            let target = coordinator.pairs.pair_targets.get_mut(&key).unwrap();
            let PairTarget::Bound {
                module, endpoint, ..
            } = target.clone()
            else {
                panic!("a row");
            };
            *target = PairTarget::Pending {
                caller,
                modules: vec![module],
                staged: told + 30,
                staged_ns: 1,
                endpoint,
                base: told,
                base_since: 1,
            };
        }
        let rows = calls_in_rows(&scene);
        let coordinator = &mut scene.native.scene.coordinator;
        let held = coordinator.pairs.pair_counts.get_mut(&key).unwrap();
        held.script_count(told + 30, held.anchor_ns);
        assert_eq!(named_at_the_end(&mut scene, caller), [30, 0], "bound {bound}");
        assert_eq!(calls_in_rows(&scene), rows);
    }
}
