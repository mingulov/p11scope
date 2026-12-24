
/// The kernel's record of a program start comes after the first look at the
/// process, which already saw the new program. The record replaces the row by
/// a second one. Each call is told once, whenever the library and the first
/// call come, on a quiet and on a busy machine, and however it ends: in the
/// second row, in a gap, or as a call of an unidentified program when the
/// record came after the first call. The first row has none of them.
#[test]
fn calls_are_told_once_after_a_late_record_of_the_program_start() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ending {
        Runs,
        AtTheStop,
        Before,
        /// All its calls but the first come at once and it ends.
        AtOnce,
    }
    let mut wrong = Vec::new();
    let mut ran = 0;
    let places = [(false, 0), (false, 1), (false, 2), (true, 0), (true, 1), (true, 2)];
    for (loaded, row_at) in places {
        for (busy, second_process) in [(false, false), (true, false), (false, true), (true, true)] {
            for ending in [
                Ending::Runs,
                Ending::AtTheStop,
                Ending::Before,
                Ending::AtOnce,
            ] {
                let case = format!(
                    "loaded {loaded}, row at {row_at}, busy {busy}, second {second_process}, {ending:?}"
                );
                let mut scene = LiveOrder::new();
                let mut running = vec![7];
                if second_process {
                    scene.native.scene.source.spawn(8, 500);
                    scene.native.answer(8, 500, 42);
                    running.push(8);
                }
                scene
                    .native
                    .scene
                    .coordinator
                    .begin_capture_coverage(CaptureScopeCoverage::System);
                scene.loaded = loaded;
                look(&mut scene, &running, Vec::new(), Vec::new());
                scene.native.scene.attach_all(70, ScopeCustody::System);
                look(&mut scene, &running, Vec::new(), Vec::new());
                let coordinator = &scene.native.scene.coordinator;
                let first = coordinator.adapter.live_id(7).unwrap();
                let seen = coordinator.adapter.record(first).unwrap().first_seen_ns;
                scene.hooks_change = busy.then(|| {
                    let budget = scene.native.scene.coordinator.attach_set.budget();
                    InventoryAttachSet::new(budget).count_revision()
                });
                let row = |scene: &mut LiveOrder| {
                    let at = scene.native.stamps.tick();
                    let mut row = scene.native.row(41, 1, 7, at, 0);
                    row.entry_count = 1;
                    vec![row]
                };
                if row_at == 0 {
                    let rows = row(&mut scene);
                    scene.read(rows, Vec::new());
                    scene.commit();
                }
                let at = scene.native.stamps.tick();
                let records = vec![exec_of(7, seen + 1)];
                let batch = DiscoveryBatch::scripted(scene.native.domain, records, at);
                scene.native.stage(NativeBatch::Lifecycle(batch));
                scene.drain();
                if row_at == 1 {
                    let rows = row(&mut scene);
                    scene.read(rows, Vec::new());
                }
                scene.commit();
                let second = scene.native.scene.coordinator.adapter.live_id(7).unwrap();
                assert_ne!(first, second, "{case}");
                scene.loaded = true;
                look(&mut scene, &running, Vec::new(), Vec::new());
                if row_at == 2 {
                    let rows = row(&mut scene);
                    scene.read(rows, Vec::new());
                    scene.commit();
                }
                for _ in 0..12 {
                    look(&mut scene, &running, Vec::new(), Vec::new());
                }
                let steps: &[u64] = if ending == Ending::AtOnce {
                    &[]
                } else {
                    &[12, 23, 34, 43]
                };
                for count in steps.iter().copied() {
                    look(&mut scene, &running, Vec::new(), vec![(41, 1, 0, count)]);
                }
                if matches!(ending, Ending::Before | Ending::AtOnce) {
                    scene.native.scene.source.kill(7);
                    running.retain(|pid| *pid != 7);
                    look(&mut scene, &running, Vec::new(), vec![(41, 1, 0, 44)]);
                    for _ in 0..4 {
                        look(&mut scene, &running, Vec::new(), Vec::new());
                    }
                }
                if ending == Ending::AtTheStop {
                    scene.stop_after_exit(44, false);
                } else {
                    scene.stop(44);
                }
                let registry = scene.native.scene.coordinator.registry();
                let first_row: u64 = registry
                    .edges_of(first)
                    .map(|edge| edge.entry_count)
                    .sum();
                let unidentified: u64 = registry
                    .unidentified_pids()
                    .iter()
                    .map(|pid| pid.calls_at_least)
                    .sum();
                let (rows, gaps) = (calls_in_rows(&scene), calls_named_in_gaps(&scene));
                let told = (first_row, rows, gaps, unidentified);
                ran += 1;
                let all_unidentified = row_at == 0 && unidentified == 44;
                if first_row != 0
                    || rows + gaps + unidentified != 44
                    || all_unidentified != (row_at == 0)
                {
                    wrong.push(format!("{case}: {told:?}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {ran} (first row, all rows, gaps, unidentified): {wrong:#?}",
        wrong.len()
    );
}
