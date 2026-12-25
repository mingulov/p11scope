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

/// The calls of a program that had ended before p11scope could name it: how
/// many the provider has as those of an unidentified program, and how many are
/// in gaps with its pid.
fn calls_of_an_ended_program(read_after_end: bool) -> (u64, u64) {
    let mut orders = Orders::new(Start::Seen, 1);
    let scene = &mut orders.scene;
    let made_ns = scene.native.stamps.tick();
    let end = |scene: &mut LiveOrder| {
        let at = scene.native.stamps.tick();
        scene.native.scene.coordinator.end_capture_coverage(at);
    };
    if read_after_end {
        end(scene);
    }
    let mut row = scene.native.row(990, 1, 99, made_ns, 0);
    row.entry_count = 40;
    scene.read(vec![row], Vec::new());
    if !read_after_end {
        end(scene);
    }
    scene.drain();
    let domain = scene.native.domain;
    scene.native.stage(NativeBatch::Finish { domain });
    scene.commit();
    let coordinator = &mut scene.native.scene.coordinator;
    coordinator.disclose_settled_aggregates_for_final();
    coordinator.commit_batch(false).unwrap();
    let registry = coordinator.registry();
    let gaps = registry.gaps().iter().filter(|gap| gap.pid == Some(99));
    let gaps = gaps.filter(|gap| gap.reason.contains("unattributed calls"));
    (
        registry
            .modules()
            .map(|module| module.unbound_use.as_ref().map_or(0, |used| used.entries))
            .sum(),
        gaps.map(|gap| gap.units.unwrap()).sum(),
    )
}

/// Before the end all its calls are read; after it only the first one is known
/// to be from before. The rest is named, too, though nobody knows the program.
#[test]
fn an_ended_program_without_a_name_has_all_its_calls_told() {
    assert_eq!(calls_of_an_ended_program(false), (40, 0));
    assert_eq!(calls_of_an_ended_program(true), (1, 39));
}

/// The counts are not called complete up to a reading that put calls back for
/// a library file that is being read again.
#[test]
fn a_reading_with_calls_waiting_for_a_file_is_no_complete_one() {
    let mut scene = pid_tail_scene();
    let complete = |scene: &Cnt1Steady| {
        let coverage = &scene.native.scene.coordinator.coverage;
        coverage.capture().unwrap().counters_read_ns
    };
    let mut read = |waiting: bool| {
        let before = complete(&scene);
        let NativeBatch::Witness(mut batch) =
            scene.native.stamps.read(scene.native.domain, Vec::new())
        else {
            unreachable!()
        };
        batch.files.waiting = waiting;
        scene.native.stage(NativeBatch::Witness(batch));
        complete(&scene) > before
    };
    assert!(read(false));
    assert!(!read(true));
    assert!(read(false));
}

/// The gap of a file that was not read in time, or not at all, does not say
/// that it changed.
#[test]
fn a_file_that_was_not_read_is_not_called_changed() {
    use crate::attach::capture::Unread;
    not_called_changed(Unread::InTime, "could not be read again in time");
    not_called_changed(Unread::Failed, "could not be read again");
}

fn not_called_changed(unread: crate::attach::capture::Unread, text: &str) {
    let mut scene = pid_tail_scene();
    let endpoint = scene.native.scene.delta.endpoints[0];
    let NativeBatch::Witness(mut batch) = scene.native.stamps.read(scene.native.domain, Vec::new())
    else {
        unreachable!()
    };
    batch.changed_objects.push(endpoint.object);
    batch.files.unread.push((endpoint.object, unread));
    batch
        .files
        .after_change
        .push(crate::attach::capture::CallsAfterChange {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 41,
                exec_id: 1,
            },
            object: endpoint.object,
            endpoint: endpoint.id,
            host_tgid: 7,
            proven: 1894,
            count: 1950,
            unread: Some(unread),
        });
    scene.native.stage(NativeBatch::Witness(batch));
    let coordinator = &mut scene.native.scene.coordinator;
    let key = PairKey {
        object: endpoint.object.index(),
        ..*coordinator.pairs.pair_targets.keys().next().unwrap()
    };
    let why = coordinator.withheld_why_of(key, DiagnosticReason::IdentityChanged);
    assert_eq!(why, format!("; the library file {text}"));
    coordinator.end_capture_coverage(240);
    coordinator.disclose_settled_aggregates_for_final();
    scene.commit();
    let gaps = scene.native.scene.coordinator.registry().gaps();
    let told = |text: &str| gaps.iter().filter(|gap| gap.reason.contains(text)).count();
    assert_eq!(told(&format!("{text}; up to 56 calls")), 1);
    assert_eq!(told("library file was changed"), 0);
}

/// A pair was dropped and is remembered only by how far its calls were told.
/// Its calls read after the end go on from there, with its process.
#[test]
fn calls_after_the_end_go_on_from_a_pair_dropped_long_ago() {
    let (mut native, _) = NativeScene::new();
    let at = native.stamps.tick();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 990),
        exec: 1,
        object: 0,
    };
    let base = PrunedPairBase {
        base: 9,
        base_since: at,
        pruned_since: at,
        pid: 99,
        owner_start: None,
    };
    let coordinator = &mut native.scene.coordinator;
    coordinator.pruned_pairs.pair_dropped_tombstones.insert(key, base);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    let ended = native.stamps.tick();
    native.scene.coordinator.end_capture_coverage(ended);
    native.counts_read(Vec::new(), vec![(990, 1, 0, 20)]);
    let coordinator = &mut native.scene.coordinator;
    coordinator.name_calls_after_end();
    coordinator.registry.publish();
    let gaps = coordinator.registry.gaps().iter();
    let told: Vec<_> = gaps
        .filter(|gap| gap.reason.contains("unattributed calls"))
        .map(|gap| (gap.pid, gap.units))
        .collect();
    assert_eq!(told, [(Some(99), Some(11))]);
}
