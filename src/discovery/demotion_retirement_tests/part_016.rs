/// The calls that gaps leave out of the rows.
fn calls_named_in_gaps(scene: &LiveOrder) -> u64 {
    use crate::discovery::caller_registry::REFUSED_COUNT_SUBJECTS;
    let registry = scene.native.scene.coordinator.registry();
    let gaps = registry.gaps().iter().zip(registry.gap_repeats());
    gaps.filter(|(gap, _)| REFUSED_COUNT_SUBJECTS.contains(&&*gap.subject))
        .map(|(gap, repeats)| gap.units.expect("a refused count has its number") * repeats)
        .sum()
}

fn end_the_counting(scene: &mut LiveOrder, counts: Vec<(u64, u64, usize, u64)>) {
    let at = scene.native.stamps.tick();
    scene.native.scene.coordinator.end_capture_coverage(at);
    for _ in 0..200 {
        scene.drain();
    }
    scene.read(Vec::new(), counts);
    let domain = scene.native.domain;
    scene.native.stage(NativeBatch::Finish { domain });
    scene.commit();
}

/// All processes, with one row each, as one look at them shows them.
fn many_catalog(
    scene: &LiveOrder,
    pids: &[u32],
    started: u64,
    finished: u64,
) -> crate::inspect_system::Catalog {
    use crate::discovery::caller_registry::ProcessSource;
    let mut catalog = scene.catalog(started, finished);
    for pid in &pids[1..] {
        let generation = crate::inspect_system::MemberGeneration {
            start_time: scene.native.scene.source.start_time(*pid),
            exe: scene.native.scene.source.exe_identity(*pid),
        };
        let extra = capture_catalog(&scene.pins, &[&scene.a], *pid, Some(generation.clone()));
        for mut process in extra.processes {
            process.complete_scan = Some(crate::inspect_system::CompleteMemberScan::scripted(
                generation.clone(),
                started,
                finished,
            ));
            catalog.processes.push(process);
        }
        for (object, more) in catalog.objects.iter_mut().zip(extra.objects) {
            object.observations.extend(more.observations);
        }
    }
    catalog.enumerated = pids.len();
    catalog.selected = pids.len();
    catalog.scanned = pids.len();
    catalog
}

fn many_pass(scene: &mut LiveOrder, pids: &[u32], row: bool, count: Option<u64>, drains: usize) {
    let now = scene.native.stamps.tick();
    let started = scene.native.stamps.tick();
    let finished = scene.native.stamps.tick();
    let held = scene.native.stamps.drain(scene.native.domain);
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    let catalog = many_catalog(scene, pids, started, finished);
    scene.native.scene.coordinator.apply_catalog(
        catalog,
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        now + 1_000_000,
        now,
    );
    scene.native.stage(held);
    scene.drain();
    let mut rows = Vec::new();
    if row {
        for pid in pids {
            let at = scene.native.stamps.tick();
            let mut row = scene.native.row(u64::from(*pid) + 34, 1, *pid, at, 0);
            row.entry_count = 2_000;
            rows.push(row);
        }
    }
    let counts = count.map_or_else(Vec::new, |count| many_counts(pids, count));
    scene.read(rows, counts);
    scene.commit();
    for _ in 0..drains {
        scene.drain();
    }
}

fn many_counts(pids: &[u32], count: u64) -> Vec<(u64, u64, usize, u64)> {
    pids.iter()
        .map(|pid| (u64::from(*pid) + 34, 1, 0, count))
        .collect()
}

/// Processes with calls that only the last reading brings, ended just before the
/// stop or still running.
#[derive(Clone, Copy, Debug)]
struct Many {
    processes: u32,
    ended: usize,
    /// How many of them, from the last, made calls after the reading before.
    calling: usize,
    /// Service steps between the last pass and the stop.
    drains: usize,
    /// The time is over after so many steps.
    cut_after: Option<usize>,
}

impl Many {
    const fn new(processes: u32, ended: usize) -> Self {
        Self {
            processes,
            ended,
            calling: processes as usize,
            drains: 40,
            cut_after: None,
        }
    }
}

/// Every row gets the last calls. When the time for it is over first, the rows
/// that were not reached have a gap with the number.
#[test]
fn the_last_calls_of_many_processes_are_all_counted() {
    for case in [
        Many::new(1, 1),
        Many::new(2, 2),
        Many::new(5, 5),
        Many::new(30, 30),
        Many::new(30, 1),
        Many::new(30, 0),
        Many {
            cut_after: Some(1),
            ..Many::new(30, 30)
        },
        Many {
            cut_after: Some(7),
            ..Many::new(30, 30)
        },
        // The ownership index is behind at the stop.
        Many {
            drains: 0,
            ..Many::new(100, 0)
        },
        Many {
            drains: 0,
            ..Many::new(100, 50)
        },
        Many::new(300, 0),
        Many {
            drains: 0,
            ..Many::new(300, 0)
        },
        // Far fewer pairs with new calls than the index has to look at.
        Many {
            drains: 0,
            calling: 1,
            ..Many::new(300, 0)
        },
    ] {
        let mut scene = LiveOrder::new();
        let pids: Vec<u32> = (7..7 + case.processes).collect();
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
        for (count, drains) in [(2_100, 40), (2_200, 40), (2_300, case.drains)] {
            many_pass(&mut scene, &pids, false, Some(count), drains);
        }
        let callers: Vec<_> = pids
            .iter()
            .map(|pid| {
                scene
                    .native
                    .scene
                    .coordinator
                    .adapter
                    .live_id(*pid)
                    .unwrap()
            })
            .collect();
        for pid in &pids[pids.len() - case.ended..] {
            scene.native.scene.source.kill(*pid);
        }
        let last = many_counts(&pids[pids.len() - case.calling..], 2_400);
        scene.native.scene.coordinator.stop();
        scene.read(Vec::new(), last.clone());
        let mut left = case.cut_after.unwrap_or(usize::MAX);
        while left > 0
            && scene
                .native
                .scene
                .coordinator
                .place_last_counts(&mut scene.native.cookies)
        {
            left -= 1;
        }
        end_the_counting(&mut scene, last);
        let registry = scene.native.scene.coordinator.registry();
        let counts: Vec<u64> = callers
            .iter()
            .map(|caller| {
                registry
                    .edges_of(*caller)
                    .map(|edge| edge.entry_count)
                    .sum()
            })
            .collect();
        let kernel = 2_300 * pids.len() as u64 + 100 * case.calling as u64;
        let rows: u64 = counts.iter().sum();
        if case.cut_after.is_none() {
            assert_eq!(rows, kernel, "{case:?}: {counts:?}");
        } else {
            assert!(rows < kernel, "{case:?}: {counts:?}");
        }
        assert_eq!(rows + calls_named_in_gaps(&scene), kernel, "{case:?}");
    }
}

/// The counters report a count only when it has grown, so a last count that was
/// read before the end of the process is known never comes again.
#[test]
fn the_last_calls_are_counted_also_when_read_before_the_end_was_known() {
    use crate::discovery::caller_registry::ProcessSource;
    let mut wrong = Vec::new();
    for after in [After::Ends, After::RunsAnotherProgram] {
        for confirmed in [true, false] {
            for read_when in ["alive", "ended, not known", "known"] {
                for stopped_first in [false, true] {
                    let mut scene = LiveOrder::new();
                    scene
                        .native
                        .scene
                        .coordinator
                        .begin_capture_coverage(CaptureScopeCoverage::System);
                    scene.loaded = confirmed;
                    scene.pass(false, None);
                    scene.native.scene.attach_all(70, ScopeCustody::System);
                    scene.loaded = true;
                    scene.pass(false, None);
                    scene.hooks_change = (!confirmed).then(|| {
                        let budget = scene.native.scene.coordinator.attach_set.budget();
                        InventoryAttachSet::new(budget).count_revision()
                    });
                    scene.pass(true, None);
                    scene.pass(false, None);
                    let old = scene.caller.unwrap();
                    if read_when == "alive" {
                        scene.read(Vec::new(), vec![(41, 1, 0, 2_100)]);
                        scene.commit();
                    }
                    if after == After::Ends {
                        scene.native.scene.source.kill(7);
                    } else {
                        scene.native.scene.source.exec(7, 500, "/bin/new-image");
                        let at = scene.native.stamps.tick();
                        let batch = DiscoveryBatch::scripted(
                            scene.native.domain,
                            vec![exec_of(7, at)],
                            scene.native.stamps.tick(),
                        );
                        scene.native.stage(NativeBatch::Lifecycle(batch));
                        scene.generation.exe = scene.native.scene.source.exe_identity(7);
                    }
                    if read_when == "ended, not known" {
                        scene.read(Vec::new(), vec![(41, 1, 0, 2_100)]);
                        scene.commit();
                    }
                    if !stopped_first {
                        if after == After::Ends {
                            scene.change_hooks();
                            scene.native.scene.coordinator.observe_empty_pass(
                                &mut crate::discovery::engine::inventory::UnavailableImageGuard,
                                &mut scene.native.cookies,
                                "cannot inventory pid 7: the process could not be read",
                                2_000_000,
                            );
                        } else {
                            scene.pass(false, None);
                        }
                    }
                    if read_when == "known" {
                        scene.read(Vec::new(), vec![(41, 1, 0, 2_100)]);
                    }
                    for _ in 0..20 {
                        scene.drain();
                    }
                    scene.native.scene.coordinator.stop();
                    for _ in 0..20 {
                        scene.drain();
                    }
                    while scene
                        .native
                        .scene
                        .coordinator
                        .place_last_counts(&mut scene.native.cookies)
                    {}
                    end_the_counting(&mut scene, Vec::new());
                    let registry = scene.native.scene.coordinator.registry();
                    let count: u64 = registry.edges_of(old).map(|edge| edge.entry_count).sum();
                    let case = format!(
                        "{after:?}, confirmed {confirmed}, read {read_when}, end known before the stop {}",
                        !stopped_first
                    );
                    if (count, calls_named_in_gaps(&scene)) != (2_100, 0) {
                        wrong.push(format!("{case}: {count}, {:?}", registry.gaps()));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

impl LiveOrder {
    /// One pass that leaves the process unread: its maps are the prior
    /// pass's.
    fn unread_pass(&mut self) {
        let now = self.native.stamps.tick();
        let started = self.native.stamps.tick();
        let finished = self.native.stamps.tick();
        let held = self.native.stamps.drain(self.native.domain);
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        let mut catalog = self.catalog(started, finished);
        catalog.processes[0].status =
            crate::inspect_system::MemberStatus::NotSelected { loss: None };
        catalog.processes[0].complete_scan = None;
        catalog.unchanged.insert(7);
        self.native.scene.coordinator.apply_catalog(
            catalog,
            &mut crate::discovery::engine::inventory::UnavailableImageGuard,
            &mut self.native.cookies,
            now + 1_000_000,
            now,
        );
        self.change_hooks();
        self.native.stage(held);
        self.drain();
        self.commit();
    }
}

/// A process scanned without a provider, left unread for three passes and
/// then seen with one: every call it makes is in its row.
#[test]
fn the_calls_of_a_provider_loaded_after_unread_passes_are_all_counted() {
    let mut scene = LiveOrder::new();
    scene.loaded = false;
    scene.pass(false, None);
    for _ in 0..3 {
        scene.unread_pass();
    }
    scene.loaded = true;
    scene.pass(false, None);
    scene.pass(true, None);
    for count in [427_579, 608_121, 815_289] {
        scene.pass(false, Some(count));
    }
    scene.stop(1_027_812);
    assert_eq!(
        scene.observed.last(),
        Some(&(1_027_812, Vec::new())),
        "the row has every call: {:?}",
        scene.observed
    );
    assert_eq!(calls_named_in_gaps(&scene), 0);
}

/// A pass that leaves a caller unread because its maps are unchanged is not a
/// missed one: the last scan's sole owner stands, and the next scan revokes
/// nothing. A pass that says nothing about the caller still does.
#[test]
fn demotion_retirement_unread_passes_keep_current_ownership() {
    use super::count_eligibility::{CountOwnership, CurrentCandidates, RecoveryWorkBudget};
    let scene = Scene::shared();
    let coordinator = &scene.native.scene.coordinator;
    let object = coordinator
        .attach_set
        .endpoints()
        .next()
        .unwrap()
        .object
        .index();
    let b = coordinator
        .registry
        .modules()
        .find(|module| module.paths.iter().any(|path| path.ends_with("b.so")))
        .unwrap()
        .key
        .clone();
    for unread in [true, false] {
        let mut ownership = CountOwnership::new(coordinator.registry.limits());
        ownership.register_pair(scene.caller, object, 0);
        ownership.invalidate_memberships(coordinator.attach_set.count_revision());
        let sole = |ownership: &mut CountOwnership, scanned: Option<u64>| {
            if let Some(at) = scanned {
                ownership.queue_observation(
                    scene.caller,
                    vec![b.clone()],
                    Some(crate::inspect_system::CompleteMemberScan::scripted(
                        scene.generation.clone(),
                        at,
                        at + 1,
                    )),
                );
            }
            for _ in 0..20 {
                ownership.advance(
                    &coordinator.attach_set,
                    &coordinator.registry,
                    &mut RecoveryWorkBudget::new(),
                );
            }
            matches!(
                ownership.candidates(scene.caller, object),
                CurrentCandidates::Sole { .. }
            )
        };
        ownership.begin_catalog_pass();
        assert!(sole(&mut ownership, Some(300)), "the scan shows one owner");
        for _ in 0..3 {
            ownership.begin_catalog_pass();
            if unread {
                ownership.note_unread(scene.caller);
            }
            assert_eq!(sole(&mut ownership, None), unread);
        }
        ownership.begin_catalog_pass();
        assert!(sole(&mut ownership, Some(400)), "the next scan");
    }
}
