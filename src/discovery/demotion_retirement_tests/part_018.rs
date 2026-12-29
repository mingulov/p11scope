/// How the rows of the processes came about before the first step.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Start {
    /// The first look saw the library.
    Seen,
    /// It was loaded and called while the first look, which does not show it,
    /// went on, and no look is worked off to the end since then, as on a busy
    /// machine.
    Late,
    /// The same, and the rows were proven a second time.
    ProvenAgain,
}

/// Several processes with a row each, and the calls the kernel counted.
struct Orders {
    scene: LiveOrder,
    /// Per process: its pid, its caller, its calls, whether it runs, and
    /// whether a reading came after its end.
    processes: Vec<(u32, CallerId, u64, bool, bool)>,
}

impl Orders {
    /// `count` processes, from pid 7 on.
    fn new(start: Start, count: u32) -> Self {
        let pids: Vec<u32> = (7..7 + count).collect();
        let mut scene = LiveOrder::with_functions(1);
        for pid in &pids[1..] {
            scene.native.scene.source.spawn(*pid, 500);
            scene.native.answer(*pid, 500, u64::from(*pid) + 34);
        }
        let coordinator = &mut scene.native.scene.coordinator;
        coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
        scene.loaded = start == Start::Seen;
        let early: Vec<u64> = pids.iter().map(|_| scene.native.stamps.tick()).collect();
        look(&mut scene, &pids, Vec::new(), Vec::new());
        scene.native.scene.attach_all(70, ScopeCustody::System);
        scene.loaded = true;
        look(&mut scene, &pids, Vec::new(), Vec::new());
        if start != Start::Seen {
            let budget = scene.native.scene.coordinator.attach_set.budget();
            scene.hooks_change = Some(InventoryAttachSet::new(budget).count_revision());
        }
        let mut rows = Vec::new();
        for (pid, early) in pids.iter().copied().zip(early) {
            let at = match start {
                Start::Seen => scene.native.stamps.tick(),
                Start::Late | Start::ProvenAgain => early,
            };
            let mut row = scene.native.row(u64::from(pid) + 34, 1, pid, at, 0);
            row.entry_count = 2_000;
            rows.push(row);
        }
        look(&mut scene, &pids, rows, Vec::new());
        let adapter = &scene.native.scene.coordinator.adapter;
        let processes = pids
            .iter()
            .copied()
            .map(|pid| (pid, adapter.live_id(pid).unwrap(), 2_000, true, false))
            .collect();
        // A second proof is only for a file whose owner can change.
        if start == Start::ProvenAgain {
            let coordinator = &mut scene.native.scene.coordinator;
            coordinator.attach_set.forget_owners_for_test();
        }
        let mut orders = Self { scene, processes };
        if start == Start::ProvenAgain {
            orders.prove_again();
        }
        orders
    }

    /// Calls and looks until every row has the marks of a second proof.
    fn prove_again(&mut self) {
        for look in 1..=20 {
            if look == 3 {
                self.scene.hooks_change = None;
            }
            self.step('C');
            let recoveries = &self.scene.native.scene.coordinator.recovery.recoveries;
            let proven = |recovery: &PairRecovery| {
                recovery.blocked()
                    && recovery.recovered()
                    && recovery
                        .fence()
                        .is_some_and(|fence| fence.count < recovery.watermark())
            };
            if recoveries.len() == self.processes.len() && recoveries.values().all(proven) {
                return;
            }
        }
        panic!("no second proof");
    }

    /// The calls since the last reading. A process that ended made its last
    /// ones before that, so only one more reading brings some.
    fn new_calls(&mut self) -> Vec<(u64, u64, usize, u64)> {
        let mut counts = Vec::new();
        for (pid, _, calls, runs, read_after_end) in &mut self.processes {
            if !*runs && std::mem::replace(read_after_end, true) {
                continue;
            }
            *calls += 100 + u64::from(*pid);
            counts.push((u64::from(*pid) + 34, 1, 0, *calls));
        }
        counts
    }

    fn running(&self) -> Vec<u32> {
        let running = self.processes.iter().filter(|process| process.3);
        running.map(|process| process.0).collect()
    }

    fn step(&mut self, step: char) {
        match step {
            'P' | 'C' => {
                let counts = if step == 'C' {
                    self.new_calls()
                } else {
                    Vec::new()
                };
                let running = self.running();
                look(&mut self.scene, &running, Vec::new(), counts);
            }
            'c' => {
                let counts = self.new_calls();
                self.scene.read(Vec::new(), counts);
                self.scene.commit();
            }
            'B' | 'O' => {
                let a = self.scene.a.clone();
                let b = fx::provider(&self.scene.native.scene._dir, "b.so", "provider-b");
                self.scene.pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
                self.scene.providers = Some(if step == 'B' { vec![a, b] } else { vec![b] });
                self.step('P');
            }
            'E' | 'e' => {
                let from = if step == 'E' { 0 } else { self.processes.len() - 1 };
                for process in &mut self.processes[from..] {
                    if std::mem::take(&mut process.3) {
                        self.scene.native.scene.source.kill(process.0);
                    }
                }
            }
            'S' => self.scene.native.scene.coordinator.stop(),
            _ => unreachable!("{step}"),
        }
    }

    /// The end of the counting, with `after` steps after it. Gives for every
    /// process its calls in rows, in gaps, and the kernel's count.
    fn end(mut self, after: u32) -> Vec<(u64, u64, u64)> {
        let native = &mut self.scene.native;
        while native
            .scene
            .coordinator
            .place_last_counts(&mut native.cookies)
        {}
        let at = self.scene.native.stamps.tick();
        self.scene.native.scene.coordinator.end_capture_coverage(at);
        for _ in 0..after {
            self.scene.drain();
        }
        let domain = self.scene.native.domain;
        self.scene.native.stage(NativeBatch::Finish { domain });
        self.scene.commit();
        let coordinator = &mut self.scene.native.scene.coordinator;
        coordinator.disclose_settled_aggregates_for_final();
        coordinator.commit_batch(false).unwrap();
        let registry = coordinator.registry();
        let told = |pid: u32, caller: CallerId| -> (u64, u64) {
            let gaps = registry.gaps().iter().zip(registry.gap_repeats());
            let gaps = gaps.filter(|(gap, _)| {
                (gap.caller == Some(caller) || gap.caller.is_none() && gap.pid == Some(pid))
                    && crate::discovery::caller_registry::REFUSED_COUNT_SUBJECTS
                        .contains(&&*gap.subject)
            });
            (
                registry
                    .edges_of(caller)
                    .map(|edge| edge.entry_count)
                    .sum(),
                gaps.map(|(gap, repeats)| gap.units.unwrap() * repeats)
                    .sum(),
            )
        };
        self.processes
            .iter()
            .map(|(pid, caller, calls, ..)| {
                let (rows, gaps) = told(*pid, *caller);
                (rows, gaps, *calls)
            })
            .collect()
    }
}

/// One look at the running processes, with what a reading brings after it.
fn look(
    scene: &mut LiveOrder,
    running: &[u32],
    rows: Vec<WitnessRow>,
    counts: Vec<(u64, u64, usize, u64)>,
) {
    use crate::discovery::caller_registry::ProcessSource;
    let now = scene.native.stamps.tick();
    let started = scene.native.stamps.tick();
    let finished = scene.native.stamps.tick();
    let held = scene.native.stamps.drain(scene.native.domain);
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    let mut catalog = scene.catalog(started, finished);
    let paths: Vec<&std::path::Path> = match &scene.providers {
        _ if !scene.loaded => Vec::new(),
        Some(providers) => providers.iter().map(|path| path.as_path()).collect(),
        None => vec![&scene.a],
    };
    for pid in running.iter().filter(|pid| **pid != 7) {
        let generation = crate::inspect_system::MemberGeneration {
            start_time: scene.native.scene.source.start_time(*pid),
            exe: scene.native.scene.source.exe_identity(*pid),
        };
        let extra = capture_catalog(&scene.pins, &paths, *pid, Some(generation.clone()));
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
    if running.is_empty() {
        catalog.processes.clear();
    }
    catalog.enumerated = running.len();
    catalog.selected = running.len();
    catalog.scanned = running.len();
    scene.native.scene.coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        now + 1_000_000,
        now,
    );
    scene.change_hooks();
    scene.native.stage(held);
    scene.drain();
    scene.read(rows, counts);
    scene.commit();
    for _ in 0..8 {
        scene.drain();
    }
}

/// Whether the steps can follow each other: each end, the stop and a change of
/// the providers come once, and after the stop there are no looks.
fn possible_end(word: &[char]) -> bool {
    let count = |steps: &[char]| word.iter().filter(|step| steps.contains(step)).count();
    let first = |step: char| word.iter().position(|other| *other == step);
    count(&['S']) == 1
        && count(&['B', 'O']) <= 1
        && count(&['E']) <= 1
        && count(&['e']) <= 1
        && !matches!((first('E'), first('e')), (Some(all), Some(one)) if all < one)
        && count(&['C', 'c']) > 0
        && word[first('S').unwrap()..]
            .iter()
            .all(|step| !['P', 'C', 'B', 'O'].contains(step))
}

/// Every order of up to `longest` steps around the end of processes and of the
/// counting: each process has all its calls in its row and in gaps, not one
/// more and not one less.
fn every_short_end(start: Start, longest: u32) {
    // C: a look and a reading with new calls. c: only the reading. P: only the
    // look. B: a look that sees a second provider in the same file, beside the
    // first one. O: in its place. E: all processes end. e: only the last one.
    // S: the stop.
    let steps = ['C', 'c', 'P', 'B', 'O', 'E', 'e', 'S'];
    let (mut ran, mut wrong) = (0, Vec::new());
    for length in 2..=longest {
        for code in 0..steps.len().pow(length) {
            let word: Vec<char> = (0..length)
                .map(|at| steps[code / steps.len().pow(at) % steps.len()])
                .collect();
            if !possible_end(&word) {
                continue;
            }
            let mut orders = Orders::new(start, 3);
            for step in &word {
                orders.step(*step);
            }
            ran += 1;
            let told = orders.end(1);
            if told.iter().any(|(rows, gaps, kernel)| rows + gaps != *kernel) {
                wrong.push(format!("{}: {told:?}", word.iter().collect::<String>()));
            }
        }
    }
    let first: Vec<_> = wrong.iter().take(60).collect();
    assert!(
        wrong.is_empty(),
        "{} of {ran} orders are wrong (in the row, in gaps, the kernel's count): {first:#?}",
        wrong.len()
    );
    assert_eq!(ran, 338, "the orders that are possible");
}

#[test]
fn every_short_end_tells_each_call_once() {
    every_short_end(Start::Seen, 4);
}

#[test]
fn every_short_end_after_a_late_look_tells_each_call_once() {
    every_short_end(Start::Late, 4);
}

#[test]
fn every_short_end_after_a_second_proof_tells_each_call_once() {
    every_short_end(Start::ProvenAgain, 4);
}

/// The same with many processes, so that one or two rows per step are not
/// enough: only a few orders, but with up to three steps after the end.
#[test]
fn a_short_end_with_many_processes_tells_each_call_once() {
    let mut wrong = Vec::new();
    for start in [Start::Seen, Start::Late] {
        for word in ["CSc", "PSc", "cCS", "CSE", "CEcS", "BCES"] {
            assert!(possible_end(&word.chars().collect::<Vec<_>>()), "{word}");
            for after in 1..=3 {
                let mut orders = Orders::new(start, 40);
                for step in word.chars() {
                    orders.step(step);
                }
                let told = orders.end(after);
                let (mut lost, mut twice) = (0, 0);
                for (rows, gaps, kernel) in &told {
                    lost += u32::from(rows + gaps < *kernel);
                    twice += u32::from(rows + gaps > *kernel);
                }
                if lost + twice > 0 {
                    wrong.push(format!(
                        "{start:?} {word}, {after} steps after the end: of {} processes \
                         {lost} with calls missing, {twice} with calls told twice",
                        told.len()
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
