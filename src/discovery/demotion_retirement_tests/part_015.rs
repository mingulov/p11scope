
/// What happened to the process before the last reading of a capture.
#[derive(Clone, Copy, PartialEq)]
enum LastRecords {
    Ended,
    /// It ran another program first.
    Exec,
    /// Records of the kernel were lost after its row was tied to it.
    Lost,
}

fn exec_of(pid: u32, at_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
    // SAFETY: a record of integer fields only.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = at_ns;
    record.binding_id = if pid == 7 { 41 } else { 42 };
    record
}

/// A process that ended shortly before the end of the requested time: the
/// coordinator has stopped, no pass has yet called the process ended, and the
/// last reading still brings its calls.
fn ended_before_the_last_reading(
    mut scene: Cnt1Steady,
    custody: ScopeCustody,
    records: LastRecords,
) -> Cnt1Steady {
    let exec_at = scene.native.stamps.tick();
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.stop();
    let execs = match records {
        LastRecords::Exec => vec![exec_of(7, exec_at)],
        _ => Vec::new(),
    };
    let mut batch =
        DiscoveryBatch::scripted(scene.native.domain, execs, scene.native.stamps.tick());
    if records == LastRecords::Lost {
        batch.failure = Some("a record was lost".into());
    }
    scene.native.stage(NativeBatch::Lifecycle(batch));
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    pid_tail_read(&mut scene, 2002, custody);
    let at = scene.native.stamps.tick();
    scene.native.scene.coordinator.end_capture_coverage(at);
    scene.drain();
    scene.commit();
    scene
}

fn assert_the_last_calls_are_counted(scene: &Cnt1Steady) {
    let gaps = scene.owner_unproven_gaps();
    assert_eq!(scene.edge_count(), 2002, "gaps: {gaps:?}");
    assert!(gaps.is_empty(), "{gaps:?}");
}

#[test]
fn the_last_calls_of_a_process_that_ended_just_before_the_end_are_counted() {
    for records in [LastRecords::Ended, LastRecords::Exec, LastRecords::Lost] {
        assert_the_last_calls_are_counted(&ended_before_the_last_reading(
            capture_tail_scene(CaptureScopeCoverage::System),
            ScopeCustody::System,
            records,
        ));
    }
}

#[test]
fn the_last_calls_of_the_one_watched_process_are_counted_when_it_ended_just_before_the_end() {
    let scene = pid_tail_scene();
    let custody = original_exit_custody(&scene);
    assert_the_last_calls_are_counted(&ended_before_the_last_reading(
        scene,
        custody,
        LastRecords::Ended,
    ));
}

/// The record that was lost.
#[derive(Clone, Copy, Debug)]
enum LostRecord {
    Exec,
    Fork,
    /// An exit; a new process then got the number.
    ExitAndReuse,
}

/// The key of a count is made in the hook, from the process's own ticket and
/// exec number, so no lost record can move a call to another program: the
/// steady caller gets its last calls, and the calls of the program nobody
/// announced are named by their number and not placed in its row.
#[test]
fn a_lost_record_gives_no_program_the_calls_of_another() {
    for lost in [LostRecord::Exec, LostRecord::Fork, LostRecord::ExitAndReuse] {
        let mut scene = capture_tail_scene(CaptureScopeCoverage::System);
        let source = &scene.native.scene.source;
        let (ticket, exec, pid) = match lost {
            LostRecord::Exec => {
                source.exec(7, 500, "/bin/new-image");
                (41, 2, 7)
            }
            LostRecord::Fork => {
                source.spawn(8, 600);
                source.kill(7);
                (42, 1, 8)
            }
            LostRecord::ExitAndReuse => {
                source.kill(7);
                source.spawn(7, 900);
                (42, 1, 7)
            }
        };
        let at = scene.native.stamps.tick();
        let mut unannounced = scene.native.row(ticket, exec, pid, at, 0);
        unannounced.entry_count = 50;
        scene.native.scene.coordinator.stop();
        let mut batch = DiscoveryBatch::scripted(
            scene.native.domain,
            Vec::new(),
            scene.native.stamps.tick(),
        );
        batch.failure = Some("a record was lost".into());
        scene.native.stage(NativeBatch::Lifecycle(batch));
        QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
        tail_read(&mut scene, vec![unannounced], 2002, ScopeCustody::System);
        let at = scene.native.stamps.tick();
        scene.native.scene.coordinator.end_capture_coverage(at);
        scene.drain();
        pid_tail_read(&mut scene, 2002, ScopeCustody::System);
        let domain = scene.native.domain;
        scene.native.stage(NativeBatch::Finish { domain });
        scene.commit();
        let registry = scene.native.scene.coordinator.registry();
        assert_eq!(scene.edge_count(), 2002, "{lost:?}: {:?}", registry.gaps());
        let in_rows: u64 = registry.edges().map(|edge| edge.entry_count).sum();
        let named: u64 = registry
            .modules()
            .filter_map(|module| module.unbound_use.as_ref())
            .map(|unbound| unbound.entries)
            .sum();
        assert_eq!((in_rows, named), (2002, 50), "{lost:?}: {:?}", registry.gaps());
        assert!(scene.owner_unproven_gaps().is_empty(), "{lost:?}");
    }
}

/// Once the watch of the one process is lost, calls read later are named, not
/// placed. Also gives an instant after the last added reading.
fn withheld_at_the_last_reading() -> (Cnt1Steady, u64) {
    let scene = pid_tail_scene();
    let added_before = scene.native.stamps.tick();
    let lost = ScopeCustody::PidLost {
        at_ns: 230,
        reason: "owned pidfd poll failed".into(),
    };
    (
        ended_before_the_last_reading(scene, lost, LastRecords::Ended),
        added_before,
    )
}

#[test]
fn the_last_calls_are_withheld_with_their_number_and_reason_when_the_watch_is_unproven() {
    let (scene, _) = withheld_at_the_last_reading();
    assert_eq!(scene.edge_count(), 1894);
    let gaps = scene.owner_unproven_gaps();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(
        gaps[0].contains("(1894, 2002] (108 unattributed calls)")
            && gaps[0].contains("the watch was not proven"),
        "{gaps:?}"
    );
}

/// A process runs another program after a counted reading, and the next
/// reading brings calls of both: each is counted for its own program.
#[test]
fn calls_on_both_sides_of_an_exec_are_counted_each_for_its_own_program() {
    use crate::discovery::caller_registry::ProcessSource;
    for before_the_stop in [false, true] {
        let mut scene = LiveOrder::new();
        scene.pass(false, None);
        scene.pass(true, None);
        scene.pass(false, Some(2_100));
        let old = scene.caller.unwrap();
        scene.native.scene.source.exec(7, 500, "/bin/new-image");
        let exec_at = scene.native.stamps.tick();
        let batch = DiscoveryBatch::scripted(
            scene.native.domain,
            vec![exec_of(7, exec_at)],
            scene.native.stamps.tick(),
        );
        scene.native.stage(NativeBatch::Lifecycle(batch));
        scene.generation.exe = scene.native.scene.source.exe_identity(7);
        scene.pass(false, None);
        let new = scene.caller.unwrap();
        assert_ne!(old, new);
        if before_the_stop {
            scene.native.scene.coordinator.stop();
        }
        let at = scene.native.stamps.tick();
        let mut row = scene.native.row(41, 2, 7, at, 0);
        row.entry_count = 50;
        scene.read(vec![row], vec![(41, 1, 0, 2_150)]);
        if before_the_stop {
            let at = scene.native.stamps.tick();
            scene.native.scene.coordinator.end_capture_coverage(at);
            scene.drain();
            scene.read(Vec::new(), Vec::new());
            let domain = scene.native.domain;
            scene.native.stage(NativeBatch::Finish { domain });
        }
        scene.commit();
        if !before_the_stop {
            scene.pass(false, None);
        }
        let count = |caller| {
            let registry = scene.native.scene.coordinator.registry();
            registry
                .edges_of(caller)
                .map(|edge| edge.entry_count)
                .sum::<u64>()
        };
        assert_eq!(
            (count(old), count(new)),
            (2_150, 50),
            "stop first: {before_the_stop}, {:?}",
            scene.native.scene.coordinator.registry().gaps()
        );
    }
}

/// The report gives one instant up to which it counted: the start of the last
/// complete reading of the counters, which the rows give too. The end of the
/// report, after the probes are removed, is later.
#[test]
fn the_report_says_up_to_when_it_counted() {
    let mut scene = capture_tail_scene(CaptureScopeCoverage::System);
    let report = |scene: &Cnt1Steady, ended_ns: u64| {
        let coordinator = &scene.native.scene.coordinator;
        (
            crate::inventory::render_json(coordinator, "system", 0, ended_ns, 1),
            crate::inventory::render_text(coordinator, "system", 0, ended_ns, 1),
        )
    };
    let before = scene.native.stamps.tick();
    pid_tail_read(&mut scene, 2002, ScopeCustody::System);
    let (running, _) = report(&scene, before);
    assert!(running["observation"].get("counted_until_ns").is_none());

    let at = scene.native.stamps.tick();
    scene.native.scene.coordinator.end_capture_coverage(at);
    scene.drain();
    scene.commit();
    // The counters are read again while the probes are removed.
    pid_tail_read(&mut scene, 2002, ScopeCustody::System);

    let (document, text) = report(&scene, at + 7_000_000_000);
    let counted = document["observation"]["counted_until_ns"]
        .as_u64()
        .expect("counted_until_ns");
    assert!(before < counted && counted < at, "{before} {counted} {at}");
    let coordinator = &scene.native.scene.coordinator;
    let edge = coordinator
        .registry()
        .edges_of(scene.caller)
        .next()
        .unwrap();
    assert_eq!(
        coordinator.registry().counted_until_ns(edge),
        Some(counted)
    );
    let coverage = |text: &str| {
        text.lines()
            .find(|line| line.starts_with("coverage: "))
            .expect("coverage line")
            .to_string()
    };
    let note = "; counted up to 0.0 s into the run";
    assert!(coverage(&text).ends_with(note), "{text}");
    // The text view says it only when the report ends a second or more after
    // the counting, and always with `-v`.
    for (after, verbosity, said) in [
        (900_000_000, crate::cli::TextVerbosity::Concise, false),
        (1_000_000_000, crate::cli::TextVerbosity::Concise, true),
        (900_000_000, crate::cli::TextVerbosity::Verbose, true),
    ] {
        let line = coverage(&crate::inventory::render_text_with_verbosity(
            coordinator,
            "system",
            0,
            counted + after,
            1,
            verbosity,
        ));
        assert_eq!(line.ends_with(note), said, "{after}: {line}");
        assert_eq!(line.contains("counted up to"), said, "{after}: {line}");
    }
}

/// Every counted row says through when its count is complete: the start of the
/// last reading for a row whose calls were all added, also for one that was
/// quiet, and the last added reading for one with calls that were withheld.
#[test]
fn a_counted_row_says_through_when_its_calls_were_counted() {
    let until = |scene: &Cnt1Steady| {
        let coordinator = &scene.native.scene.coordinator;
        let ended = coordinator.counting_ended_ns().expect("the counting ended");
        let edge = coordinator
            .registry()
            .edges_of(scene.caller)
            .next()
            .unwrap();
        (coordinator.registry().counted_until_ns(edge).unwrap(), ended)
    };
    let end = |scene: &mut Cnt1Steady| {
        let at = scene.native.stamps.tick();
        scene.native.scene.coordinator.end_capture_coverage(at);
        scene.drain();
        scene.commit();
    };
    for last_count in [2002, 1894] {
        let mut scene = capture_tail_scene(CaptureScopeCoverage::System);
        let before = scene.native.stamps.tick();
        pid_tail_read(&mut scene, last_count, ScopeCustody::System);
        end(&mut scene);
        assert_eq!(scene.edge_count(), last_count);
        let (until, ended) = until(&scene);
        assert!(
            before < until && until < ended,
            "{last_count}: {before} < {until} < {ended}"
        );
    }
    let (scene, added_before) = withheld_at_the_last_reading();
    assert_eq!(scene.edge_count(), 1894);
    let (until, _) = until(&scene);
    assert!(until <= added_before, "{until} is after {added_before}");
}

/// What a process does after its row was tied to it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum After {
    Ends,
    RunsAnotherProgram,
    /// The same, and the kernel's record of it is lost.
    RunsAnotherUnannounced,
}

/// The process ends or runs another program, which makes 50 calls. One reading
/// comes before p11scope learns of it unless it is `known`, one after.
fn last_calls_after(
    scene: &mut LiveOrder,
    after: After,
    known: bool,
    [before, last]: [u64; 2],
) {
    use crate::discovery::caller_registry::ProcessSource;
    let old = scene.caller;
    if after == After::Ends {
        scene.native.scene.source.kill(7);
    } else {
        scene
            .native
            .scene
            .source
            .exec(7, 500, "/bin/new-image");
        let at = scene.native.stamps.tick();
        let announced = after == After::RunsAnotherProgram;
        let mut batch = DiscoveryBatch::scripted(
            scene.native.domain,
            announced.then(|| exec_of(7, at)).into_iter().collect(),
            scene.native.stamps.tick(),
        );
        if !announced {
            batch.failure = Some("a record was lost".into());
        }
        scene.native.stage(NativeBatch::Lifecycle(batch));
        scene.generation.exe = scene.native.scene.source.exe_identity(7);
    }
    if !known {
        scene.read(Vec::new(), vec![(41, 1, 0, before)]);
        scene.commit();
    }
    let mut others = Vec::new();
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
        assert_ne!(scene.caller, old, "{after:?}");
        let at = scene.native.stamps.tick();
        let mut row = scene.native.row(41, 2, 7, at, 0);
        row.entry_count = 50;
        others.push(row);
    }
    scene.read(others, vec![(41, 1, 0, last)]);
    scene.drain();
    scene.commit();
}

/// A process that ends or runs another program after its row was tied to it,
/// whether or not a look at it confirmed the row, and with its last
/// calls read before or after p11scope learned of it: they are its own in
/// every case, and the calls of the other program never are.
#[test]
fn the_last_calls_are_counted_also_when_no_look_confirmed_the_row() {
    let mut wrong = Vec::new();
    for after in [
        After::Ends,
        After::RunsAnotherProgram,
        After::RunsAnotherUnannounced,
    ] {
        for confirmed in [true, false] {
            for known in [false, true] {
                let case = format!("{after:?}, confirmed {confirmed}, known {known}");
                let mut scene = LiveOrder::new();
                // The library is loaded and called while the first look,
                // which does not show it, still goes on.
                scene.called_in_first_look = !confirmed;
                scene.loaded = confirmed;
                scene.pass(false, None);
                scene.loaded = true;
                scene.pass(false, None);
                scene.hooks_change = (!confirmed).then(|| {
                    let budget = scene.native.scene.coordinator.attach_set.budget();
                    InventoryAttachSet::new(budget).count_revision()
                });
                scene.pass(true, None);
                scene.pass(false, None);
                let old = scene.caller.unwrap();
                let recoveries = &scene.native.scene.coordinator.recovery.recoveries;
                let states: Vec<_> = recoveries
                    .values()
                    .map(|recovery| (recovery.ordinary_checkpoint() != 0, recovery.blocked()))
                    .collect();
                assert_eq!(states, [(confirmed, false)], "{case}");
                last_calls_after(&mut scene, after, known, [2_100, 2_150]);
                let registry = scene.native.scene.coordinator.registry();
                let count: u64 = registry
                    .edges_of(old)
                    .map(|edge| edge.entry_count)
                    .sum();
                let withheld: Vec<_> = registry
                    .gaps()
                    .iter()
                    .filter(|gap| gap.reason.contains("owner is not proven"))
                    .collect();
                if count != 2_150 || !withheld.is_empty() {
                    wrong.push(format!("{case}: {count} calls, {withheld:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
