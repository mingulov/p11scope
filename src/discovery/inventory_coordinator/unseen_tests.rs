//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which programs inventory reports as not read, for both kinds of scope.

use super::*;
use crate::discovery::caller_registry::tests::ScriptedSource;
use crate::inspect_system::MemberStatus;
use p11scope_unseen::Unseen;

/// Process numbers that no process can have: gone at every look.
const GONE: u32 = 4_100_000_000;

/// A cgroup whose members cannot be listed, so only what a test says counts.
fn unlistable_cgroup() -> Scope {
    Scope::Cgroup {
        id: 1,
        path: "/unseen-test".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/dev/null").unwrap()),
    }
}

/// Every time in a scene is a second, far from the few nanoseconds that a test
/// takes.
const SECOND: u64 = 1_000_000_000;

/// `inventory` over scripted processes: `spawn` starts one, `kill` ends it.
struct Scene(InventoryCoordinator<ScriptedSource>, ScriptedSource);

impl Scene {
    fn over(scope: Scope) -> Self {
        let source = ScriptedSource::default();
        source.spawn(1, 0);
        source.spawn(std::process::id(), 0);
        let mut coordinator = InventoryCoordinator::new(
            scope,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            source.clone(),
            RegistryLimits::default_limits(),
        )
        .unwrap();
        coordinator.leader_exit.exit_clocks_comparable = true;
        Self(coordinator, source)
    }

    fn system() -> Self {
        Self::over(Scope::System)
    }

    fn cgroup() -> Self {
        Self::over(unlistable_cgroup())
    }

    /// A process that started at `second` and runs.
    fn spawn(&self, pid: u32, second: u64) {
        self.1
            .spawn(pid, second * SECOND / crate::process::clock_tick_ns());
    }

    /// Kernel records: an exec, the end of a main thread.
    fn exec(&mut self, pid: u32, second: u64) {
        self.0.note_unread_start(pid, second * SECOND);
    }

    fn end(&mut self, pid: u32, second: u64) {
        self.0.note_program_end(pid, second * SECOND);
    }

    /// Applies a pass that read between `time.0` and `time.1` and lists
    /// `listed`, each read 2 seconds after the start; a pass over a cgroup
    /// took `taken`.
    fn pass(&mut self, time: (u64, u64), listed: &[(u32, MemberStatus)], taken: &[u32]) {
        let mut catalog = super::tests::capture_catalog(
            &crate::discovery::identity::PinnedObjects::empty(),
            &[],
            GONE,
            None,
        );
        catalog.processes.clear();
        for (pid, status) in listed {
            catalog
                .processes
                .push(crate::inspect_system::ProcessRecord {
                    pid: *pid,
                    status: status.clone(),
                    work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
                    own_work: 0,
                    objects: Vec::new(),
                    generation: Some(crate::inspect_system::MemberGeneration {
                        start_time: self.1.start_time(*pid),
                        exe: None,
                    }),
                    complete_scan: None,
                    application: super::scan_freshness_tests::unexamined_application(),
                    hints_examined: true,
                });
        }
        catalog.collection_start_ns = Some(time.0 * SECOND);
        catalog.collection_end_ns = Some(time.1 * SECOND);
        catalog.read_ns = (listed.iter())
            .map(|(pid, _)| (*pid, (time.0 + 2) * SECOND))
            .collect();
        if matches!(self.0.engine.inputs.scope(), Scope::Cgroup { .. }) {
            self.0
                .cgroup_pass
                .publishing(taken.iter().copied().collect());
        }
        self.0.note_applied_scan_tasks(&catalog);
    }

    fn read(&mut self, time: (u64, u64), pids: &[u32]) {
        let listed: Vec<_> = pids
            .iter()
            .map(|pid| (*pid, MemberStatus::Scanned))
            .collect();
        self.pass(time, &listed, pids);
    }

    /// The end of the capture, with `live` still running.
    fn stop(&mut self, live: &[u32]) -> Unseen {
        self.0.note_unseen_at_stop(live, 0);
        self.0.commit_batch(false).unwrap();
        self.0.engine.unseen.report().clone()
    }

    fn rows(&self) -> Vec<String> {
        (self.0.registry.gaps().iter())
            .filter(|gap| gap.subject == p11scope_unseen::UNSEEN_PROGRAMS_SUBJECT)
            .map(|gap| gap.reason.clone())
            .collect()
    }
}

/// One workload through `inventory` over the machine, `inventory` over a
/// cgroup and the engine of `profile`: some programs only fork, some exec,
/// one is alive at the end. All give the same numbers and the same text.
#[test]
fn every_command_counts_the_same_programs() {
    let me = std::process::id();
    let forked: Vec<u32> = (0..50).map(|index| GONE + index).collect();
    let execed: Vec<u32> = (50..99).map(|index| GONE + index).collect();
    let expected = Unseen::new(&[&forked[..], &execed[..]].concat(), &[me], 0);

    for mut scene in [Scene::system(), Scene::cgroup()] {
        scene.read((10, 20), &[1]);
        for pid in &forked {
            scene.end(*pid, 100);
        }
        for pid in &execed {
            scene.exec(*pid, 100);
            scene.end(*pid, 110);
        }
        scene.exec(me, 120);
        scene.read((130, 140), &[1]);
        assert_eq!(scene.stop(&[1, me]), expected);
        assert_eq!(scene.rows(), [expected.text().unwrap()]);
        assert!(!scene.0.note_unseen_at_stop(&[1, me], 0), "said once");
    }

    let mut engine = Engine::empty();
    engine.inputs.scope = unlistable_cgroup();
    engine.note_scope_walk(&BTreeSet::from([1]), Some(10), Some(20), true);
    for pid in &forked {
        super::super::tests::drain_newcomer_exit(&mut engine, *pid, 100);
    }
    for pid in &execed {
        engine.mark_newcomer_arrival(*pid, Some(100));
        super::super::tests::drain_newcomer_exit(&mut engine, *pid, 110);
    }
    engine.mark_newcomer_arrival(me, Some(120));
    engine.note_scope_walk(&BTreeSet::from([1, me]), Some(130), Some(140), true);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(engine.unseen_programs(), expected);
}

/// `inventory` finds libraries only by looking. A program that it read and that
/// ended can have loaded one after that, so the report says so, in a cgroup as
/// over the machine. One that goes on says nothing.
#[test]
fn a_program_that_ended_after_it_was_read_makes_the_report_partial() {
    let me = std::process::id();
    for scene in [Scene::system, Scene::cgroup] {
        for (read, wanted) in [(&[1, me][..], 0), (&[1, me, GONE], 1)] {
            let mut scene = scene();
            scene.read((10, 20), read);
            scene.0.note_unseen_at_stop(&[1, me], 0);
            scene.0.commit_batch(false).unwrap();
            let gaps = scene.0.registry.gaps();
            let rows = (gaps.iter())
                .filter(|gap| gap.subject == p11scope_unseen::ENDED_PROGRAMS_SUBJECT)
                .count();
            assert_eq!(rows, wanted, "{read:?}");
        }
    }
}

/// A program that still runs and loaded a library after its last scan: the
/// report names that. This one maps more than nothing, and not more than now.
#[test]
fn a_library_loaded_after_the_last_look_makes_the_report_partial() {
    use crate::discovery::scan_pass::Libraries;
    let me = std::process::id();
    let now = Libraries::now(me).unwrap();
    for (before, wanted) in [(Libraries::of(&[]), 1), (now, 0)] {
        let mut scene = Scene::system();
        scene.read((10, 20), &[1, me]);
        scene.0.looked_rows.libraries.insert(me, before);
        scene.0.note_unseen_at_stop(&[1, me], 0);
        scene.0.commit_batch(false).unwrap();
        let rows = (scene.0.registry.gaps().iter())
            .filter(|gap| gap.subject == p11scope_unseen::LOADED_LAST_SUBJECT)
            .count();
        assert_eq!(rows, wanted);
    }
}

/// A program that a pass read does not count when it ends, whether its end
/// is recorded after the pass, during it, or once it is off the list.
#[test]
fn a_program_that_was_read_is_not_counted() {
    for mut scene in [Scene::system(), Scene::cgroup()] {
        scene.end(GONE + 1, 15);
        scene.read((10, 20), &[1, GONE, GONE + 1, GONE + 2]);
        scene.end(GONE, 25);
        scene.read((30, 40), &[1]);
        scene.end(GONE + 2, 26);
        // The program that had the number before the read one.
        let mut older = Scene::system();
        older.read((10, 20), &[1, GONE]);
        older.end(GONE, 5);
        assert_eq!(older.stop(&[1]), Unseen::new(&[GONE], &[], 0));
        assert_eq!(scene.stop(&[1]), Unseen::default());
        assert!(scene.rows().is_empty());
        // The next program with this number was not read.
        scene.end(GONE, 50);
        assert_eq!(
            *scene.0.engine.unseen.report(),
            Unseen::new(&[GONE], &[], 0)
        );
    }
}

/// What was read of a process is not its next program.
#[test]
fn another_program_in_a_read_process_has_to_be_read_again() {
    let me = std::process::id();
    let mut scene = Scene::system();
    scene.read((10, 20), &[1, me, GONE]);
    scene.exec(me, 25);
    scene.exec(GONE, 25);
    scene.end(GONE, 26);
    // Another process took over the number, and ended too.
    scene.exec(GONE, 27);
    scene.end(GONE, 28);
    let report = scene.stop(&[1, me]).json();
    assert_eq!(report["ended_unread"], 2);
    assert_eq!(report["alive_at_end_pids"], serde_json::json!([me]));

    // Started after the pass had looked, and before it was applied.
    let mut late = Scene::system();
    late.exec(me, 25);
    late.read((10, 20), &[1, me]);
    assert_eq!(late.stop(&[1, me]), Unseen::new(&[], &[me], 0));

    let mut in_time = Scene::system();
    in_time.exec(me, 11);
    in_time.read((10, 20), &[1, me]);
    assert_eq!(in_time.stop(&[1, me]), Unseen::default());

    // Started while the pass went on, after its process had been read.
    let mut during = Scene::system();
    during.exec(me, 15);
    during.read((10, 20), &[1, me]);
    assert_eq!(during.stop(&[1, me]), Unseen::new(&[], &[me], 0));
}

/// Every status but "exited" was looked at and has its own row if something
/// was wrong with it.
#[test]
fn only_a_program_that_exited_before_its_turn_counts() {
    let reason = "test listing";
    for (status, read) in [
        (MemberStatus::Exited, false),
        (MemberStatus::MapsMatched, true),
        (MemberStatus::NotSelected { loss: None }, true),
        (MemberStatus::MemoryUnavailable { reason }, true),
        (
            MemberStatus::Unreadable {
                reason: reason.into(),
            },
            true,
        ),
    ] {
        let mut scene = Scene::system();
        scene.exec(GONE, 5);
        scene.pass((10, 20), &[(GONE, status.clone())], &[]);
        scene.pass((30, 40), &[], &[]);
        let expected = if read {
            Unseen::default()
        } else {
            Unseen::new(&[GONE], &[], 0)
        };
        assert_eq!(scene.stop(&[]), expected, "{status:?}");
    }
}

/// A member of a cgroup that no pass has taken yet is not read: it waits, and
/// is named at the end.
#[test]
fn a_member_that_waits_for_its_turn_counts_until_it_is_taken() {
    let me = std::process::id();
    let listed = [(1, MemberStatus::Scanned), (me, MemberStatus::Scanned)];
    let mut waiting = Scene::cgroup();
    waiting.pass((10, 20), &listed, &[1]);
    // The next pass lists only a part of the cgroup.
    waiting.pass((30, 40), &listed[..1], &[1]);
    assert_eq!(waiting.stop(&[1, me]), Unseen::new(&[], &[me], 0));
    let mut taken = Scene::cgroup();
    taken.pass((10, 20), &listed, &[1]);
    taken.pass((30, 40), &listed, &[me]);
    assert_eq!(taken.stop(&[1, me]), Unseen::default());
}

/// Programs that started after the last pass are found by the list at the
/// end. A program that took over the number of a read one is another one.
#[test]
fn the_list_at_the_end_finds_programs_that_no_pass_listed() {
    let me = std::process::id();
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    assert_eq!(scene.stop(&[1, me]), Unseen::new(&[], &[me], 0));

    let mut reused = Scene::system();
    reused.read((10, 20), &[1, me]);
    reused.spawn(me, 25);
    assert_eq!(reused.stop(&[1, me]), Unseen::new(&[], &[me], 0));

    let mut target = Scene::over(Scope::Pid(me));
    target.read((10, 20), &[me]);
    assert_eq!(
        target.stop(&[1, me]),
        Unseen::default(),
        "1 is not in scope"
    );
}

/// Without a complete pass another row says that nothing was read.
#[test]
fn no_row_without_a_complete_pass() {
    let mut scene = Scene::system();
    scene.end(GONE, 5);
    assert!(!scene.0.note_unseen_at_stop(&[1], 0));
    assert!(scene.rows().is_empty());
}

/// Kernel times say nothing on this clock: the order of the records does.
#[test]
fn records_on_another_clock_count_a_program_once() {
    let mut scene = Scene::system();
    scene.0.leader_exit.exit_clocks_comparable = false;
    scene.read((10, 20), &[1]);
    scene.end(GONE, 5);
    scene.0.note_unread_start(GONE, u64::MAX);
    assert_eq!(scene.stop(&[1]), Unseen::new(&[GONE], &[], 0));
}

/// A process that execs twice is one program that nobody read; one that ends
/// and leaves its number to another are two.
#[test]
fn a_second_exec_counts_nothing_and_a_second_process_does() {
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    scene.exec(GONE, 25);
    scene.exec(GONE, 26);
    scene.end(GONE, 27);
    scene.read((30, 40), &[1]);
    scene.exec(GONE, 45);
    let report = scene.stop(&[1]);
    assert_eq!(report.total(), 2);
}

/// `profile` lists its scope once more at the end, as `inventory` does: a
/// program that started after its last walk is named.
#[test]
fn a_program_that_started_after_the_last_walk_is_named() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let (before, _) = engine.user_programs_in_scope();
    if std::fs::read_to_string("/proc/2/comm").is_ok_and(|name| name == "kthreadd\n") {
        assert!(!before.contains(&2), "a kernel thread is no program");
    }
    engine.note_scope_walk(&before.iter().copied().collect(), Some(10), Some(20), true);
    let mut late = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    engine.settle_frame_deferrals_at_capture_end();
    let report = engine.unseen_programs().json();
    late.kill().unwrap();
    late.wait().unwrap();
    let named: Vec<u32> = serde_json::from_value(report["alive_at_end_pids"].clone()).unwrap();
    assert!(named.contains(&late.id()), "{report}");
    assert!(!named.contains(&std::process::id()), "{report}");
}

/// A process that a row names as not looked at is not counted here as well.
#[test]
fn a_process_with_a_row_of_its_own_is_not_counted_again() {
    let me = std::process::id();
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    scene.0.record_until_next_look(row_about(me));
    scene.exec(me, 25);
    assert_eq!(scene.stop(&[1, me]), Unseen::default());
}

fn row_about(pid: u32) -> RegistryGap {
    RegistryGap {
        caller: None,
        module: None,
        pid: Some(pid),
        subject: "a row about this process".into(),
        reason: "test".into(),
        budget: None,
        units: None,
    }
}

/// A process was read, and which file it has below a container is not proven.
/// That row says nothing about the program that it starts in its place.
#[test]
fn a_program_after_one_with_an_unproven_file_is_named() {
    let me = std::process::id();
    let mut scene = Scene::system();
    scene.read((10, 20), &[1, me]);
    let pins = crate::discovery::identity::PinnedObjects::empty();
    let mut catalog = super::tests::capture_catalog(&pins, &[], me, None);
    catalog.processes[0].status = MemberStatus::NotSelected {
        loss: Some("overlay_kernel_unavailable: no kernel proof covered it".into()),
    };
    (scene.0).name_refused_match(&catalog, &catalog.processes[0], None);
    scene.0.commit_batch(false).unwrap();
    assert!(
        (scene.0.registry.gaps().iter()).any(|row| row.pid == Some(me)),
        "the row is there"
    );
    scene.exec(me, 25);
    assert_eq!(scene.stop(&[1, me]), Unseen::new(&[], &[me], 0));
}

/// p11scope forks helpers to learn what the kernel can do. They are no
/// programs of the machine, for any command.
#[test]
fn the_helpers_of_p11scope_do_not_count() {
    // SAFETY: the child only ends.
    let pid = unsafe { crate::process::child::fork_helper() };
    assert!(pid >= 0);
    if pid == 0 {
        crate::process::child::exit_child(0);
    }
    let (helper, at) = (pid as u32, crate::attach::monotonic_ns().unwrap());
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    scene.0.note_unread_start(helper, at);
    scene.0.note_program_end(helper, at);
    assert_eq!(scene.stop(&[1]), Unseen::default());

    let mut engine = Engine::empty();
    engine.inputs.scope = unlistable_cgroup();
    engine.note_scope_walk(&BTreeSet::from([1]), Some(10), Some(20), true);
    engine.mark_newcomer_arrival(helper, Some(at));
    super::super::tests::drain_newcomer_exit(&mut engine, helper, at);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(engine.unseen_programs(), Unseen::default());
    // SAFETY: no status is asked for.
    unsafe { crate::process::child::waitpid(pid, std::ptr::null_mut(), 0) };
}

/// A process that is gone at the stop does not run, also when nobody has
/// collected it yet: an old one, and one that was read.
#[test]
fn a_process_that_nobody_collected_does_not_run_at_the_end() {
    let mut scene = Scene::system();
    for pid in [GONE, GONE + 1, GONE + 2] {
        scene.spawn(pid, 1);
    }
    scene.1.zombify(GONE);
    let status = |pid| match pid {
        GONE => (pid, MemberStatus::Exited),
        pid => (pid, MemberStatus::Scanned),
    };
    scene.pass((10, 20), &[1, GONE, GONE + 1].map(status), &[]);
    scene.1.zombify(GONE + 1);
    scene.end(GONE + 1, 25);
    // This one waited unread.
    scene.exec(GONE + 2, 25);
    scene.1.zombify(GONE + 2);
    assert_eq!(
        scene.stop(&[1, GONE, GONE + 1, GONE + 2]),
        Unseen::new(&[GONE + 2], &[], 0)
    );
}

/// Every program that still runs unread counts, however many there are.
#[test]
fn thousands_of_waiting_programs_all_count() {
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    let many: Vec<u32> = (0..5_000).map(|index| GONE + index).collect();
    many.iter().for_each(|pid| scene.spawn(*pid, 21));
    let report = scene.stop(&many).json();
    assert_eq!(
        (&report["alive_at_end"], &report["not_tracked"]),
        (&5_000.into(), &0.into())
    );
}

/// The pass read a wrapper; then the wrapper started the tool, which ended
/// before the pass did. The records come in the order of the kernel, before
/// or after the pass is applied.
#[test]
fn a_program_that_started_after_its_process_was_read_counts() {
    for applied_first in [false, true] {
        let mut scene = Scene::system();
        scene.spawn(GONE, 1);
        let read = |scene: &mut Scene| scene.read((10, 20), &[1, GONE]);
        if applied_first {
            read(&mut scene);
        }
        scene.exec(GONE, 13);
        scene.end(GONE, 15);
        if !applied_first {
            read(&mut scene);
        }
        scene.1.kill(GONE);
        assert_eq!(scene.stop(&[1]), Unseen::new(&[GONE], &[], 0));
    }
}

/// The main thread of a program ended, others went on, and the next pass read
/// it. A process that took over the number is another program.
#[test]
fn a_program_that_was_read_after_its_main_thread_ended_does_not_count() {
    for (started, expected) in [(1, Unseen::default()), (25, Unseen::new(&[GONE], &[], 0))] {
        let mut scene = Scene::system();
        scene.read((10, 20), &[1]);
        scene.end(GONE, 22);
        scene.spawn(GONE, started);
        scene.read((30, 40), &[1, GONE]);
        assert_eq!(scene.stop(&[1, GONE]), expected);
    }
}

/// A number whose first program ended and whose second still runs unread is
/// two programs.
#[test]
fn a_reused_number_counts_both_programs() {
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    scene.end(GONE, 22);
    scene.spawn(GONE, 25);
    assert_eq!(scene.stop(&[1, GONE]), Unseen::new(&[GONE], &[GONE], 0));
}

/// A program that leaves the cgroup unread did not end, for any command.
#[test]
fn a_program_that_left_the_cgroup_did_not_end() {
    let me = std::process::id();
    let expected = Unseen::new(&[], &[me], 0);
    let listed = [(1, MemberStatus::Scanned), (me, MemberStatus::Scanned)];
    let mut scene = Scene::cgroup();
    scene.pass((10, 20), &listed, &[1]);
    scene.pass((30, 40), &listed[..1], &[1]);
    assert_eq!(scene.stop(&[1]), expected);

    let mut engine = Engine::empty();
    engine.inputs.scope = unlistable_cgroup();
    let now = crate::attach::monotonic_ns().unwrap();
    engine.note_scope_walk(&BTreeSet::from([1]), Some(now), Some(now + 1), true);
    engine.mark_newcomer_arrival(me, Some(now + 2));
    engine.note_scope_walk(&BTreeSet::from([1]), Some(now + 3), Some(now + 4), true);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(engine.unseen_programs(), expected);
}

/// Runs `told` with a helper of p11scope that runs, and gives its number and
/// the time of its end. It is collected by then.
fn with_a_helper(told: impl FnOnce(u32)) -> (u32, u64) {
    // SAFETY: the child only waits.
    let pid = unsafe { crate::process::child::fork_helper() };
    assert!(pid >= 0);
    if pid == 0 {
        loop {
            // SAFETY: waits for a signal.
            unsafe { libc::pause() };
        }
    }
    told(pid as u32);
    crate::process::child::kill(pid, libc::SIGKILL);
    let end = crate::attach::monotonic_ns().unwrap();
    // SAFETY: no status is asked for.
    unsafe { crate::process::child::waitpid(pid, std::ptr::null_mut(), 0) };
    (pid as u32, end)
}

/// A pass over a cgroup with p11scope in it lists a helper that it did not
/// take.
#[test]
fn a_helper_that_a_cgroup_pass_listed_does_not_count() {
    let mut scene = Scene::cgroup();
    scene.read((10, 20), &[1]);
    let (helper, end) = with_a_helper(|helper| {
        let left = MemberStatus::NotSelected { loss: None };
        scene.pass(
            (20, 30),
            &[(1, MemberStatus::Scanned), (helper, left)],
            &[1],
        );
    });
    scene.0.note_program_end(helper, end);
    assert_eq!(scene.stop(&[1]), Unseen::default());
}

/// The same for a pass that the stop threw away, told once the helper was
/// collected.
#[test]
fn a_helper_in_a_pass_thrown_away_at_the_stop_does_not_count() {
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    let (helper, end) = with_a_helper(|_| ());
    let record = crate::inspect_system::ProcessRecord {
        pid: helper,
        status: MemberStatus::NotSelected { loss: None },
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: Vec::new(),
        generation: None,
        complete_scan: None,
        application: super::scan_freshness_tests::unexamined_application(),
        hints_examined: true,
    };
    scene.0.note_unread_members([&record], Some(20 * SECOND));
    scene.0.note_program_end(helper, end);
    assert_eq!(scene.stop(&[1]), Unseen::default());
}

/// Where the kernel's clock cannot be compared, a record counts as made when
/// it is told: by then the helper was collected.
#[test]
fn a_helper_whose_end_has_no_exact_time_does_not_count() {
    let mut scene = Scene::system();
    scene.0.leader_exit.exit_clocks_comparable = false;
    scene.read((10, 20), &[1]);
    let (helper, _) = with_a_helper(|_| ());
    scene.0.note_program_end(helper, 7);
    assert_eq!(scene.stop(&[1]), Unseen::default());
}

/// `inventory --pid` names what the process started in its place, and nobody
/// else: no other process, and not the next one with its number.
#[test]
fn inventory_of_one_process_names_only_what_it_starts() {
    for (starts, expected) in [
        (false, Unseen::default()),
        (true, Unseen::new(&[GONE], &[], 0)),
    ] {
        let mut scene = Scene::over(Scope::Pid(GONE));
        scene.spawn(GONE, 1);
        scene.read((10, 20), &[GONE]);
        scene.exec(GONE + 1, 21);
        scene.end(GONE + 1, 22);
        if starts {
            scene.exec(GONE, 25);
        }
        scene.end(GONE, 26);
        scene.1.kill(GONE);
        scene.spawn(GONE, 30);
        scene.exec(GONE, 31);
        scene.end(GONE, 32);
        assert_eq!(scene.stop(&[]), expected);
    }
}

/// A process has a row that says it was not looked at, and it has ended since:
/// the row names it.
#[test]
fn an_ended_process_with_a_row_of_its_own_is_not_counted_again() {
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    scene.0.record_until_next_look(row_about(GONE));
    scene.exec(GONE, 25);
    scene.end(GONE, 27);
    assert_eq!(scene.stop(&[1]), Unseen::default());
}
