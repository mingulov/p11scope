//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which programs inventory reports as not read, for both kinds of scope.

use super::*;
use crate::discovery::caller_registry::OsProcessSource;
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

struct Scene(InventoryCoordinator<OsProcessSource>);

impl Scene {
    fn over(scope: Scope) -> Self {
        let mut coordinator = InventoryCoordinator::new(
            scope,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        coordinator.leader_exit.exit_clocks_comparable = true;
        Self(coordinator)
    }

    fn system() -> Self {
        Self::over(Scope::System)
    }

    fn cgroup() -> Self {
        Self::over(unlistable_cgroup())
    }

    /// Applies a pass that read between `time.0` and `time.1` and lists
    /// `listed`; a pass over a cgroup took `taken`.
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
                        start_time: crate::process::process_start_time(*pid).ok(),
                        exe: None,
                    }),
                    complete_scan: None,
                    application: super::scan_freshness_tests::unexamined_application(),
                    hints_examined: true,
                });
        }
        catalog.collection_start_ns = Some(time.0);
        catalog.collection_end_ns = Some(time.1);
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
            scene.0.note_program_end(*pid, 100);
        }
        for pid in &execed {
            scene.0.note_unread_start(*pid, 100);
            scene.0.note_program_end(*pid, 110);
        }
        scene.0.note_unread_start(me, 120);
        scene.read((130, 140), &[1]);
        assert_eq!(scene.stop(&[1, me]), expected);
        assert_eq!(scene.rows(), [expected.text().unwrap()]);
        assert!(!scene.0.note_unseen_at_stop(&[1, me], 0), "said once");
    }

    let mut engine = Engine::empty();
    engine.inputs.scope = unlistable_cgroup();
    engine.note_scope_walk(&BTreeSet::from([1]), Some(10), Some(20));
    for pid in &forked {
        super::super::tests::drain_newcomer_exit(&mut engine, *pid, 100);
    }
    for pid in &execed {
        engine.mark_newcomer_arrival(*pid, Some(100));
        super::super::tests::drain_newcomer_exit(&mut engine, *pid, 110);
    }
    engine.mark_newcomer_arrival(me, Some(120));
    engine.note_scope_walk(&BTreeSet::from([1, me]), Some(130), Some(140));
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(engine.unseen_programs(), expected);
}

/// A program that a pass read does not count when it ends, whether its end
/// is recorded after the pass, during it, or once it is off the list.
#[test]
fn a_program_that_was_read_is_not_counted() {
    for mut scene in [Scene::system(), Scene::cgroup()] {
        scene.0.note_program_end(GONE + 1, 15);
        scene.read((10, 20), &[1, GONE, GONE + 1, GONE + 2]);
        scene.0.note_program_end(GONE, 25);
        scene.read((30, 40), &[1]);
        scene.0.note_program_end(GONE + 2, 26);
        // The program that had the number before the read one.
        let mut older = Scene::system();
        older.read((10, 20), &[1, GONE]);
        older.0.note_program_end(GONE, 5);
        assert_eq!(older.stop(&[1]), Unseen::new(&[GONE], &[], 0));
        assert_eq!(scene.stop(&[1]), Unseen::default());
        assert!(scene.rows().is_empty());
        // The next program with this number was not read.
        scene.0.note_program_end(GONE, 50);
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
    scene.0.note_unread_start(me, 25);
    scene.0.note_unread_start(GONE, 25);
    scene.0.note_program_end(GONE, 26);
    // Another process took over the number, and ended too.
    scene.0.note_unread_start(GONE, 27);
    scene.0.note_program_end(GONE, 28);
    let report = scene.stop(&[1, me]).json();
    assert_eq!(report["ended_unread"], 2);
    assert_eq!(report["alive_at_end_pids"], serde_json::json!([me]));

    // Started after the pass had looked, and before it was applied.
    let mut late = Scene::system();
    late.0.note_unread_start(me, 25);
    late.read((10, 20), &[1, me]);
    assert_eq!(late.stop(&[1, me]), Unseen::new(&[], &[me], 0));

    let mut in_time = Scene::system();
    in_time.0.note_unread_start(me, 15);
    in_time.read((10, 20), &[1, me]);
    assert_eq!(in_time.stop(&[1, me]), Unseen::default());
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
        scene.0.note_unread_start(GONE, 5);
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
    let start = reused.0.read_programs.read.get_mut(&me).unwrap();
    start.start_time = start.start_time.map(|start| start + 1);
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
    scene.0.note_program_end(GONE, 5);
    assert!(!scene.0.note_unseen_at_stop(&[1], 0));
    assert!(scene.rows().is_empty());
}

/// Who is off the list is remembered for one more pass, not longer.
#[test]
fn read_programs_are_forgotten_after_two_lists_without_them() {
    let mut scene = Scene::system();
    scene.read((10, 20), &[1, GONE]);
    scene.read((30, 40), &[1]);
    assert!(scene.0.read_programs.read.contains_key(&GONE));
    scene.read((50, 60), &[1]);
    assert!(!scene.0.read_programs.read.contains_key(&GONE));
    assert!(scene.0.read_programs.read.contains_key(&1));
}

/// Kernel times say nothing on this clock: the order of the records does.
#[test]
fn records_on_another_clock_count_a_program_once() {
    let mut scene = Scene::system();
    scene.0.leader_exit.exit_clocks_comparable = false;
    scene.read((10, 20), &[1]);
    scene.0.note_program_end(GONE, 5);
    scene.0.note_unread_start(GONE, u64::MAX);
    assert_eq!(scene.stop(&[1]), Unseen::new(&[GONE], &[], 0));
}

/// A process that execs twice is one program that nobody read; one that ends
/// and leaves its number to another are two.
#[test]
fn a_second_exec_counts_nothing_and_a_second_process_does() {
    let mut scene = Scene::system();
    scene.read((10, 20), &[1]);
    scene.0.note_unread_start(GONE, 25);
    scene.0.note_unread_start(GONE, 26);
    scene.0.note_program_end(GONE, 27);
    scene.read((30, 40), &[1]);
    scene.0.note_unread_start(GONE, 45);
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
    engine.note_scope_walk(&before.iter().copied().collect(), Some(10), Some(20));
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
    let row = RegistryGap {
        caller: None,
        module: None,
        pid: Some(me),
        subject: "not looked at yet".into(),
        reason: "test".into(),
        budget: None,
        units: None,
    };
    scene.0.looked_rows.filed.insert(row, false);
    scene.0.note_unread_start(me, 25);
    assert_eq!(scene.stop(&[1, me]), Unseen::default());
}

/// p11scope forks helpers to learn what the kernel can do. They are no
/// programs of the machine, for any command.
#[test]
fn the_helpers_of_p11scope_do_not_count() {
    // SAFETY: the child only ends.
    let pid = unsafe { crate::process::child::fork() };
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
    engine.note_scope_walk(&BTreeSet::from([1]), Some(10), Some(20));
    engine.mark_newcomer_arrival(helper, Some(at));
    super::super::tests::drain_newcomer_exit(&mut engine, helper, at);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(engine.unseen_programs(), Unseen::default());
    // SAFETY: no status is asked for.
    unsafe { crate::process::child::waitpid(pid, std::ptr::null_mut(), 0) };
}
