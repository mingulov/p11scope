//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which programs `profile`, `trace` and `run` name as not read, when a
//! followed process starts another one, for one process, and under `run`.

use super::*;
use p11scope_unseen::Unseen;

/// An engine that follows this test program, and the time it was read.
fn following(scope: Scope) -> (Engine, u32, u64) {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let (pid, read) = (view.pid(), view.admitted_ns());
    let mut engine = Engine::empty();
    engine.inputs.scope = scope;
    engine.open_unseen_book();
    engine.view_table.views.push(view);
    engine.seed_initial_cgroup_views();
    (engine, pid, read)
}

fn dispatch(engine: &mut Engine, record: &DiscoveryRecord) {
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        record,
        &mut PendingViewRetirements::new(),
    );
}

/// A followed wrapper starts a tool in its place, which ends before anybody
/// looked at it. `profile` names it for one process as for the machine.
#[test]
fn a_tool_that_a_followed_program_starts_is_named() {
    let me = std::process::id();
    for scope in [Scope::System, Scope::Pid(me)] {
        let (mut engine, pid, read) = following(scope);
        dispatch(&mut engine, &observed_exec_record(pid, read + 10));
        dispatch(&mut engine, &exit_mappings_record(pid, read + 20));
        assert_eq!(engine.unseen_programs(), Unseen::new(&[pid], &[], 0));
        assert_eq!(engine.pid_descendant_gaps(), 1);
    }
}

#[test]
fn a_followed_program_that_only_ends_is_not_named() {
    let (mut engine, pid, read) = following(Scope::System);
    dispatch(&mut engine, &exit_mappings_record(pid, read + 20));
    assert_eq!(engine.unseen_programs(), Unseen::default());
}

/// The scan of the kept view reads the tool that runs by then. One that
/// began before the tool started says nothing of it.
#[test]
fn a_scan_of_a_kept_view_reads_what_the_process_started() {
    for (scan_first, expected) in [(false, 0), (true, 1)] {
        let (mut engine, pid, _) = following(Scope::System);
        let scan = |engine: &mut Engine| {
            let views = BTreeSet::from([ProcessViewId::for_test(0)]);
            let mut now = crate::attach::monotonic_ns;
            let (scans, ..) = engine.scan_inventory_views(&views, "test", &mut now);
            assert_eq!(scans.len(), 1);
        };
        if scan_first {
            scan(&mut engine);
        }
        let started = crate::attach::monotonic_ns().unwrap();
        dispatch(&mut engine, &observed_exec_record(pid, started));
        if !scan_first {
            scan(&mut engine);
        }
        let ended = crate::attach::monotonic_ns().unwrap();
        dispatch(&mut engine, &exit_mappings_record(pid, ended));
        assert_eq!(engine.unseen_programs().total(), expected);
    }
}

/// An engine that follows a cgroup with one process, and that process.
fn following_a_child() -> (Engine, std::process::Child, u64) {
    let child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let view = ProcessView::open(ProcessViewId::for_test(0), child.id()).unwrap();
    let read = view.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.open_unseen_book();
    engine.view_table.views.push(view);
    engine.seed_initial_cgroup_views();
    (engine, child, read)
}

/// The tool has often ended when the record of its start comes.
#[test]
fn a_tool_that_ended_before_its_start_was_told_is_named() {
    let (mut engine, mut child, read) = following_a_child();
    child.kill().unwrap();
    child.wait().unwrap();
    dispatch(&mut engine, &observed_exec_record(child.id(), read + 10));
    dispatch(&mut engine, &exit_mappings_record(child.id(), read + 20));
    assert_eq!(engine.unseen_programs(), Unseen::new(&[child.id()], &[], 0));
}

/// A process that is gone when its scan comes was not read by that scan: its
/// memory is empty, which looks like a program without any library.
#[test]
fn a_scan_after_the_end_reads_nothing() {
    for collected in [false, true] {
        let (mut engine, mut child, read) = following_a_child();
        dispatch(&mut engine, &observed_exec_record(child.id(), read + 10));
        child.kill().unwrap();
        if collected {
            child.wait().unwrap();
        }
        while !engine.view_table.views[0].runs_no_more() {
            std::thread::yield_now();
        }
        let views = BTreeSet::from([ProcessViewId::for_test(0)]);
        engine.scan_inventory_views(&views, "test", &mut crate::attach::monotonic_ns);
        dispatch(&mut engine, &exit_mappings_record(child.id(), read + 20));
        let named = engine.unseen_programs();
        child.wait().unwrap();
        assert_eq!(named, Unseen::new(&[child.id()], &[], 0), "{collected}");
    }
}

/// Nor does the first scan of a new process that ended meanwhile.
#[test]
fn a_new_process_that_ended_in_its_scan_is_not_taken_as_read() {
    let (engine, mut child, _) = following_a_child();
    let is_told = || unless_it_ended(&engine.view_table.views[0], Ok(()), |()| true).is_ok();
    assert!(is_told());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!is_told());
}

/// So does the scan of a kept view that a loader event asks for.
#[test]
fn a_scan_at_a_loader_event_reads_what_the_process_started() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let position = (engine.view_table.views.iter())
        .position(|view| view.id() == key.view)
        .unwrap();
    let AuthorityOutcome::Proven(authority) = engine.loader_arm_scan_authority(position, key)
    else {
        panic!("the live fixture proves");
    };
    let pid = engine.view_table.views[position].pid();
    let started = crate::attach::monotonic_ns().unwrap();
    engine.unseen.started(pid, started, true);
    assert!(engine.unseen.waits(pid));
    engine
        .with_live_frame(|engine| {
            engine
                .process_validated_loader_scan(
                    position,
                    key.context,
                    None,
                    Some(authority),
                    None,
                    &[],
                    LoaderScanMode::Memory,
                    &mut session,
                    &mut true,
                    &mut PendingViewRetirements::new(),
                    None,
                )
                .map_err(anyhow::Error::msg)
        })
        .unwrap();
    assert!(!engine.unseen.waits(pid));
}

/// A capture of one process counts nobody else, and not the next process that
/// gets its number.
#[test]
fn a_capture_of_one_process_names_nobody_else() {
    let (mut engine, pid, read) = following(Scope::Pid(std::process::id()));
    dispatch(&mut engine, &observed_exec_record(pid + 1, read + 5));
    dispatch(&mut engine, &exit_mappings_record(pid + 1, read + 10));
    dispatch(&mut engine, &exit_mappings_record(pid, read + 20));
    engine.view_table.views.clear();
    dispatch(&mut engine, &observed_exec_record(pid, read + 30));
    dispatch(&mut engine, &exit_mappings_record(pid, read + 40));
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(engine.unseen_programs(), Unseen::default());
}

/// `run` read its command before it let it start, also when the hooks set
/// before the start do not stand for it. A tool that the command starts in its
/// place is another program.
#[test]
fn run_does_not_name_its_own_command() {
    let (mut engine, pid, read) = following(Scope::System);
    engine.owned_run.begin(pid);
    let command = observed_exec_record(pid, read + 10);
    dispatch(&mut engine, &command);
    // A record that was put back comes again.
    dispatch(&mut engine, &command);
    let mut ends = engine.unseen.clone();
    ends.ended(pid, read + 20, true, BTreeSet::new);
    assert_eq!(ends.report(), &Unseen::default());
    dispatch(&mut engine, &observed_exec_record(pid, read + 30));
    dispatch(&mut engine, &exit_mappings_record(pid, read + 40));
    assert_eq!(engine.unseen_programs(), Unseen::new(&[pid], &[], 0));
}

/// The command of `run` starts a short tool again and again. Each is stopped
/// until its files have their hooks, or uses only such: nothing is missing.
#[test]
fn a_loop_over_a_short_tool_is_not_named_while_programs_are_held() {
    let ends = |engine: &mut Engine, read: u64| {
        for tool in 1..=40 {
            let pid = 4_100_000_000 + tool;
            dispatch(engine, &observed_exec_record(pid, read + 10));
            dispatch(engine, &exit_mappings_record(pid, read + 20));
        }
        engine.settle_frame_deferrals_at_capture_end();
        engine.pid_descendant_gaps()
    };
    let (mut held, command, read) = following(Scope::System);
    held.note_members_held(command);
    assert_eq!(ends(&mut held, read), 0);
    // With `--pause never` nobody is held.
    let (mut free, _, read) = following(Scope::System);
    assert_eq!(ends(&mut free, read), 40);
}
