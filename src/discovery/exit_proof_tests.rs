//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! exit_proof_tests.rs.
use super::*;
use crate::process::{Life, Look};

/// `None`: it runs. Otherwise whether its number is another one's now.
fn ended(pid: u32, start_time: u64) -> Option<bool> {
    match crate::process::life_by_start(pid, start_time) {
        Life::Runs => None,
        Life::Ended(proof) => Some(proof.number_taken_again()),
        Life::Unknown(why) => panic!("{why}"),
    }
}

/// Capture end with the view still held: the pin's whole-group proof
/// decides (the start-time fallback is for dropped views only). A held
/// live view stays unproven even when its record's start time is stale.
#[test]
fn capture_end_proves_a_held_view_through_its_pin() {
    use crate::discovery::exit_rescan::{ExitProof, ExitRescan};
    let mut child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let view = ProcessView::open(ProcessViewId::for_test(9801), child.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        view.id(),
        view.pid(),
        view.admitted_ns(),
        view.start_time(),
        false,
        Some(Vec::new()),
    ));
    engine.view_table.views.push(view);
    child.inner_mut().kill().unwrap();
    child.inner_mut().wait().unwrap();
    engine.finalize_exit_rescans(Vec::new());
    assert_eq!(
        engine.budget.exit_rescans().records()[0].proof,
        ExitProof::Proven
    );
    drop(child);

    let live_child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let live = ProcessView::open(ProcessViewId::for_test(9802), live_child.pid()).unwrap();
    let mut held = Engine::empty();
    held.budget.exit_rescans_mut().hold(ExitRescan::new(
        live.id(),
        live.pid(),
        live.admitted_ns(),
        live.start_time(),
        false,
        Some(Vec::new()),
    ));
    held.view_table.views.push(live);
    held.finalize_exit_rescans(Vec::new());
    assert_eq!(
        held.budget.exit_rescans().records()[0].proof,
        ExitProof::Unproven,
        "a held live view stays unproven"
    );
    drop(live_child);
}

/// Every removal path releases the view id, and a released or reused id
/// never lends its new holder's proof: an exploratory eviction (not the
/// discovery removal) marks the record released, and a live stranger
/// later admitted under the same id leaves the decision to the record's
/// own pid and start time (exited: proven). Without the release, the
/// stranger's live pin would decide it unproven.
#[test]
fn a_released_view_id_never_decides_another_process_record() {
    use crate::discovery::exit_rescan::{ExitProof, ExitRescan};
    let mut child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let id = ProcessViewId::for_test(9803);
    let view = ProcessView::open(id, child.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        view.id(),
        view.pid(),
        view.admitted_ns(),
        view.start_time(),
        false,
        Some(Vec::new()),
    ));
    engine.view_table.views.push(view);
    engine.evict_exploratory_views(&BTreeSet::from([id]));
    assert!(engine.view_table.views.is_empty());
    assert!(engine.budget.exit_rescans().records()[0].view_released);
    child.inner_mut().kill().unwrap();
    child.inner_mut().wait().unwrap();
    drop(child);
    // A live stranger takes the same id with the same start time field
    // shape; only an id match would let its pin decide.
    let stranger = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    engine
        .view_table
        .views
        .push(ProcessView::open(id, stranger.pid()).unwrap());
    engine.finalize_exit_rescans(Vec::new());
    assert_eq!(
        engine.budget.exit_rescans().records()[0].proof,
        ExitProof::Proven
    );
    drop(stranger);
}

/// Capture end, dropped view: an unreaped zombie leader of the retained
/// generation with no member left is a whole group that exited; the
/// thread count of its record says so.
#[test]
fn capture_end_proves_an_unreaped_single_task_zombie() {
    use crate::discovery::exit_rescan::{ExitProof, ExitRescan};
    let mut child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    let start_time = crate::process::process_start_time(pid).unwrap();
    assert!(ended(pid, start_time).is_none(), "live");
    child.inner_mut().kill().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !crate::process::main_thread_finished(pid) {
        assert!(std::time::Instant::now() < deadline, "never reached zombie");
        std::thread::yield_now();
    }
    let mut engine = Engine::empty();
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(9901),
        pid,
        1,
        Some(start_time),
        false,
        Some(Vec::new()),
    ));
    engine.finalize_exit_rescans(Vec::new());
    assert_eq!(
        engine.budget.exit_rescans().records()[0].proof,
        ExitProof::Proven
    );
    assert!(matches!(crate::process::look(pid), Look::Held(stat) if stat.threads() == Some(1)));
    assert_eq!(ended(pid, start_time), Some(false));
    child.inner_mut().wait().unwrap();
    drop(child);
    let me = std::process::id();
    let my_start = crate::process::process_start_time(me).unwrap();
    assert_eq!(ended(me, my_start), None);
    assert_eq!(
        ended(me, my_start + 1),
        Some(true),
        "another process has it"
    );
}

/// Capture end, dropped view: a zombie leader of the retained generation
/// whose member thread still runs is no proof (the group can still run
/// user code), so the record stays unproven and keeps the latch.
#[test]
fn capture_end_keeps_a_zombie_leader_with_a_live_member_unproven() {
    use crate::discovery::exit_rescan::{ExitProof, ExitRescan};
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::main_thread_finished(pid),
        "a real zombie leader"
    );
    assert!(proc_task_is_live(pid, group.tids[0]), "a live member");
    let start_time = crate::process::process_start_time(pid).unwrap();
    assert_eq!(ended(pid, start_time), None);
    let mut engine = Engine::empty();
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(9902),
        pid,
        1,
        Some(start_time),
        false,
        Some(Vec::new()),
    ));
    engine.finalize_exit_rescans(Vec::new());
    assert_eq!(
        engine.budget.exit_rescans().records()[0].proof,
        ExitProof::Unproven
    );
    assert_eq!(engine.scan_unavailable_now(), Some("gone"));
    drop(group);
}

/// A path read after the view's generation ended (the pid reused by
/// another process between the pin and the read) is never kept.
#[test]
fn an_exe_read_after_the_generation_ended_is_not_kept() {
    let mut child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let view = ProcessView::open(ProcessViewId::for_test(9603), child.pid()).unwrap();
    child.inner_mut().kill().unwrap();
    child.inner_mut().wait().unwrap();
    view.sample_exe_with(|_| Some("/usr/bin/reused".into()));
    assert_eq!(
        view.sampled_exe(),
        Some(None),
        "the reused pid's path is dropped"
    );
    drop(child);
}
