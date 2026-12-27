//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A watched member whose providers are proven is not scanned again, and
//! comes back when something about it differs.
use super::*;
use crate::test_support::half_loaded::{HalfLoadable, HalfLoaded, Symbols};

const LATER: u64 = 1_000_000_000;

/// A member with a whole provider, scanned once and settled.
fn settled() -> (HalfLoadable, HalfLoaded, tempfile::TempDir, Engine) {
    let files = HalfLoadable::new(Symbols::None);
    let mut child = files.start();
    child.fill_half();
    child.fill_half();
    let (dir, mut engine) = watch_engine_with_member(child.pid());
    let procs = format!("{}\n", child.pid());
    std::fs::write(dir.path().join("cgroup.procs"), procs).unwrap();
    engine.owned_tree_watch(Some(1_000));
    let entry = &engine.owned_watch.owned_watch_members[&child.pid()];
    assert_eq!((entry.scans, entry.settled.is_some()), (1, true));
    (files, child, dir, engine)
}

fn scans(engine: &Engine, pid: u32) -> u32 {
    engine.owned_watch.owned_watch_members[&pid].scans
}

#[test]
fn a_proven_member_is_not_scanned_again() {
    let (_files, child, _dir, mut engine) = settled();
    for run in 1..100 {
        engine.owned_tree_watch(Some(1_000 + run * OWNED_WATCH_SCAN_MIN_NS));
    }
    assert_eq!(engine.owned_watch.owned_learn_proofs_built_for_test, 1);
    assert_eq!(scans(&engine, child.pid()), 1);
}

#[test]
fn a_new_mapping_of_code_brings_a_settled_member_back() {
    let (_files, mut child, _dir, mut engine) = settled();
    child.map_again();
    engine.owned_tree_watch(Some(LATER));
    assert_eq!(scans(&engine, child.pid()), 2);
}

#[test]
fn another_process_under_the_number_is_scanned() {
    let (_files, child, _dir, mut engine) = settled();
    let pid = child.pid();
    let entry = engine
        .owned_watch
        .owned_watch_members
        .get_mut(&pid)
        .unwrap();
    entry.settled.as_mut().unwrap().start -= 1;
    engine.owned_tree_watch(Some(LATER));
    assert_eq!(scans(&engine, pid), 2);
    assert_eq!(engine.owned_watch.owned_watch_seen[&pid], LATER);
}

/// The file may be rewritten in place: no mapping differs then.
#[test]
fn a_rewritten_file_brings_the_settled_members_back() {
    let (_files, child, _dir, mut engine) = settled();
    let key = engine.learn.run_learned_modules[0].key;
    engine.read_later(key, BTreeSet::new());
    engine.read_rewritten_files(
        &ScriptedSession::default(),
        &mut PendingViewRetirements::new(),
        crate::attach::monotonic_ns().map(|now| now + LATER),
    );
    engine.owned_tree_watch(Some(LATER));
    assert_eq!(scans(&engine, child.pid()), 2);
}

#[test]
fn an_exec_brings_a_settled_member_back() {
    use std::io::{BufRead as _, Write as _};
    let mut member = std::process::Command::new("sh")
        .args(["-c", "echo ready; read line; exec sleep 600"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = member.id();
    let mut line = String::new();
    std::io::BufReader::new(member.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let mut member = ParkedSleep::adopt_proven(member);
    let (_dir, mut engine) = watch_engine_with_member(pid);
    engine.owned_tree_watch(Some(1_000));
    // A shell has no provider: it is settled by hand.
    let root = engine.inputs.proc_root.clone();
    let before = owned_watch_member_state(&root, pid);
    let entry = engine
        .owned_watch
        .owned_watch_members
        .get_mut(&pid)
        .unwrap();
    entry.settled = before;
    let scanned = entry.scans;
    engine.owned_tree_watch(Some(LATER));
    assert_eq!(scans(&engine, pid), scanned);
    let stdin = member.inner_mut().stdin.take();
    stdin.unwrap().write_all(b"go\n").unwrap();
    let image = owned_watch_member_image(&root, std::process::id());
    for _ in 0..5_000 {
        let now = owned_watch_member_image(&root, pid);
        if now.is_some() && now != image && owned_watch_member_state(&root, pid) != before {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    engine.owned_tree_watch(Some(2 * LATER));
    assert_eq!(scans(&engine, pid), scanned + 1);
    member.close();
}

/// An engine whose members are settled processes that only exist as
/// `<root>/<pid>/{stat,maps}`: nothing about them differs from one look to
/// the next.
fn many_settled(count: u32) -> (tempfile::TempDir, Engine, Vec<u32>) {
    // Above the kernel's largest process number.
    let pids: Vec<u32> = (0..count).map(|index| 5_000_000 + index).collect();
    let (dir, mut engine) = watch_engine_with_member(pids[0]);
    let procs: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), procs).unwrap();
    let root = dir.path().join("proc");
    let me = std::process::id();
    let stat = std::fs::read(format!("/proc/{me}/stat")).unwrap();
    for pid in &pids {
        let member = root.join(pid.to_string());
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("stat"), &stat).unwrap();
        std::fs::write(member.join("maps"), "1000-2000 r-xp 0 00:00 1 /bin/x\n").unwrap();
    }
    engine.inputs.proc_root = root.clone();
    for pid in &pids {
        let settled = owned_watch_member_state(&root, *pid);
        assert!(settled.is_some());
        engine.owned_watch.owned_watch_members.insert(
            *pid,
            OwnedWatchEntry {
                scans: 1,
                unproductive: 0,
                next_eligible_ns: 0,
                image: None,
                settled,
            },
        );
    }
    (dir, engine, pids)
}

fn looked_at(engine: &Engine) -> usize {
    let entries = engine.owned_watch.owned_watch_members.values();
    entries.filter(|entry| entry.unproductive > 0).count()
}

#[test]
fn every_settled_member_gets_its_look() {
    let (_dir, mut engine, pids) = many_settled(120);
    let mut now = 1_000;
    // Eight a run: the members that are due again must not take the turns of
    // those that were not looked at yet.
    for _ in 0..pids.len().div_ceil(8) {
        engine.owned_tree_watch(Some(now));
        now += OWNED_WATCH_SCAN_MIN_NS;
    }
    assert_eq!(looked_at(&engine), pids.len());
}

#[test]
fn looks_stop_at_the_time_of_the_run_and_go_on_in_the_next() {
    let (_dir, mut engine, _pids) = many_settled(20);
    engine.owned_watch.owned_watch_run_budget_ns = 0;
    for run in 1..=20 {
        engine.owned_tree_watch(Some(run * OWNED_WATCH_SCAN_MIN_NS));
        assert_eq!(looked_at(&engine), run as usize);
    }
}

/// The looks come out of the same time as the scans: after a slow look only
/// the one scan that every run makes is left.
#[test]
fn the_time_of_a_look_is_taken_from_the_scans() {
    let sleeper = || ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let mut children = [sleeper(), sleeper()];
    let (dir, mut engine, pids) = many_settled(1);
    let scanned: Vec<u32> = (children.iter_mut())
        .map(|child| child.inner_mut().id())
        .collect();
    let procs = format!("{}\n{}\n{}\n", pids[0], scanned[0], scanned[1]);
    std::fs::write(dir.path().join("cgroup.procs"), procs).unwrap();
    for pid in &scanned {
        engine.owned_watch.owned_watch_members.insert(
            *pid,
            OwnedWatchEntry {
                scans: 0,
                unproductive: 0,
                next_eligible_ns: 0,
                image: None,
                settled: None,
            },
        );
    }
    let maps = dir.path().join(format!("proc/{}/maps", pids[0]));
    std::fs::remove_file(&maps).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&maps).status();
    assert!(made.unwrap().success());
    let writer = std::thread::spawn(move || {
        use std::io::Write as _;
        // The open returns once the look has the other end.
        let mut fifo = std::fs::OpenOptions::new().write(true).open(maps).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1_500));
        fifo.write_all(b"1000-2000 r-xp 0 00:00 1 /bin/x\n")
            .unwrap();
    });
    engine.owned_watch.owned_watch_run_budget_ns = 1_000_000_000;
    engine.owned_tree_watch(Some(1_000));
    writer.join().unwrap();
    let entries = &engine.owned_watch.owned_watch_members;
    let scans: u32 = scanned.iter().map(|pid| entries[pid].scans).sum();
    assert_eq!(scans, 1);
    for child in &mut children {
        child.close();
    }
}
