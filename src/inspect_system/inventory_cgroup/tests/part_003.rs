fn sleeping_program() -> std::process::Child {
    std::process::Command::new("/bin/sleep")
        .arg("300")
        .spawn()
        .unwrap()
}

/// The second of two programs goes away at every step of a pass. The first
/// one, which answers for itself, keeps what it had.
#[test]
fn a_member_that_goes_away_at_any_step_of_a_pass_costs_only_itself() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let steps = [
        Some(CollectionStage::Traversed),
        Some(CollectionStage::Begin),
        Some(CollectionStage::Sweep),
        Some(CollectionStage::DeepScan),
        Some(CollectionStage::Confirm),
        Some(CollectionStage::Prepared),
        None,
    ];
    for how in ["ended", "not collected", "moved", "group removed"] {
        // With a limit of one the memory maps are read first, and one of the
        // two waits for its turn.
        for limit in [None, Some(1)] {
            for step in steps {
                if step == Some(CollectionStage::Sweep) && limit.is_none() {
                    continue;
                }
                let at = format!("{how}, limit {limit:?}, at {step:?}");
                let stays = OwnedStoppedChild::new();
                let mut other = sleeping_program();
                let (stays_pid, other_pid) = (stays.id(), other.id());
                let (fixture, root) = fixture(stays_pid);
                let leaf = fixture.path().join("leaf");
                std::fs::create_dir(&leaf).unwrap();
                let listed = leaf.join("cgroup.procs");
                std::fs::write(&listed, format!("{other_pid}\n")).unwrap();
                let mut request = request(root);
                request.max_scan_pids = limit;
                let mut gone = false;
                let mut leave = || {
                    if std::mem::replace(&mut gone, true) {
                        return;
                    }
                    if how != "moved" {
                        other.kill().unwrap();
                    }
                    match how {
                        "moved" => {}
                        "not collected" => {
                            while !crate::process::main_thread_finished(other_pid) {
                                std::thread::yield_now();
                            }
                        }
                        _ => drop(other.wait().unwrap()),
                    }
                    if how == "group removed" {
                        std::fs::remove_file(&listed).unwrap();
                        std::fs::remove_dir(&leaf).unwrap();
                    } else {
                        std::fs::write(&listed, "").unwrap();
                    }
                };
                let mut collection = collect_with(
                    request,
                    &[],
                    &HookRegistry::default(),
                    policy(),
                    &mut |now| {
                        if Some(now) == step {
                            leave();
                        }
                    },
                );
                if step.is_none() {
                    leave();
                }
                let mut prepared = BTreeSet::new();
                for pid in collection.eligible.clone() {
                    match collection.preparation(pid) {
                        Some(preparation) if preparation.check() => {
                            prepared.insert(pid);
                        }
                        _ => collection.preparation_failed(pid),
                    }
                }
                collection.sample_end(&prepared);
                let waits = |pid| collection.waiting().any(|(waiting, _)| waiting == pid);
                assert!(collection.proves_its_share(), "{at}");
                assert_ne!(
                    collection.outcome(),
                    ScopedCollectionOutcome::Complete,
                    "{at}"
                );
                assert_eq!(
                    collection.left(),
                    if how == "moved" {
                        LeftCounts { moved: 1, ..Default::default() }
                    } else {
                        LeftCounts { ended: 1, ..Default::default() }
                    },
                    "{at}"
                );
                assert!(
                    collection.permit(stays_pid).is_some() || waits(stays_pid),
                    "{at}"
                );
                assert!(
                    collection.permit(other_pid).is_none() && !waits(other_pid),
                    "{at}"
                );
                let _ = other.kill();
                let _ = other.wait();
            }
        }
    }
}

/// Of a member that cannot be checked nothing is known, so the pass fails. A
/// number that another program has by now is a proof.
#[test]
fn only_a_proof_says_that_a_member_has_ended() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    use crate::process::{reused_process_view_for_test, unprovable_process_view_for_test};
    for step in ["preparation", "last check", "group cannot be read"] {
        for proven in [false, true] {
            let child = OwnedStoppedChild::new();
            let pid = child.id();
            let (fixture, root) = fixture(pid);
            let mut collection = collect_with(
                request(root),
                &[],
                &HookRegistry::default(),
                policy(),
                &mut |_| {},
            );
            assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
            let id = crate::process::ProcessViewId::for_test(9901);
            let view = if proven {
                reused_process_view_for_test(id, pid)
            } else {
                unprovable_process_view_for_test(id, pid)
            };
            collection.originals.get_mut(&pid).unwrap().original = Arc::new(view.unwrap());
            match step {
                "preparation" => collection.preparation_failed(pid),
                "last check" => collection.sample_end(&BTreeSet::from([pid])),
                _ => {
                    std::fs::remove_file(fixture.path().join("cgroup.procs")).unwrap();
                    collection.sample_end(&BTreeSet::new());
                }
            }
            let at = format!("{step}, proven {proven}");
            assert_eq!(collection.left(), LeftCounts { ended: usize::from(proven), ..Default::default() }, "{at}");
            assert_eq!(collection.proves_its_share(), proven, "{at}");
            assert!(collection.permit(pid).is_none(), "{at}");
        }
    }
}

/// Its main thread is gone and its other thread works on, perhaps with keys.
#[test]
fn a_program_that_goes_on_without_its_main_thread_has_not_ended() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("worker.c");
    std::fs::write(
        &source,
        "#include <pthread.h>\n#include <unistd.h>\n\
         static void *work(void *n) { for (;;) pause(); return n; }\n\
         int main(void) { pthread_t t; if (pthread_create(&t, 0, work, 0)) return 1; pthread_exit(0); }\n",
    )
    .unwrap();
    let program = dir.path().join("worker");
    let built = std::process::Command::new("cc")
        .args(["-pthread", "-o"])
        .args([&program, &source])
        .status()
        .unwrap();
    assert!(built.success());
    let mut child = std::process::Command::new(&program).spawn().unwrap();
    let pid = child.id();
    let started = std::time::Instant::now();
    while !crate::process::main_thread_finished(pid) {
        assert!(started.elapsed().as_secs() < 30);
        std::thread::yield_now();
    }
    let start = crate::process::process_start_time(pid).ok();
    let runs = [
        left::number_has_ended(pid, None),
        left::number_has_ended(pid, start),
    ];
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(runs, [false, false]);
    assert!(left::number_has_ended(pid, start));
}

/// A group beside the program is removed at any moment of the walk.
#[test]
fn a_group_removed_during_the_walk_does_not_fail_the_pass() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    use std::time::{Duration, Instant};
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let mut met = 0;
    for step in 0..60 {
        let (fixture, root) = fixture(pid);
        let leaf = fixture.path().join("leaf");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::write(leaf.join("cgroup.procs"), "").unwrap();
        let (now, checks) = (Instant::now(), std::sync::atomic::AtomicUsize::new(0));
        let mut request = request(root);
        request.control = CollectionControl::with_clock(Some(now + Duration::from_secs(1)), move || {
            if checks.fetch_add(1, Ordering::Relaxed) == step {
                std::fs::remove_dir_all(&leaf).unwrap();
            }
            now
        });
        let mut collection =
            collect_with(request, &[], &HookRegistry::default(), policy(), &mut |_| {});
        sampled(&mut collection, pid);
        let groups = collection.left().groups;
        assert!(collection.permit(pid).is_some(), "at check {step}");
        assert!(collection.whole_scope(), "at check {step}");
        // It is told, and such a pass is not called complete.
        let expected = if groups == 0 {
            ScopedCollectionOutcome::Complete
        } else {
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::MembersLeft)
        };
        assert_eq!(collection.outcome(), expected, "at check {step}");
        met += groups;
    }
    assert!(met >= 3, "only {met} walks met the removal");
}
