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
    for how in [
        "ended",
        "not collected",
        "moved",
        "group removed",
        "moved, then its group removed",
    ] {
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
                    let moved = how.starts_with("moved");
                    if !moved {
                        other.kill().unwrap();
                    }
                    match how {
                        _ if moved => {}
                        "not collected" => {
                            while !crate::process::main_thread_finished(other_pid) {
                                std::thread::yield_now();
                            }
                        }
                        _ => drop(other.wait().unwrap()),
                    }
                    if how.ends_with("group removed") {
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
                    if how.starts_with("moved") {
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
        crate::process::number_has_ended(pid, None),
        crate::process::number_has_ended(pid, start),
    ];
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(runs, [false, false]);
    assert!(crate::process::number_has_ended(pid, start));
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

/// A shell that becomes another program, or itself anew, when it is told to.
struct Changes {
    shell: std::process::Child,
    was: Option<[u64; 3]>,
}

impl Changes {
    fn into(program: &str) -> Self {
        let mut shell = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("echo; read go; exec {program}")])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // It runs its script, so its own exec is over.
        let mut ready = [0];
        std::io::Read::read_exact(shell.stdout.as_mut().unwrap(), &mut ready).unwrap();
        let was = left::program_places(shell.id());
        assert!(was.is_some());
        Self { shell, was }
    }

    fn change(&mut self) {
        std::io::Write::write_all(self.shell.stdin.as_mut().unwrap(), b"\n").unwrap();
        let started = std::time::Instant::now();
        loop {
            let now = left::program_places(self.shell.id());
            // The kernel fills in the stack last.
            if now != self.was && now.is_some_and(|[_, _, stack]| stack != 0) {
                break;
            }
            assert!(started.elapsed().as_secs() < 30);
            std::thread::yield_now();
        }
    }
}

impl Drop for Changes {
    fn drop(&mut self) {
        let _ = self.shell.kill();
        let _ = self.shell.wait();
    }
}

/// The second of two programs becomes another one at every step of a pass.
/// Only what the pass read of it is void.
#[test]
fn a_member_that_replaces_itself_costs_only_itself() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    const GAP: &str = "memory scan refused: mapping changed during acquisition";
    let mut met = 0;
    for step in [
        Some(CollectionStage::Traversed),
        Some(CollectionStage::Begin),
        Some(CollectionStage::DeepScan),
        Some(CollectionStage::Confirm),
        Some(CollectionStage::Prepared),
        None,
    ] {
        // The same file again shows only in a scan that broke off.
        for (program, broken_scan) in [("sleep 300", false), ("/bin/sh -c 'read go'", true)] {
            if broken_scan && step != Some(CollectionStage::Begin) {
                continue;
            }
            let at = format!("{program} at {step:?}");
            let stays = OwnedStoppedChild::new();
            let mut other = Changes::into(program);
            let (stays_pid, other_pid) = (stays.id(), other.shell.id());
            let (fixture, root) = fixture(stays_pid);
            let listed = format!("{stays_pid}\n{other_pid}\n");
            std::fs::write(fixture.path().join("cgroup.procs"), listed).unwrap();
            let mut request = request(root);
            if broken_scan {
                request.scripted_member_gaps = vec![GAP.into()];
                request.scripted_member_gaps_only = Some(other_pid);
            }
            let mut changed = false;
            let mut collection = collect_with(
                request,
                &[],
                &HookRegistry::default(),
                policy(),
                &mut |now| {
                    if Some(now) == step && !std::mem::replace(&mut changed, true) {
                        other.change();
                    }
                },
            );
            if step.is_none() {
                other.change();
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
            assert!(collection.proves_its_share(), "{at}");
            assert!(collection.permit(stays_pid).is_some(), "{at}");
            // Changed before it was pinned, it is simply the new program.
            let replaced = usize::from(step != Some(CollectionStage::Traversed));
            let expected = LeftCounts { replaced, ..Default::default() };
            assert_eq!(collection.left(), expected, "{at}");
            let waits = collection.waiting().any(|(pid, _)| pid == other_pid);
            let permitted = collection.permit(other_pid).is_some();
            assert_eq!((permitted, waits), (replaced == 0, false), "{at}");
            met += replaced;
        }
    }
    assert_eq!(met, 6);
}

/// Pinned while its exec was not over: its memory was not filled in then.
#[test]
fn a_member_pinned_in_the_middle_of_its_exec_is_replaced_by_the_new_program() {
    let other = Changes::into("sleep 300");
    let pid = other.shell.id();
    let (_fixture, root) = fixture(pid);
    let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
    let member = collection.originals.get_mut(&pid).unwrap();
    for (places, replaced) in [(other.was, 0), (None, 0), (Some([0; 3]), 1)] {
        member.places = places;
        let mut left = left::Left::default();
        assert_eq!(left.is_out(member), replaced == 1, "{places:?}");
        assert_eq!(left.counts(), LeftCounts { replaced, ..Default::default() });
    }
    // Where the kernel hides the places, another file says it.
    member.places = None;
    member.generation.exe = read_exe_identity(std::process::id());
    assert!(member.generation.exe.is_some());
    assert!(left::Left::default().is_out(member));
}

/// The second of two programs loads a library while it is read. It waits for
/// the next pass with what it had. Any other gap of it still fails the pass.
#[test]
fn a_member_that_still_loads_its_libraries_waits_for_the_next_pass() {
    use crate::discovery::scan::{
        IO_CEILING_REASON, MAPPING_CHANGED_REASON, unfinished_tables_reason,
    };
    let unfinished = unfinished_tables_reason();
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    for (gaps, waits) in [
        (vec![MAPPING_CHANGED_REASON], true),
        (vec![MAPPING_CHANGED_REASON, &unfinished], true),
        // Its file waits for a proof as well: it is looked at anew all the same.
        (vec![MAPPING_CHANGED_REASON, WAITS_FOR_PROOF], true),
        // It unmapped the library that was read: the rest of it is not there.
        (vec![UNMAPPED], true),
        (vec![UNMAPPED, MAPPING_CHANGED_REASON, &unfinished], true),
        (vec![&unfinished], false),
        (vec!["partial snapshot of one data mapping: read 1 of 9 bytes: the read failed: Permission denied (os error 13)"], false),
        (vec![MAPPING_CHANGED_REASON, IO_CEILING_REASON], false),
    ] {
        let (stays, other) = (OwnedStoppedChild::new(), Changes::into("sleep 300"));
        let (stays_pid, other_pid) = (stays.id(), other.shell.id());
        let (fixture, root) = fixture(stays_pid);
        let listed = format!("{stays_pid}\n{other_pid}\n");
        std::fs::write(fixture.path().join("cgroup.procs"), listed).unwrap();
        let mut request = request(root);
        request.scripted_member_gaps = gaps.iter().map(|gap| (*gap).into()).collect();
        request.scripted_member_gaps_only = Some(other_pid);
        let mut collection = collect(request, &[], &HookRegistry::default(), policy());
        collection.sample_end(&collection.eligible.clone());
        assert_eq!(collection.left(), LeftCounts::default(), "{gaps:?}");
        assert_eq!(collection.proves_its_share(), waits, "{gaps:?}");
        if waits {
            let not_all = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::NotAllLookedAt);
            assert_eq!(collection.outcome(), not_all);
            assert_eq!(collection.taken(), BTreeSet::from([stays_pid]));
            assert!(collection.permit(stays_pid).is_some());
            assert!(collection.permit(other_pid).is_none());
            let waiting: Vec<_> = collection.waiting().map(|(pid, _)| pid).collect();
            assert_eq!(waiting, [other_pid]);
        } else {
            // A scan that did not end, or that read another program, is none.
            let original = &collection.originals[&other_pid];
            let mut members = collection.collection.take().unwrap().members;
            let member = members.iter_mut().find(|member| member.pid == other_pid).unwrap();
            for gap in &mut member.gaps {
                gap.reason = MAPPING_CHANGED_REASON.into();
            }
            assert_eq!(still_loading(member, original), Some("scripted member gap"));
            // Half of the tables were read when the library went.
            let mut half = member.gaps[0].clone();
            half.subject = crate::discovery::scan_pass::SCAN_IN_PROGRESS_SUBJECT.into();
            half.reason = crate::discovery::scan_pass::scan_in_progress_reason(1, 2, 3);
            member.gaps.push(half.clone());
            assert_eq!(still_loading(member, original), Some("scripted member gap"));
            let whole = std::mem::replace(&mut member.gaps, vec![half]);
            // Alone it is progress: the pass keeps what it found so far.
            assert_eq!(still_loading(member, original), None);
            member.gaps = whole;
            let generation = member.generation.take();
            assert_eq!(still_loading(member, original), None);
            member.generation = generation;
            member.status = MemberStatus::Exited;
            assert_eq!(still_loading(member, original), None);
        }
    }
}

const UNMAPPED: &str = "partial snapshot of one data mapping: read 4096 of 8192 bytes: the read failed: Input/output error (os error 5)";
const WAITS_FOR_PROOF: &str = "original_file_unproven: kernel witness unavailable: this pass has asked its share; the next pass goes on";

/// Its scan has ended and only the proof of a file waits for the next pass:
/// it is shown with that gap, and it is not taken for one that still loads.
#[test]
fn a_member_whose_proof_waits_is_scanned_and_fails_nobody() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let programs = [(); 2].map(|()| OwnedStoppedChild::new());
    let [first, waits] = programs.each_ref().map(|program| program.id());
    let (fixture, root) = fixture(first);
    std::fs::write(fixture.path().join("cgroup.procs"), format!("{first}\n{waits}\n")).unwrap();
    let mut request = request(root);
    request.scripted_member_gaps = vec![WAITS_FOR_PROOF.into()];
    request.scripted_member_gaps_only = Some(waits);
    let mut collection = collect(request, &[], &HookRegistry::default(), policy());
    collection.sample_end(&collection.eligible.clone());
    assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
    assert_eq!(collection.taken(), BTreeSet::from([first, waits]));
    assert_eq!(collection.waiting().count(), 0);
}

/// The same for a program that is only attributed by its maps, also when it
/// maps another file for good. Every other loss still fails the pass.
#[test]
fn a_missing_proof_on_an_overlay_fails_nobody_else() {
    use crate::discovery::sweep_attribution::AttributionLoss;
    for loss in AttributionLoss::ALL {
        let alone = matches!(
            loss,
            AttributionLoss::OverlayKernelUnavailable | AttributionLoss::AnotherFile
        );
        assert_eq!(loss.fails_the_pass(), !alone, "{loss:?}");
    }
}

/// Where more programs run than are scanned, their maps are listed first. That
/// list too says nothing of one whose maps changed after it.
#[test]
fn the_maps_listed_of_a_member_that_still_loads_are_dropped() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let programs = [(); 2].map(|()| OwnedStoppedChild::new());
    let [large, loads] = programs.each_ref().map(|program| program.id());
    let (fixture, root) = fixture(large);
    std::fs::write(fixture.path().join("cgroup.procs"), format!("{large}\n{loads}\n")).unwrap();
    for changes in [false, true] {
        let mut request = request(root.clone());
        request.round.too_large = [large].into();
        if changes {
            request.scripted_member_gaps =
                vec![crate::discovery::scan::MAPPING_CHANGED_REASON.into()];
        }
        let collection = collect(request, &[], &HookRegistry::default(), policy());
        let listed = &collection.collection.as_ref().unwrap().sweep;
        assert_eq!(listed.iter().any(|(pid, _)| *pid == loads), !changes);
    }
}

/// It has let go of its memory, which takes a while, and has not finished yet:
/// no file is read of it any more, and its handle still says that it runs.
#[test]
fn a_member_in_the_middle_of_its_exit_has_ended() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("large.c");
    std::fs::write(
        &source,
        "#include <sys/mman.h>\n#include <unistd.h>\n\
         int main(void) { unsigned long n = 256UL << 20;\n\
         char *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n\
         if (m == MAP_FAILED) return 1; madvise(m, n, MADV_NOHUGEPAGE);\n\
         for (unsigned long i = 0; i < n; i += 4096) m[i] = 1;\n\
         if (write(1, \"r\", 1) != 1) return 1; for (;;) pause(); }\n",
    )
    .unwrap();
    let program = dir.path().join("large");
    let built = std::process::Command::new("cc")
        .arg("-o")
        .args([&program, &source])
        .status()
        .unwrap();
    assert!(built.success());
    let mut met = 0;
    for _ in 0..20 {
        let mut child = std::process::Command::new(&program)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0];
        std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut ready).unwrap();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let collection = collect(request(root), &[], &HookRegistry::default(), policy());
        let member = &collection.originals[&pid];
        let mut left = left::Left::default();
        assert!(!left.is_out(member));
        child.kill().unwrap();
        while read_exe_identity(pid).is_some() {
            std::hint::spin_loop();
        }
        let out = left.is_out(member);
        // The question counts only when the exit lasted longer than it.
        let lasted = !crate::process::main_thread_finished(pid);
        child.wait().unwrap();
        if lasted {
            assert!(out);
            assert_eq!(left.counts(), LeftCounts { ended: 1, ..Default::default() });
            met += 1;
            if met == 3 {
                return;
            }
        }
    }
    panic!("the exit was met {met} times in 20");
}
