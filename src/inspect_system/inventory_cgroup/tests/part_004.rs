/// The kernel tells of an exec at every step of a pass. Nothing else shows it
/// here: the program that runs then looks like the one before.
#[test]
fn a_noted_exec_at_any_step_of_a_pass_costs_only_that_program() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let steps = [
        CollectionStage::Traversed,
        CollectionStage::Begin,
        CollectionStage::DeepScan,
        CollectionStage::Confirm,
        CollectionStage::Prepared,
    ];
    for time_known in [true, false] {
        for step in steps {
            let at = format!("at {step:?}, time known {time_known}");
            let programs = [(); 2].map(|()| OwnedStoppedChild::new());
            let [stays, other] = programs.each_ref().map(|program| program.id());
            let (fixture, root) = fixture(stays);
            let listed = format!("{stays}\n{other}\n");
            std::fs::write(fixture.path().join("cgroup.procs"), listed).unwrap();
            let mut notes = ExecNotes::default();
            // Another pass that is long gone must not be in the way.
            drop(notes.issue());
            let mut request = request(root);
            request.execs = notes.issue();
            let mut collection = collect_with(
                request,
                &[],
                &HookRegistry::default(),
                policy(),
                &mut |now| {
                    if now == step {
                        notes.note(other, monotonic_ns().filter(|_| time_known));
                    }
                },
            );
            assert!(collection.issued_by(&notes));
            assert!(!collection.issued_by(&ExecNotes::default()));
            collection.leave_out_replaced();
            let prepared = (collection.member_pids())
                .filter(|pid| collection.preparation(*pid).is_some())
                .collect();
            collection.sample_end(&prepared);
            // Before the pass came to it, it was read as what it is now.
            let met_anew = time_known && step == CollectionStage::Traversed;
            let replaced = usize::from(!met_anew);
            assert_eq!(collection.left(), LeftCounts { replaced, ..Default::default() }, "{at}");
            assert!(collection.proves_its_share(), "{at}");
            assert!(collection.permit(stays).is_some(), "{at}");
            assert_eq!(collection.permit(other).is_some(), met_anew, "{at}");
            assert!(collection.waiting().next().is_none(), "{at}");
        }
    }
}

/// A call proves an exec without its time. When the record came, the passes
/// know the time from it; a record that never came leaves the program out.
#[test]
fn an_exec_proven_by_a_call_takes_out_only_who_was_not_told_of_it() {
    let mut notes = ExecNotes::default();
    notes.note(1, Some(50));
    let first = notes.issue();
    notes.note_proven(1);
    notes.note_proven(2);
    assert!(!first.since(1, 60));
    assert!(first.since(2, 60));
    // The record is kept as long as a pass that began before it can be out.
    let second = notes.issue();
    notes.note_proven(1);
    assert!(second.since(1, 60));
}

/// A program whose main thread ends when it is told to, while `others` go on.
struct LosesItsMainThread {
    program: std::process::Child,
    _dir: tempfile::TempDir,
}

impl LosesItsMainThread {
    fn with(others: usize) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (source, program) = (dir.path().join("worker.c"), dir.path().join("worker"));
        std::fs::write(
            &source,
            format!(
                "#include <pthread.h>\n#include <unistd.h>\n\
                 static void *work(void *n) {{ for (;;) pause(); return n; }}\n\
                 int main(void) {{ pthread_t t; char c;\n\
                 for (int i = 0; i < {others}; i++) if (pthread_create(&t, 0, work, 0)) return 1;\n\
                 if (write(1, \"r\", 1) != 1 || read(0, &c, 1) != 1) return 1; pthread_exit(0); }}\n"
            ),
        )
        .unwrap();
        let built = std::process::Command::new("cc")
            .args(["-pthread", "-o"])
            .args([&program, &source])
            .status()
            .unwrap();
        assert!(built.success());
        let mut program = std::process::Command::new(&program)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0];
        std::io::Read::read_exact(program.stdout.as_mut().unwrap(), &mut ready).unwrap();
        Self { program, _dir: dir }
    }

    fn lose(&mut self) {
        std::io::Write::write_all(self.program.stdin.as_mut().unwrap(), b"x").unwrap();
        let started = std::time::Instant::now();
        while !crate::process::main_thread_finished(self.program.id()) {
            assert!(started.elapsed().as_secs() < 30);
            std::thread::yield_now();
        }
    }
}

impl Drop for LosesItsMainThread {
    fn drop(&mut self) {
        let _ = self.program.kill();
        let _ = self.program.wait();
    }
}

/// It is not replaced and has not ended. With one other thread it is read
/// through that one like any program; with several it is left out alone, by
/// its own word.
#[test]
fn a_program_that_loses_its_main_thread_costs_nobody_else() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let steps = [
        None,
        Some(CollectionStage::Traversed),
        Some(CollectionStage::Begin),
        Some(CollectionStage::Sweep),
        Some(CollectionStage::DeepScan),
        Some(CollectionStage::Confirm),
        Some(CollectionStage::Prepared),
    ];
    for (others, limit) in [(1, None), (1, Some(1)), (2, None), (2, Some(1))] {
        for step in steps {
            if step == Some(CollectionStage::Sweep) && limit.is_none() {
                continue;
            }
            let at = format!("{others} other thread(s), limit {limit:?}, at {step:?}");
            let stays = OwnedStoppedChild::new();
            let mut loses = LosesItsMainThread::with(others);
            let (stays_pid, pid) = (stays.id(), loses.program.id());
            let (fixture, root) = fixture(stays_pid);
            let listed = format!("{stays_pid}\n{pid}\n");
            std::fs::write(fixture.path().join("cgroup.procs"), listed).unwrap();
            let mut request = request(root);
            request.max_scan_pids = limit;
            let mut lost = step.is_none();
            if lost {
                loses.lose();
            }
            let mut collection = collect_with(
                request,
                &[],
                &HookRegistry::default(),
                policy(),
                &mut |now| {
                    if Some(now) == step && !std::mem::replace(&mut lost, true) {
                        loses.lose();
                    }
                },
            );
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
            let waiting: BTreeSet<_> = collection.waiting().map(|(pid, _)| pid).collect();
            let seen = |pid| collection.permit(pid).is_some() || waiting.contains(&pid);
            assert!(seen(stays_pid), "{at}");
            let left = collection.left();
            assert_eq!(seen(pid), left.headless == 0, "{at}");
            assert_eq!(left, LeftCounts { headless: left.headless, ..Default::default() }, "{at}");
            // Met without it, or losing it in the middle.
            let met_so = matches!(step, None | Some(CollectionStage::Traversed));
            // Its maps alone were read, before it lost it: it waits.
            let read_before = limit.is_some()
                && !met_so
                && !matches!(step, Some(CollectionStage::Begin | CollectionStage::Sweep));
            if others == 2 && read_before {
                assert!(seen(pid) || left.headless == 1, "{at}");
            } else if others == 2 {
                assert_eq!(left.headless, 1, "{at}");
                assert_eq!(collection.headless().map(|(pid, _)| pid).collect::<Vec<_>>(), [pid]);
            } else if met_so {
                assert_eq!(left.headless, 0, "{at}");
            }
        }
    }
}

/// `touch` on the file of the second of two programs is no exec.
#[test]
fn a_touched_program_file_costs_only_that_program_and_is_no_exec() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let (stays, other) = (OwnedStoppedChild::new(), LosesItsMainThread::with(1));
    let (stays_pid, pid) = (stays.id(), other.program.id());
    let (fixture, root) = fixture(stays_pid);
    std::fs::write(fixture.path().join("cgroup.procs"), format!("{stays_pid}\n{pid}\n")).unwrap();
    let file = std::fs::File::open(other._dir.path().join("worker")).unwrap();
    let request = request(root);
    let mut collection =
        collect_with(request, &[], &HookRegistry::default(), policy(), &mut |now| {
            if now == CollectionStage::Prepared {
                file.set_modified(std::time::UNIX_EPOCH).unwrap();
            }
        });
    let mut prepared = collection.eligible.clone();
    prepared.retain(|pid| collection.preparation(*pid).is_some_and(|it| it.check()));
    for pid in collection.eligible.clone().difference(&prepared) {
        collection.preparation_failed(*pid);
    }
    collection.sample_end(&prepared);
    assert_eq!(collection.left(), LeftCounts { touched: 1, ..Default::default() });
    assert!(collection.proves_its_share());
    assert!(collection.permit(stays_pid).is_some());
    assert!(collection.permit(pid).is_none());
    // Other places as well: another program, whose file got the old number.
    let member = collection.originals.get_mut(&pid).unwrap();
    member.places = member.places.map(|[code, end, stack]| [code, end, stack + 16]);
    let mut left = left::Left::default();
    assert!(left.is_out(member));
    assert_eq!(left.counts(), LeftCounts { replaced: 1, ..Default::default() });
}

/// Hidden places are the same for every program, so they prove no exec.
#[test]
fn hidden_places_say_nothing() {
    use scopekit_procfs::stat::ProgramPlaces;
    for (places, known) in [
        (ProgramPlaces::At([1, 2, 3, 4, 5]), Some([1, 2, 3])),
        (ProgramPlaces::Empty, Some([0; 3])),
        (ProgramPlaces::Hidden, None),
        (ProgramPlaces::Gone, None),
    ] {
        assert_eq!(left::known_places(places), known);
    }
}
