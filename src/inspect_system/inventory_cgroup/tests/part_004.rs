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
