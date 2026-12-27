/// The hooks sit in a library under the number of one container, and the
/// caller maps it in the other one: its row belongs to the library that has
/// the hooks, not to one of its own whose calls nobody counts.
#[test]
#[ignore = "privileged: overlay mounts, asks the kernel which file is mapped"]
fn privileged_first_call_in_a_second_container_joins_the_hooked_library() {
    use crate::discovery::identity;
    use crate::fixture_guard::TwoViews;
    let views = TwoViews::of(std::path::Path::new("/bin/cat"), "cat");
    // A program stands for the library, as it has its own file mapped.
    let mut caller = std::process::Command::new(views.at("two.so", "cat"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .die_with_parent()
        .spawn()
        .unwrap();
    // It answers once it has loaded all of its own libraries.
    let mut input = caller.stdin.take().unwrap();
    std::io::Write::write_all(&mut input, b"x").unwrap();
    std::io::Read::read_exact(caller.stdout.as_mut().unwrap(), &mut [0]).unwrap();
    let pid = caller.id();
    let (second, _) = lane_over_file(&views.at("two.so", "cat"), "demand-second-view");
    let (lane, _) =
        lane_over_file_with(&views.at("one.so", "cat"), "demand-first-view", |pins| {
            assert!(pins.absorb(second.subset().pins().clone()).is_empty());
            assert_eq!(identity::fold_newly_opened(pins).0, 1);
        });
    // The scan names the file as maps do for the hooked view. Before Linux 6.8
    // that is the file below the overlay, not the number `stat` shows.
    let hooked = scopekit_identity::file::probe::kernel_maps_key_for(
        &std::fs::File::open(views.at("one.so", "cat")).unwrap(),
        &mut scopekit_heldfile::UnboundedProbeBudget,
    )
    .expect("the kernel shows the mapping");
    let mut coordinator = coordinator_for_demand();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(pid, 11, 1, SLOT, now)]);
    let admission =
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    drop(input);
    caller.wait().unwrap();
    coordinator.registry_mut().publish();
    assert_eq!(coordinator.registry().gaps(), []);
    assert!(admission.outcomes.is_empty(), "{:?}", admission.outcomes);
    let edge = coordinator
        .registry()
        .edges_of(admission.attempted[0].caller())
        .next()
        .unwrap();
    let ModuleKey::Physical {
        dev_major,
        dev_minor,
        ino,
        ..
    } = &coordinator.registry().module(edge.module).unwrap().key
    else {
        panic!("a mapped file has numbers");
    };
    assert_eq!(
        (*dev_major, *dev_minor, *ino),
        (hooked.device.major, hooked.device.minor, hooked.inode)
    );
}

/// The binder's picks of one step may not reach every caller, as one with
/// several libraries takes several. Who was not reached comes first in the
/// next step, with no try used up and no call given up. One that the binder
/// refused had its turn: it waits for the next quantum.
#[test]
fn demand_callers_the_step_did_not_reach_keep_their_turn() {
    let mut coordinator = coordinator_for_demand();
    coordinator.admission.bindings = 1;
    let attempted = |pid, cookie, caller| AttemptedDemand {
        entry: entry_for(pid, cookie, 0, 1),
        caller: CallerId(caller),
    };
    let outcomes = coordinator.note_demand_binder_verdicts(
        NativeDomainId::mint(),
        vec![attempted(50, 11, 0), attempted(51, 12, 1)],
        &[
            (
                CallerId(0),
                DemandBindVerdict::PrepareFailed { deferral: true },
            ),
            (CallerId(1), DemandBindVerdict::NotReached),
        ],
    );
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, DemandOutcome::Deferred { .. }))
    );
    let queue = &mut coordinator.admission.queue;
    assert_eq!((queue[0].pid, queue[0].attempts), (51, 0));
    assert_eq!((queue[1].pid, queue[1].attempts), (50, 1));
    assert!(coordinator.demand_callers_wait());
    coordinator.admission.queue.pop_front();
    assert!(!coordinator.demand_callers_wait());
    // Nobody is tried again in this quantum, and it can move on.
    let lane = lane_for_demand();
    let raw = RawJointQuantum::scripted_for_test(Vec::new());
    coordinator.admission.binding = Some(raw.h0_identity());
    let step =
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    assert_eq!(
        step.outcomes,
        [DemandOutcome::Deferred {
            pid: 50,
            slot: SLOT,
            calls: 2,
        }]
    );
}
