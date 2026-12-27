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
