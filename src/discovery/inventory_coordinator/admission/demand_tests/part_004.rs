/// One directory shown at two overlay mounts, as two containers of one image
/// show it; unmounted when dropped.
struct TwoViews(tempfile::TempDir);

impl TwoViews {
    fn new() -> Self {
        let views = Self(tempfile::tempdir().unwrap());
        for name in ["low", "empty", "one.so", "two.so"] {
            std::fs::create_dir(views.0.path().join(name)).unwrap();
        }
        let low = views.0.path().join("low");
        std::fs::copy("/bin/cat", low.join("cat")).unwrap();
        for name in ["one.so", "two.so"] {
            let layers = format!(
                "ro,lowerdir={}:{}",
                low.display(),
                views.0.path().join("empty").display()
            );
            let status = std::process::Command::new("mount")
                .args(["-t", "overlay", "overlay", "-o", &layers])
                .arg(views.0.path().join(name))
                .status()
                .unwrap();
            assert!(status.success(), "overlay mount: {status}");
        }
        views
    }

    /// A program stands for the library, as it has its own file mapped. Only a
    /// path with ".so" in it counts as a library.
    fn file(&self, view: &str) -> std::path::PathBuf {
        self.0.path().join(view).join("cat")
    }
}

impl Drop for TwoViews {
    fn drop(&mut self) {
        for name in ["one.so", "two.so"] {
            let _ = std::process::Command::new("umount")
                .arg(self.0.path().join(name))
                .status();
        }
    }
}

/// The hooks sit in a library under the number of one container, and the
/// caller maps it in the other one: its row belongs to the library that has
/// the hooks, not to one of its own whose calls nobody counts.
#[test]
#[ignore = "privileged: overlay mounts, asks the kernel which file is mapped"]
fn privileged_first_call_in_a_second_container_joins_the_hooked_library() {
    use crate::discovery::identity;
    let views = TwoViews::new();
    let mut caller = std::process::Command::new(views.file("two.so"))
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
    let (second, _) = lane_over_file(&views.file("two.so"), "demand-second-view");
    let (lane, object) = lane_over_file_with(&views.file("one.so"), "demand-first-view", |pins| {
        assert!(pins.absorb(second.subset().pins().clone()).is_empty());
        assert_eq!(identity::fold_newly_opened(pins).0, 1);
    });
    let hooked = lane.subset().pins().summary(object).unwrap().key;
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
