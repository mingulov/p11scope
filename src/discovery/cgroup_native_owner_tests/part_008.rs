
// Order of the steps and releases of preparation, for a new owner and
// for the refresh of an owned one. One line per event, guard
// observations included.

struct TracedAcquisition(SharedAcquisition);

impl ImageAcquisition for TracedAcquisition {
    fn acquisition_domain(&self) -> NativeDomainId {
        self.0.acquisition_domain()
    }

    fn acquire_caller_image(
        &mut self,
        original: &Arc<PidPin>,
        window: crate::attach::capture::ReadWindow,
    ) -> anyhow::Result<crate::attach::capture::CallerImageObservation> {
        step_trace_test::step("observe").map_err(anyhow::Error::msg)?;
        self.0.acquire_caller_image(original, window)
    }
}

impl ScopedNativeScene {
    /// Prepare the owned child alone, as a pass would, with `fail`
    /// refused. Returns whether a handle was staged, the order of
    /// events and the callers to suspend.
    fn traced_preparation(
        &mut self,
        refresh: bool,
        fail: &[&'static str],
        stopped: bool,
    ) -> (bool, Vec<String>, BTreeSet<CallerId>) {
        let control = CollectionControl::new(None);
        let collection = self
            .coordinator
            .cgroup_collector(
                std::mem::take(&mut self.state),
                CgroupWalkLimits::default(),
                control.clone(),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        let pid = self.child_id();
        let generation = collection.preparation(pid).unwrap().generation().clone();
        let work = collection.work();
        if stopped {
            control.cancel();
        }
        let candidates = vec![(pid, self.caller, generation)];
        let mut acquisition =
            TracedAcquisition(self.acquisition.clone().expect("scripted handle"));
        let mut invalidated = BTreeSet::new();
        let coordinator = &mut self.coordinator;
        let (staged, order) = step_trace_test::record(fail, || {
            if refresh {
                coordinator.prepare_scoped_native_refreshes(
                    candidates,
                    &work,
                    &mut acquisition,
                    &mut invalidated,
                )
            } else {
                coordinator.prepare_scoped_native_owners(candidates, &work, &mut acquisition)
            }
        });
        let was_staged = !staged.is_empty();
        for one in staged {
            step_trace_test::record(&[], || {
                if refresh {
                    coordinator.release_staged_native_refresh(one);
                } else {
                    coordinator.abandon_staged_native_owner(
                        one.caller,
                        one.pid,
                        one.owner,
                        Some(&one.lease),
                        "released by the test",
                    );
                }
            });
        }
        (was_staged, order, invalidated)
    }
}

/// Every step that can refuse, the events up to the refusal, and the
/// words after "forced" that a user reads.
fn refusals() -> [(&'static str, &'static [&'static str]); 8] {
    const LEASE: &[&str] = &["observe", "lease"];
    const WINDOW: &[&str] = &["observe", "lease", "window"];
    const CHECKPOINT: &[&str] = &["observe", "lease", "window", "checkpoint", "finish_window"];
    const SCAN: &[&str] = &[
        "observe", "lease", "window", "checkpoint", "scan", "finish_scan", "finish_window",
    ];
    const FINISH_WINDOW: &[&str] = &[
        "observe", "lease", "window", "checkpoint", "scan", "observe", "observe", "finish_scan",
        "finish_window",
    ];
    const RECONCILE: &[&str] = &[
        "observe", "lease", "window", "checkpoint", "scan", "observe", "observe", "finish_scan",
        "finish_window", "reconcile",
    ];
    const PREFLIGHT: &[&str] = &[
        "observe", "lease", "window", "checkpoint", "scan", "observe", "observe", "finish_scan",
        "finish_window", "reconcile", "observe", "observe", "preflight",
    ];
    [
        ("lease", LEASE),
        ("window", WINDOW),
        ("checkpoint", CHECKPOINT),
        ("scan", SCAN),
        ("finish_scan", FINISH_WINDOW),
        ("finish_window", FINISH_WINDOW),
        ("reconcile", RECONCILE),
        ("preflight", PREFLIGHT),
    ]
}

const PREPARED: &[&str] = &[
    "observe", "lease", "window", "checkpoint", "scan", "observe", "observe", "finish_scan",
    "finish_window", "reconcile", "observe", "observe", "preflight", "guard_release",
];

fn order(parts: &[&[&str]]) -> Vec<String> {
    parts.concat().iter().map(|event| event.to_string()).collect()
}

#[test]
fn cgroup_native_owner_preparation_releases_in_order_at_every_step() {
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=100).map(|generation| (generation, 41, 1)).collect();
    scene.set_scripted_acquisition(&script);
    let gap = |words: &str| format!("gap {ACTIVATION_REFUSED_SUBJECT}: {words}");

    let (staged, events, _) = scene.traced_preparation(false, &[], false);
    assert!(staged);
    assert_eq!(events, order(&[&["provision"], PREPARED]));

    let (staged, events, _) = scene.traced_preparation(false, &[], true);
    assert!(!staged);
    assert_eq!(events, order(&[]), "a stopped pass starts nothing");

    let (_, events, _) = scene.traced_preparation(false, &["provision"], false);
    assert_eq!(
        events,
        [
            "provision".to_string(),
            gap("staged owner provision failed: forced provision"),
        ]
    );

    let (_, events, _) = scene.traced_preparation(false, &["observe"], false);
    let mut expected = order(&[&["provision", "observe"]]);
    expected.push(gap("fresh image observation unavailable: forced observe"));
    expected.push("release_owner".into());
    assert_eq!(events, expected);

    let words = [
        "staged scan lease unavailable",
        "staged scan window unavailable",
        "staged scan checkpoint unavailable",
        "staged owner scan failed",
        "staged scan finish failed",
        "staged scan window finish failed",
        "staged reconciliation preparation failed",
        "staged reconciliation preflight failed",
    ];
    for ((step, reached), words) in refusals().into_iter().zip(words) {
        let (staged, events, _) = scene.traced_preparation(false, &[step], false);
        assert!(!staged, "{step}");
        let mut expected = order(&[&["provision"], reached, &["guard_release"]]);
        expected.push(gap(&format!("{words}: forced {step}")));
        if step != "lease" {
            expected.push("release_lease".into());
        }
        expected.push("release_owner".into());
        assert_eq!(events, expected, "{step}");
    }

    // A release that fails is named too, and the next one still runs.
    let (_, events, _) =
        scene.traced_preparation(false, &["preflight", "release_lease", "release_owner"], false);
    assert_eq!(
        events[events.len() - 5..],
        [
            gap("staged reconciliation preflight failed: forced preflight"),
            "release_lease".into(),
            gap("staged scan lease release failed: forced release_lease"),
            "release_owner".into(),
            gap("staged owner release failed: forced release_owner"),
        ]
    );
    assert_eq!(staged_counts(&scene), (0, 0, 0));
}

#[test]
fn cgroup_native_owner_refresh_preparation_releases_in_order_at_every_step() {
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=100).map(|generation| (generation, 41, 1)).collect();
    scene.set_scripted_acquisition(&script);
    scene.commit_membership_pass(false);
    assert!(scene.coordinator.owner_of(scene.caller).is_some());
    let gap = |words: &str| format!("gap native owner refresh refused: {words}");
    const BEGUN: &[&str] = &["request_refresh", "begin_refresh"];

    let (staged, events, invalidated) = scene.traced_preparation(true, &[], false);
    assert!(staged);
    assert_eq!(events, order(&[BEGUN, PREPARED]));
    assert!(invalidated.is_empty());

    let (staged, events, _) = scene.traced_preparation(true, &[], true);
    assert!(!staged);
    assert_eq!(events, order(&[]), "a stopped pass starts nothing");

    for (step, reached, words) in [
        ("request_refresh", &BEGUN[..1], "scoped owner refresh request failed"),
        ("begin_refresh", BEGUN, "scoped owner refresh begin failed"),
    ] {
        let (_, events, _) = scene.traced_preparation(true, &[step], false);
        let mut expected = order(&[reached]);
        expected.push(gap(&format!("{words}: forced {step}")));
        expected.extend(order(&[&["abandon_refresh", "image_changed"]]));
        assert_eq!(events, expected, "{step}");
    }

    let (_, events, _) = scene.traced_preparation(true, &["observe"], false);
    let mut expected = order(&[BEGUN, &["observe"]]);
    expected.push(gap("scoped owner refresh observation unavailable: forced observe"));
    expected.extend(order(&[&["abandon_refresh", "image_changed"]]));
    assert_eq!(events, expected);

    let words = [
        "scoped owner refresh lease unavailable",
        "scoped owner refresh window unavailable",
        "scoped owner refresh checkpoint unavailable",
        "scoped owner refresh scan failed",
        "scoped owner refresh scan finish failed",
        "scoped owner refresh window finish failed",
        "scoped owner refresh preparation failed",
        "scoped owner refresh preflight failed",
    ];
    for ((step, reached), words) in refusals().into_iter().zip(words) {
        let (staged, events, invalidated) = scene.traced_preparation(true, &[step], false);
        assert!(!staged, "{step}");
        let mut expected = order(&[BEGUN, reached, &["guard_release"]]);
        expected.push(gap(&format!("{words}: forced {step}")));
        expected.push("abandon_refresh".into());
        if step != "lease" {
            expected.push("release_lease".into());
        }
        expected.push("image_changed".into());
        assert_eq!(events, expected, "{step}");
        assert!(invalidated.is_empty(), "{step}");
    }

    // A failed release is named, and an ended image still suspends.
    let (_, events, invalidated) = scene.traced_preparation(
        true,
        &["preflight", "release_lease", "image_changed"],
        false,
    );
    assert_eq!(
        events[events.len() - 5..],
        [
            gap("scoped owner refresh preflight failed: forced preflight"),
            "abandon_refresh".into(),
            "release_lease".into(),
            gap("scoped owner refresh abandon failed: forced release_lease"),
            "image_changed".into(),
        ]
    );
    assert_eq!(invalidated, BTreeSet::from([scene.caller]));
}
