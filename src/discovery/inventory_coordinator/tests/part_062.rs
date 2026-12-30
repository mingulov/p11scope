// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

/// In a cgroup a quiet library reads unknown, because membership is not
/// proven. The time of its last hook is known all the same: a program that had
/// it before then could have called it, and nothing counts those calls. The
/// twin, where the program began after the hooks, misses nothing.
#[test]
fn a_quiet_library_of_a_cgroup_hooked_late_is_partial() {
    for (start_tick, partial) in [(STARTED_BEFORE, true), (STARTED_AFTER, false)] {
        let mut scene = CaptureScene::new(2);
        scene.source.spawn(7, start_tick);
        let caller = scene
            .coordinator
            .adapter
            .admit(7, ImageAuthority::ScanPinned, 40)
            .unwrap();
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::Cgroup);
        // The watch began before this library was there.
        scene.coordinator.note_all_hooked(Some(PROBES_SET_NS / 2));
        // The twin began after the hooks, so no pass saw it before them.
        if partial {
            scene.project(7, PROBES_SET_NS - 100);
            scene.coordinator.commit_batch(false).unwrap();
        }
        scene.attach_all(PROBES_SET_NS, ScopeCustody::CgroupHeld);
        scene.project(7, PROBES_SET_NS + 1_000);
        scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            scene.coverage(caller),
            UseCoverage::Unknown(UnknownReason::ScopeMembershipUnproven)
        );
        let (_, concise, _) = early_calls_told(&scene);
        assert_eq!(
            concise.contains("a library was used before it was hooked"),
            partial,
            "started {start_tick}: {concise}"
        );
        assert_eq!(
            concise.contains("coverage: complete"),
            !partial,
            "started {start_tick}: {concise}"
        );
    }
}

/// No reason for an unknown usage hides what the hook times say: each of them
/// misses the calls a program could make before its hooks, and none misses
/// anything for a program that began after them. Without hooks there is no
/// time, and the row that says why stands for itself.
#[test]
fn every_unknown_usage_keeps_what_the_hook_times_say() {
    let reasons = [
        UnknownReason::ScanOnly,
        UnknownReason::NotAdmitted,
        UnknownReason::NotAttached,
        UnknownReason::AttachFailed,
        UnknownReason::IdentityUnavailable,
        UnknownReason::ScopeMembershipUnproven,
        UnknownReason::CapacityLimited("endpoints"),
        UnknownReason::Loss("lost".into()),
        UnknownReason::RetiredBeforeCoverage,
        UnknownReason::UseBeforeAdmission,
        UnknownReason::CallerExitedBeforeMatch,
        UnknownReason::PendingFirstUse,
        UnknownReason::Uncounted("full".into()),
    ];
    assert_eq!(reasons.len(), UnknownReason::CODES.len());
    let (mut scene, _) = early_calls_scene(STARTED_BEFORE);
    scene.attach_all(PROBES_SET_NS, ScopeCustody::System);
    scene.project(7, PROBES_SET_NS + 1_000);
    scene.coordinator.commit_batch(false).unwrap();
    let edge = scene.coordinator.registry.edges().next().unwrap();
    for reason in reasons {
        let coverage = UseCoverage::Unknown(reason);
        let of = |hooked_ns, later: bool| {
            EarlierCalls::of(&coverage, edge, Some(PROBES_SET_NS / 2), hooked_ns, |_| later)
        };
        assert!(of(Some(PROBES_SET_NS), false).is_some(), "{coverage:?}");
        assert_eq!(of(Some(PROBES_SET_NS), true), None, "{coverage:?}");
        assert_eq!(of(None, false), None, "{coverage:?}");
    }
}
