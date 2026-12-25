// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

/// What every output says of the one program of a scene: the JSON coverage of
/// its row, and the short and the long text.
fn early_calls_told(scene: &CaptureScene) -> (serde_json::Value, String, String) {
    use crate::inventory_present::{Presentation, render_snapshot_with_verbosity};
    let document = crate::inventory::render_json(&scene.coordinator, "test", 0, 1_000, 1);
    let presentation = Presentation::capture(&scene.coordinator, "test", 0, 1_000, 1);
    let text = |verbosity| render_snapshot_with_verbosity(&presentation, verbosity);
    (
        document["edges"][0]["entries"]["coverage"].clone(),
        text(crate::cli::TextVerbosity::Concise),
        text(crate::cli::TextVerbosity::Verbose),
    )
}

/// A scene whose program 7 is known since 40.
fn early_calls_scene() -> (CaptureScene, CallerId) {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 40)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    (scene, caller)
}

/// Nine calls of the program are counted, the first at 210.
fn count_nine(scene: &mut CaptureScene, caller: CallerId) {
    let module = scene
        .coordinator
        .registry
        .edges()
        .next()
        .expect("the program maps the library")
        .module;
    let key = scene
        .coordinator
        .registry
        .module(module)
        .unwrap()
        .key
        .clone();
    let registry = &mut scene.coordinator.registry;
    registry.note_counted_use(caller, &key, 9, 210, 400, 0);
    registry.note_coverage(caller, &key, CoverageNote::Counted { since_ns: 210 });
    registry.publish();
}

const EARLY_CALLS: &str = "before the watch started, earlier calls are not counted";

/// The program was seen with the library at 50 and the probes were set at
/// 100: its calls of the time between are in no row, so the row says so.
#[test]
fn a_counted_row_names_the_calls_made_before_the_probes_were_set() {
    let (mut scene, caller) = early_calls_scene();
    scene.project(7, 50);
    scene.coordinator.registry.publish();
    scene.attach_all(100, ScopeCustody::System);
    scene.project(7, 200);
    count_nine(&mut scene, caller);
    let (coverage, concise, verbose) = early_calls_told(&scene);
    assert_eq!(coverage["state"], "counted");
    assert_eq!(coverage["since_ns"], 210, "the first counted call stays");
    assert_eq!(coverage["uncounted_before_ns"], 100);
    let line = concise
        .lines()
        .find(|line| line.contains("9 entries observed"))
        .unwrap_or_else(|| panic!("no line for the row:\n{concise}"));
    assert!(
        line.contains(&format!("; mapped at least 50ns {EARLY_CALLS}")),
        "{line}"
    );
    assert!(verbose.contains(EARLY_CALLS), "{verbose}");
}

/// The healthy twins: the program was seen with the library only after the
/// probes were set. The pass that saw it may have begun before (50 < 100),
/// which proves nothing.
#[test]
fn a_library_seen_only_after_its_probes_were_set_has_no_uncounted_time() {
    for pass_began_ns in [50, 100, 150] {
        let (mut scene, caller) = early_calls_scene();
        scene.attach_all(100, ScopeCustody::System);
        scene.project(7, pass_began_ns);
        scene.coordinator.registry.publish();
        // Without a call: "no use" has nothing to add either.
        let (coverage, concise, verbose) = early_calls_told(&scene);
        assert_eq!(coverage["state"], "watched_no_use");
        assert!(coverage["uncounted_before_ns"].is_null(), "{coverage}");
        assert!(!concise.contains(EARLY_CALLS), "{concise}");
        assert!(!verbose.contains(EARLY_CALLS), "{verbose}");

        count_nine(&mut scene, caller);
        let (coverage, concise, verbose) = early_calls_told(&scene);
        assert_eq!(coverage["state"], "counted");
        assert!(coverage["uncounted_before_ns"].is_null(), "{coverage}");
        assert!(!concise.contains(EARLY_CALLS), "{concise}");
        assert!(!verbose.contains(EARLY_CALLS), "{verbose}");
    }
}

/// One of two probes was set before the program was seen, the other after:
/// the time ends with the last one, and only some calls are missing.
#[test]
fn a_library_with_a_probe_still_to_be_set_misses_some_calls() {
    let (mut scene, caller) = early_calls_scene();
    let endpoints = scene.delta.endpoints.clone();
    scene.delta.endpoints.truncate(1);
    scene.attach_all(30, ScopeCustody::System);
    scene.project(7, 50);
    scene.coordinator.registry.publish();
    scene.delta.endpoints = endpoints[1..].to_vec();
    scene.attach_all(300, ScopeCustody::System);
    count_nine(&mut scene, caller);
    let (coverage, concise, _) = early_calls_told(&scene);
    assert_eq!(coverage["uncounted_before_ns"], 300);
    assert!(
        concise.contains("before the watch started, some earlier calls are not counted"),
        "{concise}"
    );
}

/// An ended program's row goes into the total of its library: the total
/// keeps what the row said, and says nothing the row did not.
#[test]
fn the_total_of_ended_programs_keeps_the_uncounted_time() {
    for early in [true, false] {
        let (mut scene, caller) = early_calls_scene();
        if early {
            scene.project(7, 50);
            scene.coordinator.registry.publish();
        }
        scene.attach_all(100, ScopeCustody::System);
        scene.project(7, 200);
        scene.coordinator.registry.publish();
        count_nine(&mut scene, caller);
        scene.source.kill(7);
        scene.coordinator.adapter.reconcile(
            &BTreeSet::new(),
            &mut |_| ImageAuthority::ScanPinned,
            800,
        );
        scene
            .coordinator
            .registry
            .retire_caller(caller, "exited".into(), 800);
        scene.coordinator.commit_batch(false).unwrap();
        scene.coordinator.note_rendered_callers(&[caller]);
        let folded = scene.coordinator.retire_rendered_callers(900, None);
        assert_eq!(folded.retired, 1, "the ended program's row folds");
        let document = crate::inventory::render_json(&scene.coordinator, "test", 0, 1_000, 1);
        let entries = &document["modules"][0]["departed_use"]["entries"];
        assert_eq!(entries["count"], 9);
        assert_eq!(entries["coverage"]["mapped_before_watch"], u64::from(early));
        assert_eq!(
            entries["coverage"]["uncounted_before_max_ns"].as_u64(),
            early.then_some(100)
        );
        let presentation = crate::inventory_present::Presentation::capture(
            &scene.coordinator,
            "test",
            0,
            1_000,
            1,
        );
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            let text =
                crate::inventory_present::render_snapshot_with_verbosity(&presentation, verbosity);
            assert_eq!(
                text.contains("1 of 1 mappings predate the watch, earlier calls are not counted"),
                early,
                "{text}"
            );
        }
    }
}
