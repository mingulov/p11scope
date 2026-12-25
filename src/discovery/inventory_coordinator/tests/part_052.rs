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

/// Twenty-five counted calls of program 7, the first at `since_ns`, and what every
/// output then says of the program.
fn told_of_a_later_count(
    scene: &mut CaptureScene,
    caller: CallerId,
    since_ns: u64,
) -> (serde_json::Value, String, String) {
    let module = scene.coordinator.registry.edges().next().unwrap().module;
    let registry = &mut scene.coordinator.registry;
    let key = registry.module(module).unwrap().key.clone();
    registry.note_counted_use(caller, &key, 25, since_ns, since_ns + 9, 0);
    registry.note_coverage(caller, &key, CoverageNote::Counted { since_ns });
    registry.publish();
    early_calls_told(scene)
}

/// A pass that scanned program 7 completely, with or without the library.
fn scan_completely(scene: &mut CaptureScene, with_library: bool, began_ns: u64) {
    let caller = scene.coordinator.adapter.live_id(7).unwrap();
    let record = scene.coordinator.adapter.record(caller).unwrap();
    let generation = crate::inspect_system::MemberGeneration {
        start_time: record.start_time,
        exe: record.exe.clone(),
    };
    let path = scene.path.clone();
    let paths: &[&std::path::Path] = if with_library { &[&path] } else { &[] };
    let mut catalog = capture_catalog(&scene.pins, paths, 7, Some(generation.clone()));
    catalog.processes[0].complete_scan = Some(crate::inspect_system::CompleteMemberScan::scripted(
        generation,
        began_ns + 5,
        began_ns + 6,
    ));
    scene
        .coordinator
        .project_catalog(&catalog, &scene.verdicts, began_ns);
    scene.coordinator.registry.publish();
}

const MAY_BE_MISSING: &str = "calls before the watch started may be missing";
/// One second after the boot, in the clock of the records.
const PROBES_SET_NS: u64 = 1_000_000_000;
/// Half a second after the boot, in clock ticks.
const STARTED_BEFORE: u64 = 50;
/// Long after the boot, whatever time the machine has slept.
const STARTED_AFTER: u64 = 1 << 40;

/// The program ran before the probes were set and was seen with the library
/// only later: nothing says when it loaded it, so calls may be missing, and
/// the row says that. A scan before the probes that did not show the library,
/// or a later one that did, does not change it. The twins, where the row has
/// nothing to add: the program started later, or a complete scan that began
/// after the probes were set did not show the library yet.
#[test]
fn a_program_that_may_have_called_before_the_probes_says_so() {
    for (start_tick, empty_scan_ns, may_be_missing) in [
        (STARTED_BEFORE, None, true),
        (STARTED_BEFORE, Some(PROBES_SET_NS - 100), true),
        (STARTED_AFTER, None, false),
        (STARTED_BEFORE, Some(PROBES_SET_NS + 100), false),
    ] {
        let case = format!("started {start_tick}, scanned without it {empty_scan_ns:?}");
        let mut scene = CaptureScene::new(2);
        scene.source.spawn(7, start_tick);
        let caller = scene
            .coordinator
            .adapter
            .admit(7, ImageAuthority::ScanPinned, 40)
            .unwrap();
        scene
            .coordinator
            .begin_capture_coverage(CaptureScopeCoverage::System);
        scene.attach_all(PROBES_SET_NS, ScopeCustody::System);
        if let Some(began_ns) = empty_scan_ns {
            scan_completely(&mut scene, false, began_ns);
        }
        scan_completely(&mut scene, true, PROBES_SET_NS + 1_000);
        scan_completely(&mut scene, true, PROBES_SET_NS + 2_000);
        let (coverage, concise, verbose) =
            told_of_a_later_count(&mut scene, caller, PROBES_SET_NS + 3_000);
        assert_eq!(coverage["state"], "counted", "{case}");
        assert!(coverage["uncounted_before_ns"].is_null(), "{case}");
        assert_eq!(
            coverage["maybe_uncounted_before_ns"].as_u64(),
            may_be_missing.then_some(PROBES_SET_NS),
            "{case}"
        );
        assert_eq!(
            concise.matches(MAY_BE_MISSING).count(),
            usize::from(may_be_missing),
            "{case}: {concise}"
        );
        assert_eq!(verbose.contains(MAY_BE_MISSING), may_be_missing, "{case}");
        assert!(!verbose.contains(EARLY_CALLS), "{case}: {verbose}");

        scene.source.kill(7);
        let ended_ns = PROBES_SET_NS + 9_000;
        scene.coordinator.adapter.reconcile(
            &BTreeSet::new(),
            &mut |_| ImageAuthority::ScanPinned,
            ended_ns,
        );
        scene
            .coordinator
            .registry
            .retire_caller(caller, "exited".into(), ended_ns);
        scene.coordinator.commit_batch(false).unwrap();
        scene.coordinator.note_rendered_callers(&[caller]);
        let folded = scene
            .coordinator
            .retire_rendered_callers(ended_ns + 1, None);
        assert_eq!(folded.retired, 1, "{case}");
        let document = crate::inventory::render_json(&scene.coordinator, "test", 0, 1_000, 1);
        let total = &document["modules"][0]["departed_use"]["entries"]["coverage"];
        assert_eq!(total["mapped_before_watch"], 0, "{case}");
        assert_eq!(
            total["maybe_mapped_before_watch"],
            u64::from(may_be_missing),
            "{case}"
        );
        assert_eq!(
            total["maybe_uncounted_before_max_ns"].as_u64(),
            may_be_missing.then_some(PROBES_SET_NS),
            "{case}"
        );
        let presentation = crate::inventory_present::Presentation::capture(
            &scene.coordinator,
            "test",
            0,
            1_000,
            1,
        );
        let text = crate::inventory_present::render_snapshot_with_verbosity(
            &presentation,
            crate::cli::TextVerbosity::Concise,
        );
        assert_eq!(
            text.matches("calls before the watch started may be missing for 1 of 1 programs")
                .count(),
            usize::from(may_be_missing),
            "{case}: {text}"
        );
    }
}

/// Programs of one library share one line, whichever they are.
#[test]
fn missing_and_perhaps_missing_calls_share_one_line() {
    use crate::inventory_present::early_windows_label;
    assert_eq!(early_windows_label(0, 0, 4), None);
    assert_eq!(
        early_windows_label(2, 1, 4).unwrap(),
        "2 of 4 mappings predate the watch, earlier calls are not counted, and may be missing \
         for 1 more"
    );
}
