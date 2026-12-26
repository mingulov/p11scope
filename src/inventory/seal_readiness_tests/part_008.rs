// One judgement and one deadline for all files of a lane start, and one named
// row for every library that was asked for and is not in the lane.

use crate::discovery::engine::inventory_coordinator::semantics::{NotTracked, StartFiles};

fn at_start(action: impl FnOnce() + 'static) {
    seal_startup_test::queue_start_hook(Box::new(action));
}

/// A new ctime, the same bytes. The kernel can give two quick changes one time.
fn touch(path: &str) {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let ctime = || {
        let file = std::fs::metadata(path).unwrap();
        (file.ctime(), file.ctime_nsec())
    };
    let before = ctime();
    while ctime() == before {
        let mode = std::fs::metadata(path).unwrap().permissions().mode() ^ 0o100;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

/// The rows of the libraries that the start went on without.
fn named_rows(coordinator: &mut InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    let mut rows: Vec<_> = [
        super::SCAN_SEAL_PENDING_SUBJECT,
        super::SCAN_SEAL_ORDINARY_PENDING_SUBJECT,
    ]
    .into_iter()
    .flat_map(|subject| gaps_for_subject(coordinator, subject))
    .map(|gap| gap.1)
    .collect();
    rows.sort();
    rows
}

fn start_for_keys(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scan_subset: bool,
) -> Option<crate::inventory_semantics::AttestedSemanticLane> {
    start_semantic_lane(
        coordinator,
        &Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
        true,
        scan_subset,
        None,
    )
}

/// Admits every library of `sources`, as the settle does when all stayed.
fn admit_all(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    sources: &(
        Vec<crate::discovery::identity::ReconciledModule>,
        crate::discovery::identity::PinnedObjects,
    ),
) {
    let (modules, pins) = sources;
    let admitted = modules.iter().map(|module| {
        let path = pins.summary(module.object).unwrap().path.to_string();
        (pins.content_key(module.object).unwrap(), path)
    });
    coordinator.set_scan_mint_admission(Some(admitted.collect()));
    coordinator.note_scan_mint_requested();
    coordinator.set_scan_mint_sources_for_test(sources.clone());
}

/// One manifest's file is still read again when that of another one, already
/// found proven, gets other bytes. The library that goes is named.
#[test]
fn a_manifest_library_that_changes_during_the_wait_is_named() {
    let slow = ProviderFixture::new();
    let changing = ProviderFixture::new();
    let mut coordinator = coordinator();
    coordinator.set_semantic_manifests(vec![changing.write_manifest(), slow.write_manifest()]);
    let (slow_path, changing_path) = (
        slow.manifest.module_path.clone(),
        changing.manifest.module_path.clone(),
    );
    let rewritten = changing_path.clone();
    let clock = crate::clock::posed::pose();
    let pauses = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = pauses.clone();
    let (lane, pins) = seal_startup_test::with_start_queue(
        Vec::new(),
        vec![Err(FILE_REFUSED), Ok(tracking_lane())],
        || {
            at_start(move || {
                touch(&slow_path);
                // Each touch in a pause of the wait begins the reading anew.
                crate::clock::posed::meanwhile(move || {
                    let step = counted.get();
                    counted.set(step + 1);
                    if step < 60 {
                        touch(&slow_path);
                    }
                    if step == 20 {
                        std::fs::write(&rewritten, b"other bytes").unwrap();
                    }
                });
            });
            let lane = start_for_keys(&mut coordinator, false);
            (lane, seal_startup_test::take_start_pins())
        },
    );
    drop(clock);
    assert!(pauses.get() > 20, "the wait was long enough: {}", pauses.get());
    assert!(lane.is_some_and(|lane| !lane.startup_failed()));
    assert_eq!(paths_in(pins.last().unwrap()), sorted_paths(&[&slow]));
    assert_eq!(
        named_rows(&mut coordinator),
        vec![super::scan_seal_left_out_reason(
            &changing_path,
            NotTracked::Changed
        )]
    );
}

/// A btrfs snapshot of a library has its inode number, size and bytes. When
/// one of the two changes, only that one goes, under its own path.
#[test]
fn a_snapshot_stays_when_its_original_changes() {
    let changing = ProviderFixture::new();
    let snapshot = ProviderFixture::new();
    let sources = real_scan_modules(&[&changing, &snapshot]);
    let (changing_id, snapshot_id) = (sources.0[0].object, sources.0[1].object);
    let mut coordinator = coordinator();
    let pins = crate::discovery::identity::snapshot_test::with_snapshot(
        &sources.1,
        changing_id,
        snapshot_id,
        || {
            admit_all(&mut coordinator, &sources);
            seal_startup_test::with_start_queue(
                Vec::new(),
                vec![Err(FILE_REFUSED), Ok(tracking_lane())],
                || {
                    rewrite_at_start(&changing);
                    assert!(start_for_keys(&mut coordinator, true).is_some());
                    seal_startup_test::take_start_pins()
                },
            )
        },
    );
    assert_eq!(paths_in(pins.last().unwrap()), sorted_paths(&[&snapshot]));
    assert_eq!(
        named_rows(&mut coordinator),
        vec![super::scan_seal_left_out_reason(
            &changing.manifest.module_path,
            NotTracked::Changed
        )]
    );
}

/// The start gave up on a file that was read again, and by now it is proven:
/// the same start, with keys and sizes, is made once more.
#[test]
fn a_start_refused_for_a_file_that_is_proven_again_is_made_once_more() {
    let library = ProviderFixture::new();
    let sources = real_scan_modules(&[&library]);
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    admit_all(&mut coordinator, &sources);
    let journals = seal_startup_test::with_start_queue(
        Vec::new(),
        vec![Err(FILE_REFUSED), Ok(tracking_lane())],
        || {
            let path = library.manifest.module_path.clone();
            at_start(move || touch(&path));
            assert!(start_for_keys(&mut coordinator, true).is_some());
            seal_startup_test::take_start_journals()
        },
    );
    assert_eq!(journals, vec![Some(true); 2]);
    assert!(named_rows(&mut coordinator).is_empty());
    for subject in ["key sizes unavailable", "key operations unavailable"] {
        let gaps = gaps_for_subject(&mut coordinator, subject);
        assert!(gaps.is_empty(), "{subject}: {gaps:?}");
    }
}

/// Libraries that change one after another, one with each try, do not hold the
/// start: its tries end soon after its time. When all of them were refused,
/// there is no lane.
#[test]
fn libraries_that_change_one_after_another_do_not_hold_the_start() {
    let clock = crate::clock::posed::pose();
    let healthy = ProviderFixture::new();
    let changing: Vec<_> = (0..20).map(|_| ProviderFixture::new()).collect();
    let all: Vec<_> = std::iter::once(&healthy).chain(&changing).collect();
    let mut coordinator = coordinator();
    admit_all(&mut coordinator, &real_scan_modules(&all));
    let load = std::time::Duration::from_secs(1);
    let refused = || (0..20).map(|_| Err(FILE_REFUSED));
    let began = crate::clock::now();
    let (lane, journals) =
        seal_startup_test::with_start_queue(Vec::new(), refused().collect(), || {
            for fixture in &changing {
                let path = fixture.manifest.module_path.clone();
                at_start(move || {
                    crate::clock::sleep(load);
                    std::fs::write(path, b"other bytes").unwrap();
                });
            }
            let lane = start_for_keys(&mut coordinator, true);
            (lane, seal_startup_test::take_start_journals())
        });
    let took = crate::clock::elapsed(&began);
    drop(clock);
    // The first load, the time of the start with one load that it still
    // allowed, the last try, and one load of the ordinary start.
    let limit = super::START_FILES_TIME + 4 * load;
    assert!(took <= limit, "{took:?}, {journals:?}");
    assert_eq!(journals.last(), Some(&None), "{journals:?}");
    assert!(lane.is_none_or(|lane| lane.startup_failed()));
}

/// A start for keys and sizes over three libraries, on a posed clock: the
/// second try tracks the healthy one alone, with sizes, and the others are
/// named. `before` runs ahead of the start, `at_load` in its first load.
#[track_caller]
fn tracks_the_healthy_one(
    before: impl FnOnce(&str),
    at_load: impl FnOnce(String, String) + 'static,
    expected: impl Fn(&str, &str) -> Vec<(String, NotTracked)>,
) {
    let clock = crate::clock::posed::pose();
    let [healthy, restless, other] = std::array::from_fn(|_| ProviderFixture::new());
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    admit_all(
        &mut coordinator,
        &real_scan_modules(&[&healthy, &restless, &other]),
    );
    let restless = restless.manifest.module_path.clone();
    let other = other.manifest.module_path.clone();
    before(&restless);
    let began = crate::clock::now();
    let (lane, journals, pins) = seal_startup_test::with_start_queue(
        Vec::new(),
        vec![Err(FILE_REFUSED), Ok(tracking_lane())],
        || {
            let files = (restless.clone(), other.clone());
            at_start(move || at_load(files.0, files.1));
            let lane = start_for_keys(&mut coordinator, true);
            (
                lane,
                seal_startup_test::take_start_journals(),
                seal_startup_test::take_start_pins(),
            )
        },
    );
    let took = crate::clock::elapsed(&began);
    drop(clock);
    assert_eq!(journals, vec![Some(true); 2]);
    assert!(lane.is_some_and(|lane| !lane.startup_failed()));
    assert_eq!(paths_in(pins.last().unwrap()), sorted_paths(&[&healthy]));
    let mut rows: Vec<_> = expected(&restless, &other)
        .into_iter()
        .map(|(path, why)| super::scan_seal_left_out_reason(&path, why))
        .collect();
    rows.sort();
    assert_eq!(named_rows(&mut coordinator), rows);
    let gaps = gaps_for_subject(&mut coordinator, "key sizes unavailable");
    assert!(gaps.is_empty(), "{gaps:?}");
    // The last try waited for nobody.
    assert!(took >= super::START_FILES_TIME, "{took:?}");
    assert!(took < super::START_FILES_TIME * 3 / 2, "{took:?}");
}

/// Never proven: it is touched in each pause of the wait for it.
fn touch_all_the_time(path: &str) {
    touch(path);
    let path = path.to_string();
    crate::clock::posed::meanwhile(move || touch(&path));
}

/// The wait after a refused try uses up the time of the start. The library it
/// was for is left out, and the others still get their try.
#[test]
fn a_wait_after_a_refused_try_does_not_cost_the_others_their_start() {
    tracks_the_healthy_one(
        |_| {},
        |restless, other| {
            std::fs::write(other, b"other bytes").unwrap();
            touch_all_the_time(&restless);
        },
        |restless, other| {
            vec![
                (restless.into(), NotTracked::NotChecked),
                (other.into(), NotTracked::Changed),
            ]
        },
    );
}

/// The wait before the first try uses up the time, and another library is
/// touched during the load: it is left out without a further wait, and the
/// others still get their try.
#[test]
fn a_wait_before_the_first_try_does_not_cost_the_others_their_start() {
    tracks_the_healthy_one(
        touch_all_the_time,
        |_, other| touch(&other),
        |restless, other| {
            vec![
                (restless.into(), NotTracked::NotChecked),
                (other.into(), NotTracked::NotChecked),
            ]
        },
    );
}

/// A manifest library that was left out of a start that then failed is not
/// said to have changed before a start.
#[test]
fn a_library_left_out_of_a_failed_start_is_named_as_such() {
    let healthy = ProviderFixture::new();
    let changing = ProviderFixture::new();
    let mut coordinator = coordinator();
    coordinator.set_semantic_manifests(vec![healthy.write_manifest(), changing.write_manifest()]);
    let refused = (0..3).map(|_| Err(FILE_REFUSED)).collect();
    let lane = seal_startup_test::with_start_queue(Vec::new(), refused, || {
        rewrite_at_start(&changing);
        start_for_keys(&mut coordinator, false)
    });
    assert!(lane.is_none_or(|lane| lane.startup_failed()));
    let path = &changing.manifest.module_path;
    let row = format!("{path}: changed during the start of the semantic lane, which did not start");
    let rows = named_rows(&mut coordinator);
    assert!(rows.len() == 1 && rows[0].starts_with(&row), "{rows:?}");
}

/// A file that nobody can answer for in time is not called a changed one, and
/// the wait for it ends with its time or a stop.
#[test]
fn a_file_without_an_answer_in_time_is_left_out_as_not_checked() {
    let clock = crate::clock::posed::pose();
    let healthy = ProviderFixture::new();
    let restless = ProviderFixture::new();
    let mut coordinator = coordinator();
    admit_all(&mut coordinator, &real_scan_modules(&[&healthy, &restless]));
    coordinator.begin_lane_start();
    let mint = |coordinator: &mut InventoryCoordinator<OsProcessSource>| {
        let subset = coordinator.prepare_scan_semantic_subset().subset;
        StartFiles::of(&subset.expect("a library is left"))
    };
    let path = restless.manifest.module_path.clone();
    let files = mint(&mut coordinator);
    touch(&path);
    let began = crate::clock::now();
    let until = began + super::START_FILES_TIME;
    let stopped = || {
        touch(&path);
        crate::clock::elapsed(&began) > std::time::Duration::from_secs(1)
    };
    assert!(!coordinator.leave_unproven_out(&files, true, until, &stopped));
    let waited = crate::clock::elapsed(&began);
    assert!(waited < super::START_FILES_TIME / 2, "a stop ends the wait");
    let never = || {
        touch(&path);
        false
    };
    assert!(coordinator.leave_unproven_out(&files, true, until, &never));
    assert!(crate::clock::elapsed(&began) < super::START_FILES_TIME * 2);
    drop(clock);
    let seated = mint(&mut coordinator);
    let behind = coordinator.left_behind(true, Some(&seated));
    let rows: Vec<_> = behind
        .iter()
        .map(|one| (one.path.clone(), one.why))
        .collect();
    assert_eq!(rows, vec![(path.clone(), NotTracked::NotChecked)]);
    let row = super::scan_seal_left_out_reason(&path, NotTracked::NotChecked);
    assert!(row.contains("could not be checked in time") && !row.contains("changed"));
}

/// A manifest that cannot be used is no silent loss beside one that can.
#[test]
fn a_manifest_that_cannot_be_used_is_named_beside_a_tracked_library() {
    let healthy = ProviderFixture::new();
    let deleted = ProviderFixture::new();
    let mut coordinator = coordinator();
    let unused = deleted.write_manifest();
    std::fs::write(&deleted.manifest.module_path, b"other bytes").unwrap();
    coordinator.set_semantic_manifests(vec![healthy.write_manifest(), unused]);
    seal_startup_test::with_start_queue(Vec::new(), vec![Ok(tracking_lane())], || {
        assert!(start_for_keys(&mut coordinator, false).is_some());
    });
    let rows = named_rows(&mut coordinator);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(!rows[0].contains(&healthy.manifest.module_path), "{rows:?}");
}
