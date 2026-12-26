// One judgement and one deadline for all files of a lane start, and one named
// row for every library that was asked for and is not in the lane.

use crate::discovery::engine::inventory_coordinator::semantics::{NotTracked, StartFiles};

fn at_start(action: impl FnOnce() + 'static) {
    seal_startup_test::queue_start_hook(Box::new(action));
}

/// A new ctime, the same bytes.
fn touch(path: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path).unwrap().permissions().mode() ^ 0o100;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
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
    let (lane, pins) = seal_startup_test::with_start_queue(
        Vec::new(),
        vec![Err(FILE_REFUSED), Ok(tracking_lane())],
        || {
            at_start(move || {
                touch(&slow_path);
                std::thread::spawn(move || {
                    // Each touch begins the reading anew.
                    for step in 0..60 {
                        touch(&slow_path);
                        if step == 20 {
                            std::fs::write(&rewritten, b"other bytes").unwrap();
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                });
            });
            let lane = start_for_keys(&mut coordinator, false);
            (lane, seal_startup_test::take_start_pins())
        },
    );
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
/// start: its time ends, and it goes on with those that are proven then. Each
/// of the others is named once.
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
    // allowed, and one load of the ordinary start.
    let limit = super::START_FILES_TIME + 3 * load;
    assert!(took <= limit, "{took:?}, {journals:?}");
    assert_eq!(journals.last(), Some(&None), "{journals:?}");
    assert!(lane.is_none_or(|lane| lane.startup_failed()));
}

/// A file that nobody can answer for in time is not called a changed one. It
/// goes alone, by name, and the wait ends with the start's time or a stop.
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
