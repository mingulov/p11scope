// A provider file that changes after it was pinned and before its hooks are
// set. The live start is scripted (it needs root); the mints, the pins and the
// files are real, and each file is changed at the moment of the start.

use crate::attach::inventory_semantics_tests::ProviderFixture;

const FILE_REFUSED: SemanticRefusal =
    SemanticRefusal::Attachment(crate::inventory_semantics::AttachmentSite::SessionFactory);

fn tracking_lane() -> crate::inventory_semantics::AttestedSemanticLane {
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_linked(true);
    lane
}

/// The next start finds these bytes in the provider's file.
fn rewrite_at_start(fixture: &ProviderFixture) {
    let path = fixture.manifest.module_path.clone();
    seal_startup_test::queue_start_hook(Box::new(move || {
        std::fs::write(path, b"other bytes").expect("rewriting the provider");
    }));
}

fn paths_in(pins: &crate::discovery::identity::PinnedObjects) -> Vec<String> {
    let mut paths: Vec<_> = pins.pinned().map(|pin| pin.path.to_string()).collect();
    paths.sort();
    paths
}

fn sorted_paths(fixtures: &[&ProviderFixture]) -> Vec<String> {
    let mut paths: Vec<_> = fixtures
        .iter()
        .map(|fixture| fixture.manifest.module_path.clone())
        .collect();
    paths.sort();
    paths
}

/// Two files change one after the other, each while the start is under way:
/// the healthy library is tracked with everything that was asked for (keys
/// and sizes), the other two are named, and nothing is called unavailable.
#[test]
fn changed_providers_leave_the_start_alone() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    let healthy = ProviderFixture::new();
    let first = ProviderFixture::new();
    let second = ProviderFixture::new();
    let sources = real_scan_modules(&[&healthy, &first, &second]);
    take_sealed_for_test();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    let scope = InspectScope::Pid(std::process::id());
    let (journals, pins) = seal_startup_test::with_peek_queue(
        Vec::new(),
        Vec::new(),
        vec![Err(FILE_REFUSED), Err(FILE_REFUSED), Ok(tracking_lane())],
        || {
            rewrite_at_start(&first);
            rewrite_at_start(&second);
            for _ in 0..super::SCAN_SEAL_STABLE_PEEKS {
                driver
                    .coordinator_mut()
                    .set_scan_mint_sources_for_test(sources.clone());
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            }
            (
                seal_startup_test::take_start_journals(),
                seal_startup_test::take_start_pins(),
            )
        },
    );
    assert_eq!(
        journals,
        vec![Some(true); 3],
        "every try is for keys with sizes"
    );
    assert_eq!(
        pins.iter().map(paths_in).collect::<Vec<_>>(),
        vec![
            sorted_paths(&[&healthy, &first, &second]),
            sorted_paths(&[&healthy, &second]),
            sorted_paths(&[&healthy]),
        ],
        "each try is without the file that changed"
    );
    assert!(driver.seat().is_taken(), "the healthy library is tracked");
    let mut named = gaps_for_subject(driver.coordinator_mut(), super::SCAN_SEAL_PENDING_SUBJECT);
    named.sort();
    assert_eq!(
        named,
        sorted_paths(&[&first, &second])
            .iter()
            .map(|path| (
                super::SCAN_SEAL_PENDING_SUBJECT.to_string(),
                super::scan_seal_left_out_reason(path, NotTracked::Changed)
            ))
            .collect::<Vec<_>>()
    );
    for subject in ["key sizes unavailable", "key operations unavailable"] {
        let gaps = gaps_for_subject(driver.coordinator_mut(), subject);
        assert!(gaps.is_empty(), "{subject}: {gaps:?}");
    }
}

/// A start that is refused while every file is the pinned one is not tried
/// again without anybody: the sizes-off start follows, as ever.
#[test]
fn a_refusal_without_a_changed_file_leaves_nobody_out() {
    let healthy = ProviderFixture::new();
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    coordinator.note_scan_mint_requested();
    coordinator.set_scan_mint_sources_for_test(real_scan_modules(&[&healthy]));
    let journals = seal_startup_test::with_start_queue(
        Vec::new(),
        vec![Err(FILE_REFUSED), Ok(tracking_lane())],
        || {
            let lane = start_semantic_lane(
                &mut coordinator,
                &Scope::Pid(std::process::id()),
                crate::attach::BackendSelection::Auto,
                true,
                true,
                None,
            );
            assert!(lane.is_some());
            seal_startup_test::take_start_journals()
        },
    );
    assert_eq!(journals, vec![Some(true), Some(false)]);
}

/// The only provider changes: nothing is started and nothing is declared
/// unavailable, and the next scan's file, once it stayed, is tracked.
#[test]
fn the_only_provider_changing_waits_for_the_next_scan() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    let old = ProviderFixture::new();
    let new = ProviderFixture::new();
    let old_scan = real_scan_modules(&[&old]);
    let new_scan = real_scan_modules(&[&new]);
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    let scope = InspectScope::Pid(std::process::id());
    seal_startup_test::with_peek_queue(
        Vec::new(),
        Vec::new(),
        vec![Err(FILE_REFUSED), Ok(tracking_lane())],
        || {
            rewrite_at_start(&old);
            for _ in 0..super::SCAN_SEAL_STABLE_PEEKS {
                driver
                    .coordinator_mut()
                    .set_scan_mint_sources_for_test(old_scan.clone());
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            }
            assert_eq!(seal_startup_test::take_start_journals(), vec![Some(false)]);
            assert!(driver.seat().is_empty(), "no hook on changed bytes");
            assert!(driver.scan_seal().pending(), "the start is still owed");
            let gaps = gaps_for_subject(driver.coordinator_mut(), "key operations unavailable");
            assert!(gaps.is_empty(), "{gaps:?}");
            for _ in 0..super::SCAN_SEAL_STABLE_PEEKS {
                driver
                    .coordinator_mut()
                    .set_scan_mint_sources_for_test(new_scan.clone());
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            }
            assert_eq!(seal_startup_test::take_start_journals(), vec![Some(false)]);
            let pins = seal_startup_test::take_start_pins();
            assert_eq!(paths_in(pins.last().unwrap()), sorted_paths(&[&new]));
        },
    );
    assert!(driver.seat().is_taken(), "the new file is tracked");
}

/// The same with `--manifest`: the start is the only one of the run, so the
/// changed library is named with it.
#[test]
fn a_changed_manifest_provider_leaves_the_others_tracked() {
    let healthy = ProviderFixture::new();
    let changing = ProviderFixture::new();
    let mut coordinator = coordinator();
    coordinator.set_semantic_manifests(vec![healthy.write_manifest(), changing.write_manifest()]);
    let (lane, journals, pins) = seal_startup_test::with_start_queue(
        Vec::new(),
        vec![Err(FILE_REFUSED), Ok(tracking_lane())],
        || {
            rewrite_at_start(&changing);
            let lane = start_semantic_lane(
                &mut coordinator,
                &Scope::Pid(std::process::id()),
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            );
            (
                lane,
                seal_startup_test::take_start_journals(),
                seal_startup_test::take_start_pins(),
            )
        },
    );
    assert!(lane.is_some_and(|lane| !lane.startup_failed()));
    assert_eq!(journals, vec![Some(false); 2]);
    assert_eq!(paths_in(&pins[1]), sorted_paths(&[&healthy]));
    let named: Vec<_> = [
        super::SCAN_SEAL_PENDING_SUBJECT,
        super::SCAN_SEAL_ORDINARY_PENDING_SUBJECT,
    ]
    .into_iter()
    .flat_map(|subject| gaps_for_subject(&mut coordinator, subject))
    .map(|gap| gap.1)
    .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(
        named[0].starts_with(&format!(
            "{}: changed before",
            changing.manifest.module_path
        )),
        "{named:?}"
    );
    let gaps = gaps_for_subject(&mut coordinator, "key operations unavailable");
    assert!(gaps.is_empty(), "{gaps:?}");
}

/// 300 programs, and the only library is one of the last part. Key tracking
/// that began before that part was looked at would run without the library.
#[test]
fn key_tracking_waits_until_every_program_of_a_large_cgroup_was_listed() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::engine::inventory_coordinator::tests::{Sleepers, cgroup_provider_scene};
    use scopekit_cgroup::walk::{
        CgroupWalkLimits, CgroupWalkState, CollectionControl, CollectionProgress,
    };
    let (dir, child, mut coordinator) = cgroup_provider_scene();
    let sleepers = Sleepers::new(299);
    let listed = format!("{}{}\n", sleepers.listed(), child.id());
    std::fs::write(dir.path().join("cgroup.procs"), listed).unwrap();
    coordinator.note_scan_mint_requested();
    let mut settle = ScanSealSettle::default();
    let mut walk = CgroupWalkState::default();
    let mut starts = Vec::new();
    for _ in 0..16 {
        let collection = coordinator
            .cgroup_collector(
                std::mem::take(&mut walk),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        coordinator.commit_batch(false).unwrap();
        walk = coordinator.take_cgroup_completion().unwrap().state;
        let open = coordinator.first_round_open();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        *driver.scan_seal_mut().settle_mut() = settle;
        let admission = driver.settle_scan_seal();
        settle = std::mem::take(driver.scan_seal_mut().settle_mut());
        starts.push((open, admission.is_some()));
    }
    let (first_round, later) = starts.split_at(2);
    assert_eq!(first_round, [(true, false); 2], "{starts:?}");
    assert!(later.iter().all(|(open, _)| !open), "{starts:?}");
    assert!(later.contains(&(false, true)), "{starts:?}");
}
