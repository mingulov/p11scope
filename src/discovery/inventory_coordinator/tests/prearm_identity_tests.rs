//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Pre-arm identity tests for the inventory lane: a failed terminal
//! held-fd recheck is unproven identity, which ends that object's armed
//! watch `scope_uncertain` at its arm bound and never rides a stop or a
//! capture-level clean read. Faults come from the test-only recheck seam.
use super::*;
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::engine::inventory_coordinator::tests::{
    coordinator, pin_prearm_proved_for_test, prearm_provider_with_proved_exports,
};

/// Armed pre-arm watches over `names` (one proved provider each),
/// every declared endpoint stamped at 3000, coverage frozen at 5000.
fn armed_prearm_coordinator(
    dir: &std::path::Path,
    names: &[&str],
) -> InventoryCoordinator<OsProcessSource> {
    let providers: Vec<PathBuf> = names
        .iter()
        .map(|name| prearm_provider_with_proved_exports(dir, name))
        .collect();
    armed_over(&providers, false)
}

/// The same over files that are there. With `one_file` the kernel says that they
/// are one file on an overlay.
fn armed_over(providers: &[PathBuf], one_file: bool) -> InventoryCoordinator<OsProcessSource> {
    use crate::attach::capture::AttachedEndpoint;
    use crate::discovery::identity;
    let objects = if one_file { 1 } else { providers.len() };
    let pinning = pin_prearm_proved_for_test(providers);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    if one_file {
        identity::let_kernel_say_for_test(identity::ScriptedAnswer::OneFile);
        let pins = &mut coordinator.prearm_watch.prearm.as_mut().unwrap().pins;
        identity::let_files_be_new_for_test(pins);
        identity::let_files_be_on_an_overlay_for_test(pins);
        assert_eq!(identity::fold_newly_opened(pins).0, providers.len() - 1);
    }
    coordinator.absorb_prearm_plan(1_000);
    let delta = coordinator.take_target_delta();
    assert_eq!(delta.endpoints.len(), 2 * objects);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: delta
                .endpoints
                .iter()
                .map(|endpoint| AttachedEndpoint {
                    id: endpoint.id,
                    object: endpoint.object,
                    at_ns: 3_000,
                })
                .collect(),
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    assert_eq!(
        coordinator.prearm_watch.prearm_state.watches().len(),
        objects
    );
    for watch in coordinator.prearm_watch.prearm_state.watches().values() {
        assert_eq!(watch.render().state, crate::render::PrearmWatchState::Armed);
    }
    coordinator.end_capture_coverage(5_000);
    coordinator
}

fn prearm_interval(until: u64, cause: crate::render::PrearmWatchEnd) -> crate::render::PrearmWatch {
    crate::render::PrearmWatch {
        state: crate::render::PrearmWatchState::Ended,
        since_ns: Some(3_000),
        until_ns: Some(until),
        ended_by: Some(cause),
        changed: None,
    }
}

/// A failed terminal held-fd recheck is unproven identity: the armed
/// watch never rides to the frozen stop and ends `scope_uncertain` at
/// its arm bound. The healthy twin ends at the stop.
#[test]
fn prearm_armed_watch_unproven_identity_truncates() {
    use crate::discovery::identity::pin_check_fault_test::with_faults;
    for (faults, want) in [
        (
            0,
            prearm_interval(5_000, crate::render::PrearmWatchEnd::ScopeEnd),
        ),
        (
            u32::MAX,
            prearm_interval(3_000, crate::render::PrearmWatchEnd::ScopeUncertain),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut coordinator = armed_prearm_coordinator(dir.path(), &["identity"]);
        let object = *coordinator
            .prearm_watch
            .prearm_state
            .watches()
            .keys()
            .next()
            .unwrap();
        with_faults([(object, faults)], || {
            coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(9_000))
        });
        assert_eq!(
            *coordinator.prearm_rows()[0].watch.as_ref().unwrap(),
            want,
            "faults {faults}"
        );
    }
}

/// Unproven identity is per object: the failed recheck truncates its own
/// watch while the sibling's proven watch closes at the stop.
#[test]
fn prearm_unproven_identity_is_scoped_to_its_object() {
    use crate::discovery::identity::pin_check_fault_test::with_faults;
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = armed_prearm_coordinator(dir.path(), &["failing", "sibling"]);
    let objects: Vec<_> = coordinator
        .prearm_watch
        .prearm_state
        .watches()
        .keys()
        .copied()
        .collect();
    with_faults([(objects[0], u32::MAX)], || {
        coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(9_000))
    });
    assert_eq!(
        coordinator
            .prearm_watch
            .prearm_state
            .get(objects[0])
            .unwrap()
            .render(),
        prearm_interval(3_000, crate::render::PrearmWatchEnd::ScopeUncertain)
    );
    assert_eq!(
        coordinator
            .prearm_watch
            .prearm_state
            .get(objects[1])
            .unwrap()
            .render(),
        prearm_interval(5_000, crate::render::PrearmWatchEnd::ScopeEnd)
    );
}

/// Identity takes precedence over a capture-level health loss: the
/// clean read at 4000 says nothing about this object's identity, so the
/// unproven watch ends `scope_uncertain` at its arm bound, while the
/// proven twin truncates `health_loss` at the clean read.
#[test]
fn prearm_unproven_identity_never_rides_a_health_bound() {
    use crate::discovery::identity::pin_check_fault_test::with_faults;
    for (faults, want) in [
        (
            0,
            prearm_interval(4_000, crate::render::PrearmWatchEnd::HealthLoss),
        ),
        (
            u32::MAX,
            prearm_interval(3_000, crate::render::PrearmWatchEnd::ScopeUncertain),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut coordinator = armed_prearm_coordinator(dir.path(), &["identity-health"]);
        {
            let capture = coordinator
                .coverage
                .capture
                .as_mut()
                .expect("native coverage");
            capture.last_clean_ns = Some(4_000);
            capture.health_unproven = Some("scripted witness health loss".to_string());
        }
        let object = *coordinator
            .prearm_watch
            .prearm_state
            .watches()
            .keys()
            .next()
            .unwrap();
        with_faults([(object, faults)], || {
            coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(5_000))
        });
        assert_eq!(
            *coordinator.prearm_rows()[0].watch.as_ref().unwrap(),
            want,
            "faults {faults}"
        );
    }
}

/// Two paths named in advance can be one file. Another file at one of them ends
/// the watch of that path alone; the file itself stays watched.
#[test]
fn another_file_at_one_named_path_ends_the_watch_of_that_path() {
    use crate::render::PrearmWatchEnd::{ObjectChanged, ScopeEnd};
    for replaced in [None, Some(0), Some(1)] {
        let dir = tempfile::tempdir().unwrap();
        let first = prearm_provider_with_proved_exports(dir.path(), "first");
        let second = dir.path().join("second.so");
        std::fs::copy(&first, &second).unwrap();
        let paths = [first, second];
        let mut coordinator = armed_over(&paths, true);
        if let Some(at) = replaced {
            let new = dir.path().join("new.so");
            std::fs::write(&new, "a new version of the library").unwrap();
            std::fs::rename(&new, &paths[at]).unwrap();
        }
        coordinator.finish_prearm_watches(ScopeEnd, Some(9_000));
        let ends: Vec<_> = coordinator
            .prearm_rows()
            .iter()
            .map(|row| row.watch.as_ref().unwrap().ended_by.unwrap())
            .collect();
        let want = [0, 1].map(|at| match replaced == Some(at) {
            true => ObjectChanged,
            false => ScopeEnd,
        });
        assert_eq!(ends, want, "replaced {replaced:?}");
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps().iter();
        let told = gaps
            .filter(|gap| gap.subject == crate::discovery::inventory_attach_set::CHANGED_SUBJECT);
        assert_eq!(told.count(), usize::from(replaced.is_some()));
    }
}
