//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Both custody decisions must run even on a nested build host.

use super::{
    PathBuf, ProcessView, ProcessViewId, Skipped, manifest_for_files,
    pin_manifest_objects_deferred_in_views,
};
use crate::fixture_guard::DieWithParent as _;
use crate::pidns::test_seam::{initial, nested, with_numbering};

#[test]
fn exited_manifest_view_reaches_both_numbering_decisions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let locator = PathBuf::from(format!("/proc/{}/root{}", child.id(), path.display()));
    let manifest = manifest_for_files(&[locator]);
    let view = ProcessView::open(ProcessViewId(20), child.id()).unwrap();
    let views = std::slice::from_ref(&view);
    // An agreeing view of the same locator really pins before the exit.
    let live = with_numbering(initial(), || {
        pin_manifest_objects_deferred_in_views(&manifest, views)
    });
    child.kill().unwrap();
    child.wait().unwrap();
    let live = live.unwrap();
    assert_eq!(
        (
            live.pins.pinned().count(),
            live.stale.len(),
            live.skipped.len()
        ),
        (1, 0, 0)
    );
    assert!(view.original_exited().unwrap());
    for (numbering, reason) in [
        (initial(), "original process exited before proc acquisition"),
        (
            nested(),
            "full-image custody requires observer/proc/kernel PID agreement",
        ),
    ] {
        let pinning = with_numbering(numbering, || {
            pin_manifest_objects_deferred_in_views(&manifest, views)
        })
        .unwrap();
        assert_eq!((pinning.pins.pinned().count(), pinning.stale.len()), (0, 0));
        assert_eq!(
            pinning.skipped,
            [Skipped {
                subject: manifest.objects[0].path.clone(),
                reason: format!("manifest object unavailable: {reason}"),
            }]
        );
    }
}
