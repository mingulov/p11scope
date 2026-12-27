//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A file that changes while it is being pinned.
use super::*;

fn pin_one(library: &Path) -> PrearmProvedPinning {
    pin_prearm_proved_in_views_with_budget(
        &[library.to_path_buf()],
        &[],
        None,
        0,
        0,
        &mut CaptureWorkBudget::default(),
    )
    .expect("one path pins or is skipped")
}

/// A touch during one reading costs one more reading, not the file. The pin
/// is the one the bytes of the second reading stood under.
#[test]
fn a_file_touched_once_while_read_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("library.so");
    std::fs::copy("/bin/true", &library).unwrap();
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    let pinning = pin_one(&library);
    assert!(pinning.skipped.is_empty(), "{:?}", pinning.skipped);
    assert_eq!(pinning.proved.len(), 1);
    let proved = &pinning.proved[0].proved;
    assert_eq!(proved.meta.pin, pin_of(&proved.file).unwrap());
}

#[test]
fn a_file_that_changes_at_every_reading_is_refused_for_a_retry() {
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("library.so");
    std::fs::copy("/bin/true", &library).unwrap();
    crate::discovery::identity::prearm_pin_test::inject_file_change_at_every_reading();
    let pinning = pin_one(&library);
    assert!(pinning.proved.is_empty());
    assert_eq!(
        pinning.skipped[0].reason,
        format!("prearm object unavailable: {CHANGED_AT_EVERY_READ}")
    );
    assert_eq!(learned_pin_stage(&pinning.skipped[0].reason), "bracket");
}
