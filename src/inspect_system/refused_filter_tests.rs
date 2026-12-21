//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system.rs

use super::{count_refused_scans_for_test, retain_refused_to_unselected};
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::sweep_attribution::RefusedObject;
use p11scope_manifest::maps::{Device, MapEntry, ObjectKey};
use std::collections::BTreeSet;

fn caller_entry(device: Device, inode: u64) -> MapEntry {
    MapEntry {
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        permissions: *b"r-xp",
        device,
        inode,
        raw_path: Some(b"/lib/libfake.so".to_vec()),
    }
}

fn noncaller_entry(device: Device, inode: u64) -> MapEntry {
    MapEntry {
        permissions: *b"r--p",
        ..caller_entry(device, inode)
    }
}

fn refused_object(object: u32, key: ObjectKey) -> RefusedObject {
    RefusedObject {
        object: PinnedObjectId(object),
        key,
        filesystem: "fuse",
    }
}

#[test]
fn empty_refused_scans_no_sweep_entries() {
    let dev = Device { major: 7, minor: 7 };
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (1001, vec![caller_entry(dev, 42), caller_entry(dev, 43)]),
        (1002, vec![caller_entry(dev, 42), noncaller_entry(dev, 44)]),
    ];
    let selected = BTreeSet::new();
    let mut refused = Vec::new();
    let ((), scans) = count_refused_scans_for_test(|| {
        retain_refused_to_unselected(&mut refused, &sweep, &selected);
    });
    assert_eq!(scans, 0, "empty refused must skip the sweep scan");
    assert!(refused.is_empty());
}

#[test]
fn nonempty_refused_scans_and_filters_to_unselected_caller_keys() {
    let dev = Device { major: 7, minor: 7 };
    let key = |inode| ObjectKey { device: dev, inode };
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (1001, vec![caller_entry(dev, 42), caller_entry(dev, 43)]),
        (1002, vec![caller_entry(dev, 42)]),
    ];
    let selected = BTreeSet::new();
    let mut refused = vec![refused_object(1, key(42)), refused_object(2, key(99))];
    let ((), scans) = count_refused_scans_for_test(|| {
        retain_refused_to_unselected(&mut refused, &sweep, &selected);
    });
    assert_eq!(scans, 3, "nonempty refused must scan every entry");
    assert_eq!(refused, vec![refused_object(1, key(42))]);
}

#[test]
fn refused_scan_skips_selected_pids() {
    let dev = Device { major: 7, minor: 7 };
    let key = |inode| ObjectKey { device: dev, inode };
    let sweep: Vec<(u32, Vec<MapEntry>)> = vec![
        (1001, vec![caller_entry(dev, 42), caller_entry(dev, 43)]),
        (1002, vec![caller_entry(dev, 42), noncaller_entry(dev, 44)]),
    ];
    let selected: BTreeSet<u32> = BTreeSet::from([1001]);
    let mut refused = vec![refused_object(1, key(42))];
    let ((), scans) = count_refused_scans_for_test(|| {
        retain_refused_to_unselected(&mut refused, &sweep, &selected);
    });
    assert_eq!(scans, 2, "only unselected entries are scanned");
    assert_eq!(refused, vec![refused_object(1, key(42))]);
}

#[test]
fn unresolved_tmpfs_refusal_names_unproven_uniqueness() {
    // An unreadable tmpfs mount is unproven, not non-unique: the gap
    // must say so instead of leaking the internal kind slug.
    let reason = super::refused_sweep_gap_reason(crate::discovery::identity::TMPFS_UNRESOLVED_KIND);
    assert!(
        reason.contains(
            "a tmpfs mount whose options could not be read, so inode uniqueness is unproven"
        ),
        "unresolved wording must not claim non-unique inodes: {reason}"
    );
    assert!(
        !reason.contains("tmpfs-unresolved"),
        "the internal kind slug must not leak: {reason}"
    );
}

#[test]
fn named_filesystem_refusal_keeps_the_kind_sentence() {
    let reason = super::refused_sweep_gap_reason("tmpfs-inode32");
    assert_eq!(
        reason,
        "on a tmpfs-inode32 filesystem, whose inode numbers are not unique: processes past \
         the deep-scan cap are never matched to it by device and inode, so only deep scans \
         attribute it",
        "named kinds keep the generic sentence"
    );
}
