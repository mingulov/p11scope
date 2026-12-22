//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/handle_table.rs

use super::*;
use crate::discovery::identity::ProvedEntry;
use scopekit_identity::file::keys::StatFileId;
use scopekit_identity::file::mapped::MappedFile;
use scopekit_procfs::maps::{Device, ObjectKey};
use std::os::unix::fs::MetadataExt as _;

fn fixture_bytes(name: &str, bytes: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    (dir, path)
}

fn maps_key_for(path: &std::path::Path) -> ObjectKey {
    let metadata = std::fs::metadata(path).unwrap();
    ObjectKey {
        device: Device {
            major: u64::from(libc::major(metadata.dev())),
            minor: u64::from(libc::minor(metadata.dev())),
        },
        inode: metadata.ino(),
    }
}

fn mapped_proof_for(key: ObjectKey) -> MappedFile {
    let device = libc::makedev(key.device.major as u32, key.device.minor as u32);
    MappedFile {
        identity: StatFileId::from_word(device, key.inode),
        fs_magic: Some(0xef53),
    }
}

fn proved(
    path: &std::path::Path,
    maps: ObjectKey,
    sha256: &str,
    mapped: Option<MappedFile>,
) -> ProvedEntry {
    ProvedEntry::for_test(std::fs::File::open(path).unwrap(), maps, sha256, mapped)
}

fn acquire(table: &mut HandleTable, proved: ProvedEntry, reason: DeferredReason) -> AcquireOutcome {
    let ProvedEntry { file, meta } = proved;
    table.acquire(file, &meta, reason)
}

#[test]
fn table_admits_two_distinct_files_then_defers_third() {
    let (_d1, first) = fixture_bytes("first.so", b"first-bytes");
    let (_d2, second) = fixture_bytes("second.so", b"second-bytes");
    let (_d3, third) = fixture_bytes("third.so", b"third-bytes");
    let mut table = HandleTable::new(2);
    let first_held = acquire(
        &mut table,
        proved(&first, maps_key_for(&first), "aa", None),
        DeferredReason::Live,
    )
    .held("the first distinct file admits");
    assert!(first_held.inserted);
    let second_held = acquire(
        &mut table,
        proved(&second, maps_key_for(&second), "bb", None),
        DeferredReason::Live,
    )
    .held("the second distinct file admits");
    assert!(second_held.inserted);
    assert_eq!(table.len(), 2);
    assert!(matches!(
        acquire(
            &mut table,
            proved(&third, maps_key_for(&third), "cc", None),
            DeferredReason::Live,
        ),
        AcquireOutcome::Deferred(DeferredReason::Live)
    ));
    assert_eq!(table.len(), 2);
    assert_eq!(table.stats().defers, 1);
}

#[test]
fn preopen_fast_path_defers_without_opening_when_full() {
    let (_dir, path) = fixture_bytes("lib.so", b"shared-bytes");
    let key = maps_key_for(&path);
    let mut table = HandleTable::new(1);
    assert!(!table.preopen_defers(&key), "headroom never defers");
    let _held = acquire(
        &mut table,
        proved(&path, key, "aa", None),
        DeferredReason::Live,
    )
    .held("the row admits");
    assert_eq!(table.len(), 1);
    let other = ObjectKey {
        device: Device { major: 9, minor: 9 },
        inode: 4242,
    };
    assert!(
        table.preopen_defers(&other),
        "a full table with no row under the key defers before opening"
    );
    assert!(
        !table.preopen_defers(&key),
        "a routed key may still share; only the acquire decides"
    );
}

#[test]
fn learned_retry_waits_only_without_a_lendable_row() {
    // The learned-retry wait check: room never waits; a full
    // table with a lendable row under the key shares first; a
    // full table with no row — or only an unlendable row (no
    // mapped proof, like a learned row) — waits without proving.
    let (_dir, path) = fixture_bytes("lib.so", b"shared-bytes");
    let key = maps_key_for(&path);
    let other = ObjectKey {
        device: Device { major: 9, minor: 9 },
        inode: 4242,
    };
    let mut table = HandleTable::new(1);
    assert!(!table.learned_retry_waits(&key), "room never waits");
    let held = acquire(
        &mut table,
        proved(&path, key, "aa", Some(mapped_proof_for(key))),
        DeferredReason::Live,
    )
    .held("the lendable row admits");
    assert!(
        !table.learned_retry_waits(&key),
        "a lendable resident row shares first"
    );
    assert!(
        table.learned_retry_waits(&other),
        "no row under the key waits"
    );
    drop(held);
    assert!(
        !table.learned_retry_waits(&key),
        "a dead row prunes into room"
    );
    let mut table = HandleTable::new(1);
    let _held = acquire(
        &mut table,
        proved(&path, key, "aa", None),
        DeferredReason::Live,
    )
    .held("the unlendable row admits");
    assert!(
        table.learned_retry_waits(&key),
        "an unlendable resident row waits without proving"
    );
}

#[test]
fn shared_acquire_carries_resident_mapped_and_relends() {
    let (_dir, path) = fixture_bytes("lib.so", b"shared-bytes");
    let key = maps_key_for(&path);
    let mapped = mapped_proof_for(key);
    let mut table = HandleTable::new(2);
    let lender = acquire(
        &mut table,
        proved(&path, key, "aa", Some(mapped)),
        DeferredReason::Live,
    )
    .held("the lender admits");
    assert!(lender.inserted);
    let borrower = acquire(
        &mut table,
        proved(&path, key, "aa", None),
        DeferredReason::Live,
    )
    .held("the same file shares");
    assert!(!borrower.inserted, "a share files no new row");
    assert_eq!(table.len(), 1);
    assert_eq!(borrower.mapped, Some(mapped));
    assert!(
        std::sync::Arc::ptr_eq(&lender.handle.file, &borrower.handle.file),
        "the borrower shares the resident fd"
    );
    drop(lender);
    let stats = table.prune(usize::MAX);
    assert_eq!((stats.reaped, stats.pending), (0, 0));
    assert_eq!(table.len(), 1, "the borrower's share keeps the row live");
    let third = acquire(
        &mut table,
        proved(&path, key, "aa", None),
        DeferredReason::Live,
    )
    .held("the borrower entry re-lends");
    assert!(!third.inserted);
    assert_eq!(third.mapped, Some(mapped));
}

#[test]
fn prune_reaps_only_dead_rows_and_reports_pending() {
    let (_d1, first) = fixture_bytes("first.so", b"first-bytes");
    let (_d2, second) = fixture_bytes("second.so", b"second-bytes");
    let mut table = HandleTable::new(2);
    let _kept = acquire(
        &mut table,
        proved(&first, maps_key_for(&first), "aa", None),
        DeferredReason::Live,
    )
    .held("first admits");
    let dropped = acquire(
        &mut table,
        proved(&second, maps_key_for(&second), "bb", None),
        DeferredReason::Live,
    )
    .held("second admits");
    drop(dropped);
    let stats = table.prune(0);
    assert_eq!((stats.reaped, stats.pending), (0, 1));
    assert_eq!(table.len(), 2);
    let stats = table.prune(1);
    assert_eq!((stats.reaped, stats.pending), (1, 0));
    assert_eq!(table.len(), 1);
}

#[test]
fn same_open_file_proofs_merge_to_one_row() {
    let (_dir, path) = fixture_bytes("lib.so", b"shared-bytes");
    let key = maps_key_for(&path);
    let mut table = HandleTable::new(2);
    let first = acquire(
        &mut table,
        proved(&path, key, "aa", Some(mapped_proof_for(key))),
        DeferredReason::Live,
    )
    .held("first admits");
    assert!(first.inserted);
    let own = MappedFile {
        identity: StatFileId::from_word(7, 7),
        fs_magic: Some(0xef53),
    };
    let second = acquire(
        &mut table,
        proved(&path, key, "aa", Some(own)),
        DeferredReason::Live,
    )
    .held("same maps, fstat, pin, digest and unique inodes merge");
    assert!(!second.inserted);
    assert_eq!(table.len(), 1);
    assert_eq!(
        second.mapped,
        Some(own),
        "a borrower with its own proof keeps it"
    );
}

#[test]
fn copy_up_pair_files_two_rows() {
    let (_d1, lower) = fixture_bytes("lower.so", b"same-bytes");
    let (_d2, upper) = fixture_bytes("upper.so", b"same-bytes");
    // One maps key (the merged mapping), two kernel files.
    let key = maps_key_for(&lower);
    let mut table = HandleTable::new(2);
    let first = acquire(
        &mut table,
        proved(&lower, key, "aa", Some(mapped_proof_for(key))),
        DeferredReason::Live,
    )
    .held("lower admits");
    assert!(first.inserted);
    let second = acquire(
        &mut table,
        proved(&upper, key, "aa", Some(mapped_proof_for(key))),
        DeferredReason::Live,
    )
    .held("upper admits beside it");
    assert!(second.inserted, "distinct kernel files never merge");
    assert_eq!(table.len(), 2);
}

#[test]
fn unhashed_entries_never_share() {
    let (_dir, path) = fixture_bytes("lib.so", b"shared-bytes");
    let key = maps_key_for(&path);
    let mapped = mapped_proof_for(key);
    let mut table = HandleTable::new(2);
    let first = acquire(
        &mut table,
        proved(&path, key, "", Some(mapped)),
        DeferredReason::Live,
    )
    .held("first admits");
    assert!(first.inserted);
    let second = acquire(
        &mut table,
        proved(&path, key, "", Some(mapped)),
        DeferredReason::Live,
    )
    .held("second admits beside it");
    assert!(second.inserted, "empty digests never share");
    assert_eq!(table.len(), 2);
}

#[test]
fn nonunique_inode_files_never_share() {
    let (_dir, path) = fixture_bytes("lib.so", b"shared-bytes");
    let key = maps_key_for(&path);
    let mapped = mapped_proof_for(key);
    let mut table = HandleTable::new(2);
    let first = acquire(
        &mut table,
        proved(&path, key, "aa", Some(mapped)).with_unique(false),
        DeferredReason::Live,
    )
    .held("first admits");
    assert!(first.inserted);
    let second = acquire(
        &mut table,
        proved(&path, key, "aa", Some(mapped)).with_unique(false),
        DeferredReason::Live,
    )
    .held("second admits beside it");
    assert!(second.inserted, "non-unique inodes never share");
    assert_eq!(table.len(), 2);
}

#[test]
fn unmapped_acquire_files_row_without_mapped() {
    let (_dir, path) = fixture_bytes("lib.so", b"shared-bytes");
    let key = maps_key_for(&path);
    let mut table = HandleTable::new(2);
    let first = acquire(
        &mut table,
        proved(&path, key, "aa", None),
        DeferredReason::Live,
    )
    .held("unmapped admits");
    assert!(first.inserted);
    assert_eq!(first.mapped, None);
    assert_eq!(table.len(), 1);
    let second = acquire(
        &mut table,
        proved(&path, key, "aa", None),
        DeferredReason::Live,
    )
    .held("second admits beside it");
    assert!(
        second.inserted,
        "a resident without a mapped proof never lends"
    );
    assert_eq!(table.len(), 2);
}

#[test]
fn adopt_existing_dedups_by_open_file() {
    let (_d1, first) = fixture_bytes("first.so", b"first-bytes");
    let (_d2, second) = fixture_bytes("second.so", b"second-bytes");
    let mut table = HandleTable::new(2);
    let arc = std::sync::Arc::new(std::fs::File::open(&first).unwrap());
    let one = table.adopt_existing(&TableHandle::for_test(arc.clone()));
    assert!(one.inserted);
    let two = table.adopt_existing(&TableHandle::for_test(arc.clone()));
    assert!(!two.inserted, "one row per distinct open file");
    assert_eq!(one.handle.id(), two.handle.id());
    assert_eq!(table.len(), 1);
    let other = std::sync::Arc::new(std::fs::File::open(&second).unwrap());
    let three = table.adopt_existing(&TableHandle::for_test(other));
    assert!(three.inserted);
    assert_eq!(table.len(), 2);
}

#[test]
fn diagnostic_line_reports_rows_against_the_cap() {
    let table = HandleTable::new(1000);
    assert_eq!(
        table.diagnostic_line(),
        "handle table: 0/1000 rows (admits 0, shares 0, defers 0, prunes 0)"
    );
}
