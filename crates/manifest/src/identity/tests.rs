//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;
use sha2::{Digest as _, Sha256};

#[test]
fn retained_process_view_mount_table_controls_the_mapping_device() {
    let file = scopekit_heldfile::open_object(Path::new("/bin/sh")).unwrap();
    let observer = mapping_file_key(&file).unwrap();
    let target_major = observer.device_major.saturating_add(1);
    let target_minor = observer.device_minor.saturating_add(1);
    let target_mountinfo = format!(
        "{} 1 {target_major}:{target_minor} / /target rw - ext4 /dev/target rw\n",
        observer.mount_id
    );

    let found = mapping_file_key_in_mountinfo(&file, &target_mountinfo).unwrap();
    assert_eq!(found.mount_id, observer.mount_id);
    assert_eq!(
        (found.device_major, found.device_minor),
        (target_major, target_minor),
        "an fd opened through a retained process view must resolve in that view's mount table"
    );
    assert_eq!(found.inode, observer.inode, "inode still comes from fstat");
    let error =
        mapping_file_key_in_mountinfo(&file, "999999 1 8:1 / /other rw - ext4 /dev/other rw\n")
            .expect_err("an absent view-local mount ID must remain incomparable");
    assert!(error.contains("is missing from the mount table"), "{error}");
}

/// The identity pin parses from bounded reads, never a mapping:
/// files the instance hooks already watch must never be mapped by
/// the observer (the mapping bumps the file's epoch and fails
/// in-flight joins in every target process), and a truncation
/// landing mid-parse would raise SIGBUS instead of a catchable
/// error. Pins the `inspect_file_with_reader_exporting` body, like
/// the scan's call-site pins: the overlay self-mapping probe
/// elsewhere in this file keeps its own one-page mapping.
#[test]
fn identity_pin_parses_from_reads_never_a_mapping() {
    let body = include_str!("../identity.rs")
        .split_once("fn inspect_file_with_reader_exporting(")
        .expect("the pin entry keeps its name")
        .1
        .split_once("\n}\n")
        .expect("top-level fns close at column 0")
        .0;
    for token in ["memmap2", "Mmap", "Mmap::map"] {
        assert!(
            !body.contains(token),
            "the pin must not map: found {token:?}"
        );
    }
}

#[test]
fn the_missing_mount_classifier_matches_only_the_missing_mount_error() {
    let file = scopekit_heldfile::open_object(Path::new("/bin/sh")).unwrap();
    let missing =
        mapping_file_key_in_mountinfo(&file, "999999 1 8:1 / /other rw - ext4 /dev/other rw\n")
            .expect_err("fixture table lacks the fd's mount");
    assert!(is_missing_mount_id_error(&missing));
    assert!(is_missing_mount_id_error(&format!(
        "mapping identity unavailable: {missing}"
    )));
    for other in [
        "metadata failed: stale",
        "reading fd mount identity failed: stale",
        "fd mount identity is missing",
        "invalid fd mount identity \"x\"",
        "invalid mount device \"8\"",
    ] {
        assert!(!is_missing_mount_id_error(other), "{other}");
    }
}

/// The whole-file inspection names unparseable bytes exactly: inputs
/// too short to carry a magic refuse with `Could not read file
/// magic`, longer non-magic bytes with `Unknown file magic`, and a
/// real object identifies with the digest of its bytes. The byte
/// shapes mirror the heldfile read corpus, whose parse-outcome table
/// this owner-side pin succeeds.
#[test]
fn inspect_parse_refusals_name_the_unparseable_bytes() {
    use std::os::unix::fs::FileExt as _;

    let dir = std::env::temp_dir().join(format!("p11scope-parse-pin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let block = [0xA5u8; 4096];
    for (name, bytes, expected) in [
        (
            "empty",
            b"".as_slice(),
            "not parseable as an ELF object: Could not read file magic",
        ),
        (
            "one",
            b"X".as_slice(),
            "not parseable as an ELF object: Could not read file magic",
        ),
        (
            "text",
            b"not an ELF at all".as_slice(),
            "not parseable as an ELF object: Unknown file magic",
        ),
        (
            "block",
            block.as_slice(),
            "not parseable as an ELF object: Unknown file magic",
        ),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let error =
            inspect_file_with_reader(&file, |file, bytes, offset| file.read_at(bytes, offset))
                .unwrap_err();
        assert_eq!(error, expected, "{name}");
    }
    let file = scopekit_heldfile::open_object(Path::new("/bin/sh")).unwrap();
    let inspected = inspect_file(&file).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(std::fs::read("/bin/sh").unwrap());
    assert_eq!(
        inspected.identity.sha256.as_deref(),
        Some(hex(&hasher.finalize()).as_str()),
        "a real object identifies with the digest of its bytes"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
