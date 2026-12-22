//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
use sha2::Sha256;
use std::cell::Cell;
use std::os::unix::fs::FileExt as _;

fn interrupted() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Interrupted, "hostile")
}

#[test]
fn capped_loop_tolerates_a_hundred_interrupts_then_reads() {
    let mut faults = 100u32;
    let (moved, error) = loop_read_capped_at(&mut [0u8; 8], 0, |slot, _| {
        if faults > 0 {
            faults -= 1;
            return Err(interrupted());
        }
        slot.fill(0xA5);
        Ok(slot.len())
    });
    assert!(error.is_none(), "a hundred interrupts retry");
    assert_eq!(moved, 8);
}

#[test]
fn capped_loop_fails_the_hundred_first_consecutive_interrupt() {
    // Valid bytes wait behind the storm: without the budget the
    // loop reads through and succeeds, so a removed counter fails
    // here instead of hanging.
    let mut faults = 101u32;
    let (moved, error) = loop_read_capped_at(&mut [0u8; 8], 0, |slot, _| {
        if faults > 0 {
            faults -= 1;
            return Err(interrupted());
        }
        slot.fill(0xA5);
        Ok(slot.len())
    });
    assert_eq!(moved, 0);
    let error = error.expect("the 101st consecutive interrupt fails");
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
}

#[test]
fn capped_loop_resets_its_count_on_progress() {
    // A hundred interrupts, one byte, a hundred more: progress
    // between storms keeps the read alive.
    let mut calls = 0u32;
    let (moved, error) = loop_read_capped_at(&mut [0u8; 2], 0, |slot, _| {
        calls += 1;
        if calls <= 100 || (102..=201).contains(&calls) {
            return Err(interrupted());
        }
        slot[0] = 0xA5;
        Ok(1)
    });
    assert!(error.is_none(), "progress resets the count");
    assert_eq!(moved, 2);
}

#[test]
fn capped_loop_clamps_a_lying_reader() {
    // Ten bytes offered, a hundred reported: the split and the
    // count see ten, never a panic nor an overcount.
    let (moved, error) = loop_read_capped_at(&mut [0u8; 10], 0, |slot, _| {
        slot.fill(0xA5);
        Ok(slot.len() + 90)
    });
    assert!(error.is_none());
    assert_eq!(moved, 10);
}

#[test]
fn capped_loop_reports_partial_progress_with_the_error() {
    let mut calls = 0u32;
    let (moved, error) = loop_read_capped_at(&mut [0u8; 8], 0, |slot, _| {
        calls += 1;
        if calls == 1 {
            slot[..4].fill(0xA5);
            return Ok(4);
        }
        Err(std::io::Error::other("torn page"))
    });
    assert_eq!(moved, 4, "refusals charge what moved");
    assert!(error.is_some());
}

#[test]
fn capped_loop_advances_the_offset_by_clamped_counts() {
    let mut seen = Vec::new();
    let mut calls = 0u32;
    let (moved, error) = loop_read_capped_at(&mut [0u8; 6], 100, |slot, offset| {
        seen.push(offset);
        calls += 1;
        // A short read, then a lying over-report: the next
        // offset advances by what moved, not what was claimed.
        let take = if calls == 1 { 2 } else { slot.len() + 50 };
        let fill = take.min(slot.len());
        slot[..fill].fill(0xA5);
        Ok(take)
    });
    assert!(error.is_none());
    assert_eq!(moved, 6);
    assert_eq!(seen, [100, 102]);
}

fn capped_fixture(name: &str) -> (std::path::PathBuf, std::fs::File) {
    let dir = std::env::temp_dir().join(format!(
        "scopekit-heldfile-capped-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("probed.so");
    std::fs::write(&path, "p11scope-self-mapping-probe:page-one").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    (dir, file)
}

/// The capped read stops past the cap however the file moves:
/// a reader that extends the file to 50 GiB on its first call
/// still retains exactly the cap, and the over-cap outcome names
/// the growth instead of sizing from either stat.
#[test]
fn capped_read_stops_past_the_cap() {
    let (dir, _ro) = capped_fixture("cap");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("probed.so"))
        .unwrap();
    let grown = Cell::new(false);
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        if !grown.get() {
            grown.set(true);
            file.set_len(50 * 1024 * 1024 * 1024).unwrap();
        }
        file.read_at(bytes, offset)
    };
    match read_object_bytes_capped(&file, &mut reader, 1024 * 1024).unwrap() {
        CappedRead::OverCap { prefix } => {
            assert_eq!(prefix.len(), 1024 * 1024);
            assert!(prefix.starts_with(b"p11scope-self-mapping-probe:page-one"));
        }
        CappedRead::Complete { .. } => panic!("a 50 GiB growth must not read complete"),
    }
}

#[test]
fn facts_reads_skip_the_identity_digest_while_identifying_reads_fill_it() {
    // Facts and snapshot queries parse the retained bytes without
    // identifying the file; hashing everything they touch costs a
    // full extra pass, so the plain capped read carries no digest
    // and only the digesting read fills one.
    let dir = std::env::temp_dir().join("p11scope-digest-split-probe");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("probe");
    std::fs::write(&path, b"p11scope digest split probe").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut reader =
        |file: &std::fs::File, bytes: &mut [u8], offset: u64| file.read_at(bytes, offset);
    match read_object_bytes_capped(&file, &mut reader, u64::MAX - 1).unwrap() {
        CappedRead::Complete { digest, .. } => {
            assert!(digest.is_none(), "facts reads carry no digest")
        }
        CappedRead::OverCap { .. } => panic!("a 25-byte file reads complete"),
    }
    let file = std::fs::File::open(&path).unwrap();
    let mut reader =
        |file: &std::fs::File, bytes: &mut [u8], offset: u64| file.read_at(bytes, offset);
    match read_object_bytes_capped_with_digest(&file, &mut reader, u64::MAX - 1).unwrap() {
        CappedRead::Complete {
            data,
            digest: Some(digest),
        } => {
            let mut expected = Sha256::new();
            expected.update(&data);
            assert_eq!(digest, <[u8; 32]>::from(expected.finalize()));
        }
        CappedRead::Complete { .. } => {
            panic!("identifying reads fill the digest")
        }
        CappedRead::OverCap { .. } => panic!("a 25-byte file reads complete"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}
