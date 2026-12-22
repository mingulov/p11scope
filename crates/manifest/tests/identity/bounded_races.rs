//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded inspection under file races: growth, a racing writer and
//! a fifo stay named and bounded.
use super::*;

#[test]
fn bounded_inspect_growth_during_read_falls_back_to_prefix() {
    use std::cell::Cell;
    let d = tmpdir("identity-bounded-growth");
    let so = cc_provider(&d, "provider.so");
    // Read-write: the growing reader extends the same inode mid-read.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    let grown = Cell::new(false);
    let reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        if !grown.get() {
            grown.set(true);
            file.set_len(50 * 1024 * 1024 * 1024).unwrap();
        }
        file.read_at(bytes, offset)
    };
    // The growth lands synchronously inside the first read call, so
    // the pre-read length is small and the over-cap outcome is
    // deterministic: the held prefix proves, and the gap names the
    // growth instead of sizing from either stat.
    let bounded =
        metered(|m| inspect_file_with_reader_bounded(&file, reader, INSPECT_REGISTRY, m)).unwrap();
    assert!(bounded.grew);
    assert_eq!(bounded.inspected.identity.kind, IdentityKind::Unavailable);
    let note = bounded.inspected.identity.note.as_deref().unwrap();
    assert!(note.contains("grew past"), "growth is named: {note}");
    assert!(bounded.exports_authoritative);
    assert!(!bounded.inspected.exports.is_empty());
    assert_eq!(
        bounded.partial_reason(),
        None,
        "an authoritative prefix proof has no partial reason"
    );
}

#[test]
fn bounded_inspect_writer_thread_racing_read_stays_named() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let d = tmpdir("identity-bounded-race");
    let so = cc_provider(&d, "provider.so");
    // The writer hammers the length for the whole read; the exact
    // interleaving is scheduling, but every outcome is a named gap
    // or a whole proof — the retention never follows the growth.
    // (The injected-reader twin above pins the exact mechanics.)
    let done = Arc::new(AtomicBool::new(false));
    let iterations = Arc::new(AtomicUsize::new(0));
    let writer = {
        let done = Arc::clone(&done);
        let iterations = Arc::clone(&iterations);
        let handle = std::fs::OpenOptions::new().write(true).open(&so).unwrap();
        std::thread::spawn(move || {
            let mut big = false;
            while !done.load(Ordering::Relaxed) {
                big = !big;
                let len = if big {
                    50 * 1024 * 1024 * 1024
                } else {
                    51 * 1024 * 1024 * 1024
                };
                if handle.set_len(len).is_err() {
                    break;
                }
                iterations.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    // Wait until the writer is hot: the read must overlap live
    // hammering (a 15 KiB read otherwise finishes before thread
    // startup and the race never happens). From here the file only
    // ever reads 50+ GiB, so the capped read deterministically hits
    // over-cap and proves the held prefix.
    while iterations.load(Ordering::Relaxed) < 50 {
        std::thread::yield_now();
    }
    let file = std::fs::OpenOptions::new().read(true).open(&so).unwrap();
    let outcome = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            INSPECT_REGISTRY,
            m,
        )
    });
    done.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    match outcome {
        Ok(bounded) => {
            assert!(
                !bounded.inspected.exports.is_empty(),
                "the held prefix proves"
            );
            if bounded.grew {
                let note = bounded.inspected.identity.note.as_deref().unwrap();
                assert!(note.contains("grew past"), "growth is named: {note}");
            }
        }
        Err(error) => assert!(
            error.detail.contains("changed during read"),
            "a torn read names itself: {error}"
        ),
    }
}

#[test]
fn bounded_inspect_refuses_a_fifo_without_reading() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let d = tmpdir("identity-bounded-fifo");
    let path = d.join("pipe.so");
    // The temp dir persists across runs; a stale FIFO would fail mkfifo.
    let _ = std::fs::remove_file(&path);
    let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: mkfifo on a fresh temp path writes one node.
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o644) };
    assert_eq!(rc, 0, "mkfifo failed: {rc}");
    // O_NONBLOCK: opening a FIFO read-only without a writer would
    // block forever; pread on it fails without blocking either way.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path)
        .unwrap();
    let error = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            INSPECT_REGISTRY,
            m,
        )
    })
    .unwrap_err();
    assert!(
        error.detail.contains("not a regular file"),
        "a FIFO refuses by type: {error}"
    );
}
