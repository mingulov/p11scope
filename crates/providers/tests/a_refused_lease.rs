//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! In a process of its own, because who is told is chosen once for all files.

use p11scope_providers::guard::{Asks, Notice, hooked_file, set_up};
use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

static TOLD: AtomicUsize = AtomicUsize::new(0);
static WHY: AtomicI32 = AtomicI32::new(0);

/// The user is told that a file has no lease, once for all files with the same
/// reason. A folder never gets one.
#[test]
fn a_refused_lease_is_told_once() {
    set_up(true, |notice| {
        let Notice::NoLease(why) = notice else {
            panic!("nobody writes into a folder");
        };
        TOLD.fetch_add(1, Ordering::SeqCst);
        WHY.store(why.raw_os_error().unwrap_or(0), Ordering::SeqCst);
    });
    let dir = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let asks = Asks {
            has_other_bytes: Box::new(|_, _| false),
            on_leave: Box::new(|_| {}),
        };
        drop(hooked_file(
            &Arc::new(File::open(dir.path()).unwrap()),
            asks,
        ));
    }
    assert_eq!(TOLD.load(Ordering::SeqCst), 1);
    assert_eq!(WHY.load(Ordering::SeqCst), libc::EINVAL);
}
