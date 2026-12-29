//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! In a process of its own, because this is chosen once for all files.

use p11scope_providers::guard::{Asks, hooked_file, set_up};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::Arc;

/// Where nobody may be held up, a writer goes on at once, although a hook is set.
#[test]
fn without_leave_to_wait_there_is_no_lease() {
    set_up(false, |why| panic!("nobody asked for a lease: {why}"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.so");
    std::fs::write(&path, "old").unwrap();
    let asks = Asks {
        has_other_bytes: Box::new(|_, _| false),
        on_leave: Box::new(|_| {}),
    };
    let file = hooked_file(&Arc::new(File::open(&path).unwrap()), asks);
    let hook = file.hook(|| Ok::<_, io::Error>(())).unwrap();
    let mut writer = OpenOptions::new();
    let writer = writer.write(true).custom_flags(libc::O_NONBLOCK);
    writer.open(&path).expect("a lease refuses this");
    assert_eq!(hook.ask(|()| ()), Some(()), "it stays");
}
