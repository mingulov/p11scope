//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A `/proc` directory is opened only under the original pidfd.

use crate::pin::*;
use crate::test_support::DieWithParent as _;
use std::cell::Cell;

#[test]
fn pid_reuse_between_pin_and_proc_open_refuses() {
    let calls = Cell::new(0);
    let result = acquire_proc_dir_with(
        true,
        Some(11),
        || {
            calls.set(calls.get() + 1);
            Ok(calls.get() == 1)
        },
        || Ok(22),
        |directory| Ok(*directory),
    );
    assert!(result.is_err(), "replacement proc directory was accepted");
}

#[test]
fn changed_admission_birth_during_proc_open_refuses() {
    let result = acquire_proc_dir_with(
        true,
        Some(11),
        || Ok(true),
        || Ok(22),
        |directory| Ok(*directory),
    );
    assert!(result.is_err(), "a changed admission birth was accepted");
}

#[test]
fn strict_proc_acquisition_requires_birth_and_original_pidfd() {
    for (pidfd, birth) in [(false, Some(11)), (true, None)] {
        let result = acquire_proc_dir_with(
            pidfd,
            birth,
            || Ok(true),
            || Ok(11),
            |directory| Ok(*directory),
        );
        assert!(result.is_err());
    }
}

#[test]
fn stable_proc_acquisition_keeps_directory_after_final_liveness_check() {
    let calls = Cell::new(0);
    let result = acquire_proc_dir_with(
        true,
        Some(11),
        || {
            calls.set(calls.get() + 1);
            Ok(true)
        },
        || Ok(11),
        |directory| Ok(*directory),
    );
    assert_eq!(result.unwrap(), 11);
    assert_eq!(calls.get(), 3);
}

#[test]
fn original_pin_death_during_actual_maps_read_refuses() {
    struct ReapOnDrop(std::process::Child);
    impl Drop for ReapOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = ReapOnDrop(
        std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pin = PidPin::open(child.0.id()).unwrap();
    let proc = pin.open_proc_dir().unwrap();
    let mut killed = false;
    let result = proc.read_maps_with(
        std::time::Instant::now() + std::time::Duration::from_secs(2),
        8 * 1024 * 1024,
        || {
            if !killed {
                child.0.kill().unwrap();
                child.0.wait().unwrap();
                killed = true;
            }
        },
    );
    assert!(killed && result.is_err());
}
