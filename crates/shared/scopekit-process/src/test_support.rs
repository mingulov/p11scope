//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Child processes for the tests of this crate.

use crate::PidPin;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

/// Arms a parent-death SIGKILL on the future child, so that a killed test
/// run leaves no process behind.
pub(crate) trait DieWithParent {
    fn die_with_parent(&mut self) -> &mut Self;
}

impl DieWithParent for Command {
    fn die_with_parent(&mut self) -> &mut Self {
        let owner = std::process::id();
        // SAFETY: the hook runs between fork and exec and calls only
        // async-signal-safe functions.
        unsafe {
            self.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != owner as libc::pid_t {
                    libc::_exit(127);
                }
                Ok(())
            });
        }
        self
    }
}

/// A `sleep` child that is always killed and reaped, including when
/// an assertion panics: leaked sleeps would hold their pids for 30 s.
pub(crate) struct SleepChild(pub(crate) std::process::Child);

impl Drop for SleepChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(crate) fn live_pin_and_child() -> (PidPin, SleepChild) {
    let child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .expect("a live child to pin");
    let pin = PidPin::open(child.id()).expect("pinning the live child");
    assert!(
        pin.pidfd().is_ok(),
        "the test needs a pidfd pin: a /proc fallback never EINTRs, so it cannot prove the retry"
    );
    (pin, SleepChild(child))
}

/// A hermetic sleeper under `dir`: some hosts' `/bin/sleep` is a
/// multicall shim that dispatches on the executed name, so it exits
/// under a renamed link.
pub(crate) fn compiled_sleeper(dir: &std::path::Path) -> std::path::PathBuf {
    let source = dir.join("sleeper.c");
    let sleeper = dir.join("sleeper");
    std::fs::write(
        &source,
        "#include <unistd.h>\nint main(void) { for (;;) sleep(60); return 0; }\n",
    )
    .unwrap();
    assert!(
        Command::new("gcc")
            .args(["-O0", "-o"])
            .arg(&sleeper)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    sleeper
}
