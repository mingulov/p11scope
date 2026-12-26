//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! What the running kernel says about itself.

use std::io;

const FTRACE_ENABLED: &str = "/proc/sys/kernel/ftrace_enabled";

/// The kernel's page size: 4 KiB on x86-64, 4, 16 or 64 KiB on ARM64.
pub fn page_size() -> usize {
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(page).unwrap_or(4096).max(1)
}

/// The running kernel's release, without the trailing newline.
pub fn release() -> io::Result<String> {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|text| text.trim().to_owned())
}

/// The raw `kernel.perf_event_paranoid` text.
pub fn perf_event_paranoid() -> io::Result<String> {
    std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
}

/// The raw ftrace switch, see [`ftrace_on`]. A failed read names the file,
/// so that nobody takes it for a switch that is off.
pub fn ftrace_enabled() -> io::Result<String> {
    std::fs::read_to_string(FTRACE_ENABLED).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot read {FTRACE_ENABLED}: {error}"),
        )
    })
}

pub fn ftrace_on(switch: &str) -> bool {
    switch.trim() == "1"
}
