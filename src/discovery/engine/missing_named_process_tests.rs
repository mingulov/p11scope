//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::missing_named_process_message;

#[test]
fn gone_pid_names_a_missing_process_while_a_live_pid_stays_unknown() {
    // A PID above any host ceiling never named a process.
    assert_eq!(
        missing_named_process_message(99_999_999),
        "no process with PID 99999999 (it exited, or the PID is mistyped)"
    );
    // This test process is alive: a missing view for it must never
    // read as a missing process.
    assert_eq!(
        missing_named_process_message(std::process::id()),
        format!(
            "process with PID {} could not be scanned; its modules are unknown, not absent",
            std::process::id()
        )
    );
}
