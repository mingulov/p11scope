//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_workload_tests.rs
//!
//! Workload FD oracle foreign-close test. Lives outside the
//! parent ratchet row; included via `mod`.

use super::{assert_workload_worker_reaped, run_workload_worker};

#[test]
fn workload_fd_oracle_rejects_compensating_foreign_close() {
    let outcome = run_workload_worker("oracle-compensated", std::time::Duration::from_secs(10));
    assert_workload_worker_reaped(outcome.pid);
    let error = outcome
        .result
        .expect_err("retention must not cancel baseline loss");
    assert!(error.contains("baseline FD"), "{error}");
}
