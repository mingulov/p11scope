//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// Live contract: an unprivileged observer reads no exe identity
/// for pid 1 (its exe readlink is denied) but reads its own with
/// a path. The probe always runs as a non-root user — when the
/// suite runs as root the child drops to `nobody` first — so
/// this is never a self-skip.
#[test]
fn exe_identity_denied_for_pid_1_as_a_nonroot_observer() {
    // Pinned value (F4): this item moved files in C1 (inline module to
    // tests.rs) with its module path byte-identical, so `module_path!`
    // is unchanged; the assert fails loudly on any future move that
    // would change it. Proven by the ledger row for this test.
    assert_eq!(
        module_path!(),
        "p11scope::discovery::caller_registry::tests"
    );
    // libtest names omit the crate prefix that `module_path!` carries.
    let module = module_path!()
        .split_once("::")
        .map(|(_, rest)| rest)
        .unwrap_or(module_path!());
    let test = format!("{module}::exe_identity_denied_for_pid_1_as_a_nonroot_observer");
    if crate::test_support::isolation::in_child(&test, "nonroot") {
        // SAFETY: reading the effective uid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            let name = std::ffi::CString::new("nobody").unwrap();
            // SAFETY: a valid NUL-terminated name; the return is checked.
            let entry = unsafe { libc::getpwnam(name.as_ptr()) };
            assert!(!entry.is_null(), "the nobody user must exist");
            // SAFETY: the entry is valid; only its id fields are read.
            let (uid, gid) = unsafe { ((*entry).pw_uid, (*entry).pw_gid) };
            assert_ne!(uid, 0, "nobody is unprivileged");
            // SAFETY: dropping to an unprivileged user in a probe
            // child that exits immediately afterwards.
            assert_eq!(unsafe { libc::setgid(gid) }, 0, "setgid(nobody)");
            assert_eq!(unsafe { libc::setuid(uid) }, 0, "setuid(nobody)");
        }
        // SAFETY: reading the effective uid has no preconditions.
        assert_ne!(
            unsafe { libc::geteuid() },
            0,
            "the probe runs as a non-root user"
        );
        assert!(
            std::fs::read_link("/proc/1/exe").is_err(),
            "pid 1 exe readlink is denied for the probe user"
        );
        assert_eq!(
            read_exe_identity(1),
            None,
            "a denied exe link reads no identity"
        );
        let own = std::process::id();
        let exe = read_exe_identity(own).expect("our own exe reads");
        assert!(exe.path.is_some(), "our own exe carries its path: {exe:?}");
        return;
    }
    crate::test_support::isolation::run_child(&test, "nonroot");
}

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use self::support_helpers::*;
pub(crate) use self::support_scripted::*;
use self::support_unbound::*;
pub(crate) use self::tests_exe_identity::deliver_pending_decisions;
use super::{CallerRegistry, NoteKind, RegistryLimits, SettlementLatencyHist};
use crate::process::main_thread_finished;

mod support_helpers;
mod support_scripted;
mod support_unbound;
mod tests_absence;
mod tests_admission;
mod tests_aggregates_a;
mod tests_aggregates_b;
mod tests_coverage;
mod tests_custody;
mod tests_exe_identity;
mod tests_folded_counts;
mod tests_gaps;
mod tests_launcher;
mod tests_publish;
mod tests_settlement;
mod tests_unbound;
