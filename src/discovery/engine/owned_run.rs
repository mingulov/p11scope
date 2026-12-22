//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of what the engine knows about the child that `run` started.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(in crate::discovery::engine) struct OwnedRunState {
    pub(in crate::discovery::engine) owned_initial_exec: Option<OwnedInitialExec>,
    /// The owned run child's PID once `start_owned_session` binds this
    /// engine to an owned run. Under the run-tree cgroup scope every
    /// member view arms its loader (E1), so the pause follows the
    /// direct target's exec chain as it did when runs were exact-PID
    /// captures and short-lived descendants catch first use. Scopes
    /// the run does not own keep exploration.
    pub(in crate::discovery::engine) owned_run_pid: Option<u32>,
    /// Set while a pause cycle applies its batch (the owned child stopped).
    pub(in crate::discovery::engine) pause_owned_batch: bool,
    /// Handed-back run-tree survivors measured at run end. Run-lane only;
    /// annotation beside the paired `run process tree` skip, which carries
    /// the verdict.
    pub(in crate::discovery::engine) run_tree_handed_back: u64,
    /// 7.10b (run-tree): the owned direct-child pid for `run`, when
    /// this engine drives an owned capture. `Some` forces the PID
    /// target-exec consumer even under a generation-admitting scope
    /// (the run cgroup); `None` for profile/trace captures.
    pub(in crate::discovery::engine) extensive_owned: Option<u32>,
}

impl OwnedRunState {
    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            owned_initial_exec: None,
            owned_run_pid: None,
            pause_owned_batch: false,
            run_tree_handed_back: 0,
            extensive_owned: None,
        }
    }
}
