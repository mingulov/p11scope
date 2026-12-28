//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs
//! Owner of what the engine knows about the child that `run` started.

// The moved state struct uses the engine's imports.
use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct OwnedRunState {
        owned_initial_exec: Option<OwnedInitialExec>,
        /// The owned run child's PID once `start_owned_session` binds this
        /// engine to an owned run. Under the run-tree cgroup scope every
        /// member view arms its loader (E1), so the pause follows the
        /// direct target's exec chain as it did when runs were exact-PID
        /// captures and short-lived descendants catch first use. Scopes
        /// the run does not own keep exploration.
        owned_run_pid: Option<u32>,
        /// When that child started the command of `run`.
        command_started: Option<u64>,
        /// The execs of that child after the first one of `run` itself.
        execs: u64,
        /// Set while a pause cycle applies its batch (the owned child stopped).
        pause_owned_batch: bool,
        /// Handed-back run-tree survivors measured at run end. Run-lane only;
        /// annotation beside the paired `run process tree` skip, which carries
        /// the verdict.
        run_tree_handed_back: u64,
        /// 7.10b (run-tree): the owned direct-child pid for `run`, when
        /// this engine drives an owned capture. `Some` forces the PID
        /// target-exec consumer even under a generation-admitting scope
        /// (the run cgroup); `None` for profile/trace captures.
        extensive_owned: Option<u32>,
        /// `--pause never`: no child is held while its hooks are set.
        members_not_held: bool,
    }
}

impl OwnedRunState {
    /// The PID of the child that `run` started; `None` in other captures.
    pub(in crate::discovery::engine) fn child_pid(&self) -> Option<u32> {
        self.owned_run_pid
    }

    /// Whether the operator chose to hold no child process.
    pub(in crate::discovery::engine) fn members_not_held(&self) -> bool {
        self.members_not_held
    }

    pub(in crate::discovery::engine) fn set_members_not_held(&mut self) {
        self.members_not_held = true;
    }

    /// The capture starts for this child.
    pub(in crate::discovery::engine) fn begin(&mut self, child: u32) {
        self.owned_run_pid = Some(child);
    }

    pub(in crate::discovery::engine) fn execs(&self) -> u64 {
        self.execs
    }

    /// Whether the exec of `pid` at `at` is the start of the command itself:
    /// the first one of the child. The same record can come again.
    pub(in crate::discovery::engine) fn is_own_command(&mut self, pid: u32, at: u64) -> bool {
        self.owned_run_pid == Some(pid) && *self.command_started.get_or_insert(at) == at
    }

    /// A known process started another program.
    pub(in crate::discovery::engine) fn note_exec(&mut self, pid: u32) {
        if self.owned_run_pid == Some(pid) {
            self.execs += 1;
        }
    }

    /// The child whose exec the short-lived tracking follows.
    pub(in crate::discovery::engine) fn extensive_child(&self) -> Option<u32> {
        self.extensive_owned
    }

    /// Short-lived tracking was armed for this child, or for none.
    pub(in crate::discovery::engine) fn track_extensive(&mut self, child: Option<u32>) {
        self.extensive_owned = child;
    }

    /// A pause cycle is applying its batch: the child is stopped.
    pub(in crate::discovery::engine) fn is_paused_batch(&self) -> bool {
        self.pause_owned_batch
    }

    /// A pause cycle starts or ends applying its batch.
    pub(in crate::discovery::engine) fn set_paused_batch(&mut self, paused: bool) {
        self.pause_owned_batch = paused;
    }

    /// Survivors of the run tree that were handed back at run end.
    pub(in crate::discovery::engine) fn handed_back(&self) -> u64 {
        self.run_tree_handed_back
    }

    /// The survivors were counted at run end.
    pub(in crate::discovery::engine) fn note_handed_back(&mut self, survivors: u64) {
        self.run_tree_handed_back = survivors;
    }

    /// The child's first exec was hooked before it ran: the exec record that
    /// follows only confirms this.
    pub(in crate::discovery::engine) fn expect_initial_exec(
        &mut self,
        view: ProcessViewId,
        context: LoaderContextId,
    ) {
        self.owned_initial_exec = Some(OwnedInitialExec {
            view,
            context,
            revalidated: false,
        });
    }

    /// The child was read again behind the barrier and is unchanged.
    pub(in crate::discovery::engine) fn confirm_initial_exec(&mut self, view: ProcessViewId) {
        if let Some(initial) = self
            .owned_initial_exec
            .as_mut()
            .filter(|initial| initial.view == view)
        {
            initial.revalidated = true;
        }
    }

    /// A loss or a failed start: a later exec record must not count as the one
    /// expected.
    pub(in crate::discovery::engine) fn doubt_initial_exec(&mut self) {
        self.owned_initial_exec = None;
    }

    /// [`Self::doubt_initial_exec`] when it was expected of this view.
    pub(in crate::discovery::engine) fn doubt_initial_exec_of(&mut self, view: ProcessViewId) {
        if self.initial_exec_of(view).is_some() {
            self.owned_initial_exec = None;
        }
    }

    /// The expected first exec of this view.
    pub(in crate::discovery::engine) fn initial_exec_of(
        &self,
        view: ProcessViewId,
    ) -> Option<OwnedInitialExec> {
        self.owned_initial_exec
            .filter(|initial| initial.view == view)
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            owned_initial_exec: None,
            owned_run_pid: None,
            command_started: None,
            execs: 0,
            pause_owned_batch: false,
            run_tree_handed_back: 0,
            extensive_owned: None,
            members_not_held: false,
        }
    }
}
