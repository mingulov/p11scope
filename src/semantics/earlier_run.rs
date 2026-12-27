//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Calls that began before the library was ended or started again and return
//! only now. They are counted, but they touch no session and no operation of
//! the present run.

use super::*;
use crate::library_run::{LibraryRun, Refusal};

pub(super) fn began_ns(ev: &Event) -> u64 {
    ev.ts_ns.saturating_sub(ev.duration_ns)
}

impl State {
    /// Whether the call says nothing about the present run of the library
    /// ([`LibraryRun`]). A `C_Initialize` is judged by its return, and so is a
    /// `C_Finalize` that succeeded.
    pub(super) fn belongs_to_earlier_run(
        &self,
        process: ProcessKey,
        ev: &Event,
        meta: &SlotMeta,
    ) -> bool {
        if meta.module == MODULE_UNRESOLVED {
            // Several libraries may use the same session number here.
            return false;
        }
        let run = self.run_of(process, meta.module);
        match meta.semantics.lifecycle {
            lifecycle::CRYPTOKI_INITIALIZE => {
                ev.rv == CkRv::OK.0 && run.start_is_late(began_ns(ev))
            }
            lifecycle::FINALIZE if ev.rv == CkRv::OK.0 => run.end_is_late(began_ns(ev)),
            _ => {
                let began = began_ns(ev);
                let refusal = Refusal::of(ev.rv);
                let session = (process, meta.session(ev.session));
                let opened = self.open.get(&session).map(|info| info.opened);
                if meta.semantics.lifecycle == lifecycle::OPEN_SESSION {
                    // Its number is the answer, not the session it was given.
                    run.is_over_for(began, refusal, None)
                        || opened.is_some_and(|opened| opened.began >= run.reach(began))
                } else {
                    run.is_over_for(began, refusal, opened)
                }
            }
        }
    }

    pub(super) fn run_of(&self, process: ProcessKey, module: ModuleId) -> LibraryRun {
        let run = self.runs.get(&(process, module));
        run.copied().unwrap_or_default()
    }

    pub(super) fn note_run(
        &mut self,
        process: ProcessKey,
        module: ModuleId,
        note: impl FnOnce(&mut LibraryRun),
    ) {
        // Several libraries may answer through an unresolved one.
        let key = (process, module);
        if module != MODULE_UNRESOLVED && (self.runs.contains_key(&key) || self.admit(1)) {
            note(self.runs.entry(key).or_default());
        }
    }

    pub(super) fn forget_runs(&mut self, forget: impl Fn(&ProcessKey, &ModuleId) -> bool) {
        let before = self.runs.len();
        self.runs
            .retain(|(process, module), _| !forget(process, module));
        self.release_keys(before - self.runs.len());
    }

    /// The operations and sessions of the earlier run were closed when it
    /// ended, so a late part of an operation is a part without an operation,
    /// and a session opened late is closed already.
    pub(super) fn observe_earlier_run(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) {
        if meta.semantics.lifecycle == lifecycle::FINALIZE && ev.rv == CkRv::OK.0 {
            self.end_earlier_run(process, meta.module);
            return;
        }
        if meta.semantics.lifecycle == lifecycle::CRYPTOKI_INITIALIZE {
            self.note_run(process, meta.module, LibraryRun::late_start_returned);
            return;
        }
        let is_async = matches!(
            meta.semantics.lifecycle,
            lifecycle::ASYNC_COMPLETE | lifecycle::ASYNC_GET_ID | lifecycle::ASYNC_JOIN
        );
        if is_async || ev.rv == CkRv::PENDING.0 {
            // The library forgot all calls it had not completed.
            self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1);
            return;
        }
        self.record_request(ev, meta, false);
        if meta.semantics.lifecycle == lifecycle::OPEN_SESSION && ev.rv == CkRv::OK.0 {
            let is_async = ev.capture & capture::ASYNC_SESSION != 0;
            self.sessions.opened = self.sessions.opened.saturating_add(1);
            self.sessions.async_opened = self
                .sessions
                .async_opened
                .saturating_add(u64::from(is_async));
            self.sessions.closed = self.sessions.closed.saturating_add(1);
        } else if meta.semantics.transition != transition::INITIALIZE
            && meta.semantics.direct == direct::NONE
        {
            self.orphan_ops += operation_bits(meta.semantics.operations).count() as u64;
        }
    }

    /// The end of the run before returns only now, after the next start: the
    /// sessions opened before that start ended with it.
    fn end_earlier_run(&mut self, process: ProcessKey, module: ModuleId) {
        self.note_run(process, module, LibraryRun::late_end_returned);
        let run = self.run_of(process, module);
        let owned = scoped(process, Some(module));
        let sessions: Vec<SessionRef> = self
            .open
            .iter()
            .filter(|((owner, open), info)| {
                owned(owner, open) && run.is_over_for(info.opened.began, None, None)
            })
            .map(|((_, open), _)| *open)
            .collect();
        for session in sessions {
            // A later run may give out the same async id again.
            self.detached
                .retain(|_, detached| detached.owner != Some((process, session)));
            self.retire_session(process, session);
        }
    }
}
