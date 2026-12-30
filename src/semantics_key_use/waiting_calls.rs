//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The calls that wait for their proof, and whether the history of the keys
//! may go on after them.

use super::StagedCall;
use crate::semantics_edge::SemanticCall;
use crate::semantics_objects::journal::call_may_free_a_handle;
use std::collections::VecDeque;

const LIBRARY_START: &str = "C_Initialize";

/// The queue of one feed. A call leaves it with its proof or without one, and
/// a call without its beginning may have given a handle to another key. From
/// then on no handle of this history names a key: a wrong key is worse than an
/// unknown one. Only a new history ends the doubt.
#[derive(Default)]
pub(super) struct WaitingCalls {
    calls: VecDeque<StagedCall>,
    doubt: Option<Doubt>,
    /// This history has seen a call, so it may know a handle.
    seen: bool,
    /// The first call of this history, if it waits and starts the library.
    library_start: Option<u64>,
}

/// A history that ended for good and has no fence yet.
pub(crate) struct UnfencedEnd {
    /// What ended it, if that was a call without its beginning.
    pub(crate) doubt: Option<Doubt>,
}

/// The call after which a handle may name another key, for the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Doubt {
    pub(crate) function: String,
    pub(crate) since_ns: u64,
    /// When that call began: until then every handle was the old one.
    began_ns: u64,
    /// Calls taken without a proof since then, the doubtful one included.
    pub(crate) calls: u64,
}

impl WaitingCalls {
    pub(super) fn len(&self) -> usize {
        self.calls.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    pub(super) fn without_beginning(&self) -> usize {
        let calls = self.calls.iter();
        calls.filter(|call| call.lost_beginning()).count()
    }

    pub(super) fn front(&self) -> Option<&StagedCall> {
        self.calls.front()
    }

    #[cfg(test)]
    pub(super) fn front_mut(&mut self) -> Option<&mut StagedCall> {
        self.calls.front_mut()
    }

    pub(super) fn back(&self) -> Option<&StagedCall> {
        self.calls.back()
    }

    pub(super) fn get(&self, index: usize) -> Option<&StagedCall> {
        self.calls.get(index)
    }

    pub(super) fn push_back(&mut self, call: StagedCall) {
        let starts_library = call.facts.function == LIBRARY_START;
        if !self.seen && starts_library {
            self.library_start = Some(call.position);
        }
        self.seen = true;
        // It was running while the calls that wait were made, so it may have
        // freed a handle that they used: none of them gets a key either, but
        // for those that had returned before it began. No handle is given out
        // before the library has started.
        if call.lost_beginning() && !starts_library {
            self.judge_lost_beginning(&call.facts, false);
        }
        self.calls.push_back(call);
    }

    /// A seal has this call: what it did to the handles is known.
    pub(super) fn take_proved(&mut self) -> Option<StagedCall> {
        self.calls.pop_front()
    }

    /// The call leaves without a seal: replayed, disposed or given up. The
    /// journal still tells what it did if it has the beginning.
    pub(super) fn take_unproved(&mut self) -> Option<StagedCall> {
        let call = self.calls.pop_front()?;
        self.left(&call, !call.lost_beginning());
        Some(call)
    }

    /// A complete seal does not have this call, so the journal never will.
    pub(super) fn take_unnamed(&mut self) -> Option<StagedCall> {
        let call = self.calls.pop_front()?;
        self.left(&call, false);
        Some(call)
    }

    fn left(&mut self, call: &StagedCall, has_beginning: bool) {
        if !has_beginning {
            let first = self.library_start == Some(call.position);
            self.judge_lost_beginning(&call.facts, first);
        }
        if let Some(doubt) = &mut self.doubt {
            doubt.calls += 1;
        }
    }

    /// A call without its beginning that did not wait.
    pub(super) fn note_lost_beginning(&mut self, call: &SemanticCall) {
        self.judge_lost_beginning(call, !self.seen);
        self.seen = true;
    }

    /// A call of this history was read that does not wait here.
    pub(super) fn note_passed(&mut self, function: &str) {
        self.seen |= function != LIBRARY_START;
    }

    /// The start of the library ends every handle from before it. That is no
    /// doubt when it is the first call of the history: it knows no handle yet.
    fn judge_lost_beginning(&mut self, call: &SemanticCall, first: bool) {
        let harmless = first && call.function == LIBRARY_START
            || crate::kinds::function_id(&call.function)
                .is_some_and(|function| !call_may_free_a_handle(function, call.rv));
        if !harmless {
            let began_ns = call.ts_ns.saturating_sub(call.duration_ns);
            let doubt = self.doubt.get_or_insert_with(|| Doubt {
                function: call.function.clone(),
                since_ns: call.ts_ns,
                began_ns,
                calls: 0,
            });
            doubt.began_ns = doubt.began_ns.min(began_ns);
        }
    }

    /// The first call that waits, if its handles are still the old ones.
    pub(super) fn front_without_doubt(&self) -> Option<&StagedCall> {
        let head = self.calls.front()?;
        let doubt = self.doubt.as_ref();
        doubt
            .is_none_or(|doubt| head.facts.ts_ns <= doubt.began_ns)
            .then_some(head)
    }

    /// Whether a handle may name another key now, and since which call.
    pub(super) fn doubt(&self) -> Option<&Doubt> {
        self.doubt.as_ref()
    }

    /// Another history begins: none of its handles is an old one.
    pub(super) fn begin_history(&mut self) {
        self.doubt = None;
        self.seen = !self.calls.is_empty();
        self.library_start = None;
        for at in 0..self.calls.len() {
            if self.calls[at].lost_beginning() && self.calls[at].facts.function != LIBRARY_START {
                let call = self.calls[at].facts.clone();
                self.judge_lost_beginning(&call, false);
            }
        }
    }
}
