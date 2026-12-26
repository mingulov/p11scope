//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The calls that wait for their proof, and whether the history of the keys
//! may go on after them.

use super::StagedCall;
use crate::semantics_objects::journal::{
    EndpointClass, call_leaves_key_history_whole, endpoint_class,
};
use std::collections::VecDeque;

/// The queue of one feed. A call leaves it with its proof or without one, and
/// a call without its beginning may have given a handle to another key. From
/// then on no handle of this history names a key: a wrong key is worse than an
/// unknown one. Only a new history ends the doubt.
#[derive(Default)]
pub(super) struct WaitingCalls {
    calls: VecDeque<StagedCall>,
    /// Calls taken without a proof since the doubt, the doubtful one included.
    doubt: Option<u64>,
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
        calls.filter(|call| call.lost_beginning).count()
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
        self.left(&call, !call.lost_beginning);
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
            self.note_lost_beginning(&call.facts.function, call.facts.rv);
        }
        if let Some(calls) = &mut self.doubt {
            *calls += 1;
        }
    }

    /// A call without its beginning, whether it waited or not. A function the
    /// journal does not follow cannot free a handle that is in use.
    pub(super) fn note_lost_beginning(&mut self, function: &str, rv: u64) {
        let harmless = crate::kinds::function_id(function).is_some_and(|function| {
            endpoint_class(function) != Some(EndpointClass::ModeledAffecting)
                || call_leaves_key_history_whole(function, rv)
        });
        if !harmless {
            self.doubt.get_or_insert(0);
        }
    }

    /// Whether a handle may name another key now, and how many calls were
    /// passed without a proof since.
    pub(super) fn doubt(&self) -> Option<u64> {
        self.doubt
    }

    /// Another history begins: none of its handles is an old one.
    pub(super) fn begin_history(&mut self) {
        self.doubt = None;
    }
}
