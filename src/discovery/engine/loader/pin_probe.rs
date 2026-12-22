//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader.rs

use super::*;

/// One scripted pin-probe answer for `pin_probe_script`, consumed in order
/// by the next probe of the same kind. A probe that meets an answer of the
/// other kind panics: the script no longer matches the code's observation
/// sequence, which is a test bug, never a fallback to the live pin.
#[derive(Debug)]
pub(crate) enum PinProbeAnswer {
    Exited(Result<bool, String>),
    State(Option<Result<OriginalGenerationState, String>>),
}

impl Engine {
    /// Pops the next scripted exit answer, if the test armed one. A queued
    /// answer of the other kind is a script/code desync and panics loudly.
    pub(crate) fn pop_pin_probe_exited(&self) -> Option<Result<bool, String>> {
        let mut script = self.loader.pin_probe_script.borrow_mut();
        match script.front() {
            None => None,
            Some(PinProbeAnswer::Exited(_)) => {
                let Some(PinProbeAnswer::Exited(answer)) = script.pop_front() else {
                    unreachable!("the front was just matched as Exited");
                };
                Some(answer)
            }
            Some(PinProbeAnswer::State(_)) => {
                panic!("pin probe script desync: an exit probe met a queued state answer");
            }
        }
    }

    /// Pops the next scripted generation-state answer, if the test armed
    /// one. A queued answer of the other kind is a script/code desync and
    /// panics loudly.
    pub(crate) fn pop_pin_probe_state(
        &self,
    ) -> Option<Option<Result<OriginalGenerationState, String>>> {
        let mut script = self.loader.pin_probe_script.borrow_mut();
        match script.front() {
            None => None,
            Some(PinProbeAnswer::State(_)) => {
                let Some(PinProbeAnswer::State(answer)) = script.pop_front() else {
                    unreachable!("the front was just matched as State");
                };
                Some(answer)
            }
            Some(PinProbeAnswer::Exited(_)) => {
                panic!("pin probe script desync: a state probe met a queued exit answer");
            }
        }
    }
}
