//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/capture_profile.rs
//!
//! End-of-capture caller exe re-read for the terminal frame. Lives
//! outside the parent ratchet row; included via `mod`.

use super::{
    Engine, Owned, Scope, emit_capture_diagnostic, reconcile_end_caller_exec, render,
    resolve_pid_caller, target_exec_line,
};

/// Reconcile the end-of-capture caller identity against the
/// attach-time caller: returns the reconciled caller for a `--pid`
/// capture, else the attach-time caller unchanged.
pub(super) fn reconcile_terminal_caller(
    scope: &Scope,
    target_caller: &Option<render::CaptureCaller>,
    owned: &Option<&mut Owned>,
    engine: &Engine,
) -> Option<render::CaptureCaller> {
    // The end-of-capture exe re-read: a mid-capture exec keeps the
    // attach-time name (calls the first program made are never
    // relabeled) and discloses the end-of-capture program, and the
    // stderr note names both. The transition is claimed only when
    // the re-read binds the same retained pin (the owned child's,
    // else the named view's), so a recycled pid with no pin can
    // never misattach an unrelated program's exe; an unknown end
    // read keeps the attach-time identity.
    match (scope, target_caller) {
        (Scope::Pid(pid), Some(attach)) => {
            let owned_pin = owned
                .as_deref()
                .and_then(|owned| owned.child.as_ref())
                .filter(|child| child.pid() == *pid)
                .map(|child| child.pin());
            let engine_pin = engine.pid_target_pin(*pid);
            let pin = owned_pin.or(engine_pin.as_deref());
            let reconciled =
                reconcile_end_caller_exec(attach, resolve_pid_caller(*pid, pin), pin.is_some());
            if let (Some(from), Some(to)) =
                (reconciled.exe.as_deref(), reconciled.exec_to_exe.as_deref())
            {
                emit_capture_diagnostic(&target_exec_line(*pid, from, to));
            }
            Some(reconciled)
        }
        _ => target_caller.clone(),
    }
}
