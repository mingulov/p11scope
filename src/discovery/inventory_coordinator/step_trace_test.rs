//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

//! Order trace of the steps and releases of native owner preparation.
//! The hooks sit in the engine and budget functions that are called,
//! not in the caller, so the order a test sees is the order the
//! product runs. A test may also force named steps to fail. Outside
//! `record` the hooks do nothing; production builds contain neither
//! the module nor the calls.

use std::cell::RefCell;

#[derive(Default)]
struct Trace {
    log: Vec<String>,
    fail: Vec<&'static str>,
}

thread_local! {
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

/// Run `action` with the steps in `fail` refused, and return the order
/// of every step it reached.
pub(crate) fn record<T>(fail: &[&'static str], action: impl FnOnce() -> T) -> (T, Vec<String>) {
    TRACE.with(|slot| {
        *slot.borrow_mut() = Some(Trace {
            log: Vec::new(),
            fail: fail.to_vec(),
        });
    });
    let out = action();
    let trace = TRACE.with(|slot| slot.borrow_mut().take());
    (out, trace.expect("armed above").log)
}

pub(crate) fn note(event: impl Into<String>) {
    TRACE.with(|slot| {
        if let Some(trace) = slot.borrow_mut().as_mut() {
            trace.log.push(event.into());
        }
    });
}

/// Record one step; an error means the test refuses it.
pub(crate) fn step(name: &'static str) -> Result<(), String> {
    note(name);
    let refused = TRACE.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|trace| trace.fail.contains(&name))
    });
    if refused {
        Err(format!("forced {name}"))
    } else {
        Ok(())
    }
}
