//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

thread_local! {
    /// While a caller collects start-refusal lines (the deferred scan
    /// seal retries every pass and prints each distinct line once,
    /// through the display when it is open), they queue here instead
    /// of going to stderr. At most three per start (journal, sizes-off
    /// retry, ordinary), drained by the collecting caller.
    pub(super) static START_REFUSED_COLLECT: std::cell::RefCell<Option<Vec<String>>> =
        const { std::cell::RefCell::new(None) };
}

/// Print one start-refusal line, or queue it for the caller collecting
/// them (see [`collect_start_refused_lines`]).
pub(crate) fn emit_start_refused_line(line: String) {
    let unqueued = START_REFUSED_COLLECT.with(|collect| match collect.borrow_mut().as_mut() {
        Some(lines) => {
            lines.push(line);
            None
        }
        None => Some(line),
    });
    if let Some(line) = unqueued {
        let _ = crate::sink::try_stderr_line(&line);
    }
}

/// Run `start` with its start-refusal lines collected instead of
/// printed; returns its value and the lines in order. The previous
/// collection state is restored even if `start` unwinds.
pub(crate) fn collect_start_refused_lines<T>(start: impl FnOnce() -> T) -> (T, Vec<String>) {
    struct Restore(Option<Option<Vec<String>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(previous) = self.0.take() {
                START_REFUSED_COLLECT.with(|collect| *collect.borrow_mut() = previous);
            }
        }
    }
    let mut restore = Restore(Some(
        START_REFUSED_COLLECT.with(|collect| collect.replace(Some(Vec::new()))),
    ));
    let value = start();
    let previous = restore.0.take().unwrap_or_default();
    let lines = START_REFUSED_COLLECT
        .with(|collect| collect.replace(previous))
        .unwrap_or_default();
    (value, lines)
}

/// The stderr line for a refused attested start, printed once per
/// refused start with its control characters escaped (the stage cause
/// can carry a provider path). Only a journal start is key tracking;
/// an ordinary semantic lane (no `--key-operations`) names itself as
/// such.
pub(crate) fn start_refused_line(
    key_tracking: bool,
    refusal: &SemanticRefusal,
    error: &dyn std::fmt::Display,
) -> String {
    let stage = if key_tracking {
        "key tracking"
    } else {
        "semantic lane"
    };
    crate::render::escape_controls(&format!(
        "p11scope: {stage} start refused ({refusal}): {error}"
    ))
    .into_owned()
}
