//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Use the observer's required Multi probe, not the aggregate doctor verdict.

use p11scope::doctor::{Check, Status};

/// The refusal as the observer binary prints it: the recipe names that
/// binary. Compare a spawned `p11scope`'s stderr with this.
#[allow(dead_code)]
pub fn refusal() -> Option<String> {
    in_process_refusal().map(|reason| {
        let probe = std::env::current_exe().expect("test executable path");
        as_observer(
            &reason,
            &probe.display().to_string(),
            env!("CARGO_BIN_EXE_p11scope"),
        )
    })
}

/// The refusal as this test process meets it: a capture run in process
/// (through the library, not the binary) names this test executable in
/// its recipe. Compare an in-process capture error with this.
#[allow(dead_code)]
pub fn in_process_refusal() -> Option<String> {
    refusal_from_checks(&p11scope::doctor::probe(None, None))
}

/// The in-process probe's setcap recipe names its own executable (this
/// test binary); the observer names itself. Every other byte is shared,
/// so retarget exactly the recipe's path and nothing else.
pub(crate) fn as_observer(reason: &str, probe: &str, observer: &str) -> String {
    let from = format!("=ep' {probe}, or use ");
    if reason.matches(&from).count() == 1 {
        reason.replacen(&from, &format!("=ep' {observer}, or use "), 1)
    } else {
        reason.to_string()
    }
}

pub(crate) fn refusal_from_checks(checks: &[Check]) -> Option<String> {
    let mut required = checks
        .iter()
        .filter(|check| check.name == "uprobe-multi attach (own libc)");
    let check = required
        .next()
        .expect("doctor omitted required Multi probe");
    assert!(required.next().is_none(), "duplicate required Multi probe");
    match &check.status {
        Status::Ok(_) => None,
        Status::Fail(reason)
            if is_denied(reason)
                || reason.starts_with("live capture unavailable: ")
                || reason.starts_with("live capture did not start: ") =>
        {
            Some(reason.clone())
        }
        status => panic!("unexpected required Multi probe status: {status:?}"),
    }
}

/// The permission refusal: it names the missing load capabilities and
/// the setcap recipe (`live capture needs CAP_…`), or, with the load set
/// (or `CAP_SYS_ADMIN`) held, blames other enforcement
/// (`live capture refused: …`).
pub fn is_denied(reason: &str) -> bool {
    reason.starts_with("live capture needs CAP_") || reason.starts_with("live capture refused: ")
}
