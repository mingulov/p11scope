//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::AttachBackend;
use super::CleanupWorker;
use super::drop_post_setup_capabilities_for;
use std::sync::{Arc, Mutex};

/// A multi session whose sets already equal the post-setup keep (the
/// unprivileged minimal set holds no `CAP_SYS_ADMIN` to shed) must
/// skip the shed entirely, including the worker drop: no `capset`
/// runs and no post-shed hook fires for a capture that never shed.
/// Fails while the shed runs unconditionally. The expectation is
/// derived from `post_setup_shed_needed` on the live sets, so the
/// twin holds as root too: a root test thread holds `CAP_SYS_ADMIN`
/// to shed, so the worker drop runs once with the keep there.
#[test]
fn post_setup_shed_skips_the_worker_drop_when_sets_are_already_at_keep() {
    let sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
    let keep = crate::caps::post_setup_keep(true, true, false, sets.effective);
    let needed = crate::caps::post_setup_shed_needed(keep, sets);
    let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    let worker = CleanupWorker::pre_start_with_drop_fn(Arc::new(move |keep: u64| {
        seen_clone.lock().unwrap().push(keep);
        Ok(())
    }));
    let mut retained = None;
    drop_post_setup_capabilities_for(
        AttachBackend::Multi,
        true,
        false,
        Some(&worker),
        &mut retained,
    )
    .expect("the shed succeeds");
    let seen = seen.lock().unwrap().clone();
    if needed {
        assert_eq!(
            seen,
            vec![keep],
            "the worker drop must run once with the keep when the shed changes the live sets"
        );
    } else {
        assert!(
            seen.is_empty(),
            "the worker drop must not run when the shed changes nothing"
        );
    }
}

/// An owned `run` session never sheds, including the worker drop:
/// it keeps `CAP_SYS_ADMIN` when held (bisected to be50cad25: the
/// shed broke owned pause_auto, and the gated operation is not yet
/// identified; controller ruling 2026-11-08, F1, so owned keeps the
/// full set like v0.6.0); a setcap `run` needs none. Non-vacuous
/// as root (a root test thread holds `CAP_SYS_ADMIN` to shed);
/// unprivileged threads skip either way.
#[test]
fn post_setup_shed_skips_owned_runs_entirely() {
    let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    let worker = CleanupWorker::pre_start_with_drop_fn(Arc::new(move |keep: u64| {
        seen_clone.lock().unwrap().push(keep);
        Ok(())
    }));
    let mut retained = None;
    drop_post_setup_capabilities_for(
        AttachBackend::Multi,
        true,
        true,
        Some(&worker),
        &mut retained,
    )
    .expect("an owned no-op shed succeeds");
    assert!(
        seen.lock().unwrap().is_empty(),
        "the worker drop must not run for an owned session (F1)"
    );
}
