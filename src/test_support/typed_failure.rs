//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed failure records for known-failing privileged lib tests.
//!
//! The privileged runner points `P11SCOPE_TYPED_FAILURE_PATH` at one empty
//! per-cell path. A known-failing reproducer writes its closed typed branch
//! there before failing; libtest output and log text are never part of the
//! typed signature.
//!
//! Cell runners (the witness CLI cells) bind the record to the run: the
//! runner also sets `P11SCOPE_TYPED_FAILURE_RUN_ID` and the reproducer
//! writes the `{cell, run_id, signature}` envelope through
//! [`record_bound_failure`]. The checker accepts the envelope only when
//! its cell and run id equal the result row's, so a stale sidecar from a
//! reused output directory can never authenticate another run's row.

#[allow(dead_code)] // active once the first privileged known-failing row lands
pub(crate) const TYPED_FAILURE_PATH_ENV: &str = "P11SCOPE_TYPED_FAILURE_PATH";

/// The run id the cell runner binds typed failure envelopes to.
pub const TYPED_FAILURE_RUN_ID_ENV: &str = "P11SCOPE_TYPED_FAILURE_RUN_ID";

fn write_failure_to_path(signature: &serde_json::Value, path: &std::ffi::OsStr) {
    let encoded = serde_json::to_string(signature).expect("typed signature serializes");
    std::fs::write(path, encoded + "\n").expect("typed failure sidecar must be writable");
}

/// Records the exact typed failure branch for the current cell when the
/// runner supplied a sidecar path. Without the runner there is no typed
/// result stream, so local assertion behavior is unchanged.
#[allow(dead_code)] // active once the first privileged known-failing row lands
pub(crate) fn record_failure(signature: &serde_json::Value) {
    assert!(
        signature
            .as_object()
            .is_some_and(|object| !object.is_empty())
    );
    let Some(path) = std::env::var_os(TYPED_FAILURE_PATH_ENV) else {
        return;
    };
    write_failure_to_path(signature, &path);
}

/// Records `signature` and fails the test without putting semantic state in
/// the panic text. The panic is only the libtest failure trigger; the typed
/// sidecar is the oracle record.
#[allow(dead_code)] // active once the first privileged known-failing row lands
pub(crate) fn fail(signature: serde_json::Value) -> ! {
    record_failure(&signature);
    panic!("typed known-failing oracle fired")
}

/// Whether the runner supplied a sidecar path: without it there is no
/// typed result stream and the caller keeps its local assertion behavior.
pub fn runner_present() -> bool {
    std::env::var_os(TYPED_FAILURE_PATH_ENV).is_some()
}

/// Reads the run id the cell runner binds envelopes to, failing loud
/// when the runner supplied a sidecar path without one.
fn bound_run_id() -> String {
    match std::env::var(TYPED_FAILURE_RUN_ID_ENV) {
        Ok(run_id) if !run_id.is_empty() => run_id,
        _ => panic!(
            "typed failure run binding missing: the runner set {TYPED_FAILURE_PATH_ENV} \
             without {TYPED_FAILURE_RUN_ID_ENV}"
        ),
    }
}

/// Records the run-bound `{cell, run_id, signature}` envelope for the
/// current cell when the runner supplied a sidecar path. Without the
/// runner there is no typed result stream, so nothing is recorded and
/// local assertion behavior is unchanged.
pub fn record_bound_failure(cell: &str, signature: &serde_json::Value) {
    assert!(!cell.is_empty(), "typed failure cell must be nonempty");
    assert!(
        signature
            .as_object()
            .is_some_and(|object| !object.is_empty())
    );
    let Some(path) = std::env::var_os(TYPED_FAILURE_PATH_ENV) else {
        return;
    };
    let envelope = serde_json::json!({
        "cell": cell,
        "run_id": bound_run_id(),
        "signature": signature,
    });
    write_failure_to_path(&envelope, &path);
}

/// Records the run-bound envelope and fails the test without putting
/// semantic state in the panic text. The panic is only the libtest
/// failure trigger; the typed sidecar is the oracle record.
pub fn fail_bound(cell: &str, signature: serde_json::Value) -> ! {
    record_bound_failure(cell, &signature);
    panic!("typed known-failing oracle fired")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn lock_env() -> MutexGuard<'static, ()> {
        ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "p11scope-typed-failure-{}-{}",
            std::process::id(),
            name
        ));
        std::fs::create_dir_all(&directory).expect("temp dir");
        directory
    }

    #[test]
    fn write_failure_to_path_preserves_the_exact_json_object() {
        let directory = scratch_dir("flat");
        let path = directory.join("signature.json");
        let signature = json!({"cell":"X","branch":"exactly_one_module"});
        write_failure_to_path(&signature, path.as_os_str());
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("sidecar"))
                .expect("sidecar json");
        assert_eq!(written, signature);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&directory);
    }

    #[test]
    fn bound_failure_writes_the_cell_run_envelope() {
        let _guard = lock_env();
        let directory = scratch_dir("bound");
        let path = directory.join("cell.typed-failure.json");
        // SAFETY: the env lock serializes every test that touches the
        // process environment, so no other thread observes the swap.
        unsafe {
            std::env::set_var(TYPED_FAILURE_PATH_ENV, &path);
            std::env::set_var(TYPED_FAILURE_RUN_ID_ENV, "run-1");
        }
        let signature = json!({"cell":"X","branch":"exactly_one_module"});
        record_bound_failure("X", &signature);
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("sidecar"))
                .expect("sidecar json");
        assert_eq!(
            written,
            json!({"cell": "X", "run_id": "run-1", "signature": signature})
        );
        // SAFETY: same lock as above.
        unsafe {
            std::env::remove_var(TYPED_FAILURE_PATH_ENV);
            std::env::remove_var(TYPED_FAILURE_RUN_ID_ENV);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&directory);
    }

    #[test]
    fn bound_failure_without_a_runner_records_nothing() {
        let _guard = lock_env();
        let directory = scratch_dir("absent");
        let path = directory.join("cell.typed-failure.json");
        // SAFETY: the env lock serializes every test that touches the
        // process environment, so no other thread observes the swap.
        unsafe {
            std::env::remove_var(TYPED_FAILURE_PATH_ENV);
            std::env::remove_var(TYPED_FAILURE_RUN_ID_ENV);
        }
        assert!(!runner_present());
        record_bound_failure("X", &json!({"cell":"X","branch":"exactly_one_module"}));
        assert!(!path.exists(), "no typed stream means no sidecar");
        let _ = std::fs::remove_dir(&directory);
    }

    #[test]
    #[should_panic(expected = "typed failure run binding missing")]
    fn bound_failure_without_a_run_id_fails_loud() {
        let _guard = lock_env();
        let directory = scratch_dir("unbound");
        let path = directory.join("cell.typed-failure.json");
        // SAFETY: the env lock serializes every test that touches the
        // process environment, so no other thread observes the swap.
        unsafe {
            std::env::set_var(TYPED_FAILURE_PATH_ENV, &path);
            std::env::remove_var(TYPED_FAILURE_RUN_ID_ENV);
        }
        record_bound_failure("X", &json!({"cell":"X","branch":"exactly_one_module"}));
    }
}
