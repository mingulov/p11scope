//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/regress071_privileged_tests.rs
//! Evidence-dir env guard for the short-lived stream finish tests.
use super::*;

/// Serializes the finish tests that mutate `R071C_EVIDENCE_DIR_ENV`;
/// no other test in the process touches that variable.
pub(super) static R071C_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Restores the evidence-dir env var on drop. Held with
/// `R071C_ENV_LOCK` (see the engine diagnostics guard idiom).
pub(super) struct RestoreEvidenceDirEnv {
    previous: Option<std::ffi::OsString>,
}

impl RestoreEvidenceDirEnv {
    pub(super) fn set(dir: &Path) -> Self {
        let previous = std::env::var_os(R071C_EVIDENCE_DIR_ENV);
        // SAFETY: held under R071C_ENV_LOCK; restored on drop.
        unsafe {
            std::env::set_var(R071C_EVIDENCE_DIR_ENV, dir);
        }
        Self { previous }
    }

    pub(super) fn cleared() -> Self {
        let previous = std::env::var_os(R071C_EVIDENCE_DIR_ENV);
        // SAFETY: held under R071C_ENV_LOCK; restored on drop.
        unsafe {
            std::env::remove_var(R071C_EVIDENCE_DIR_ENV);
        }
        Self { previous }
    }
}

impl Drop for RestoreEvidenceDirEnv {
    fn drop(&mut self) {
        // SAFETY: held under R071C_ENV_LOCK.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var(R071C_EVIDENCE_DIR_ENV, value),
                None => std::env::remove_var(R071C_EVIDENCE_DIR_ENV),
            }
        }
    }
}
