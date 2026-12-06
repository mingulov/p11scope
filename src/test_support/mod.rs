//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared test support.
//!
//! Process isolation stays unit-test-only; the typed failure envelope is
//! also written by privileged integration cells running under a cell
//! runner, so it ships in the library. Without the runner's environment
//! it records nothing and local behavior is unchanged.

#[cfg(test)]
pub(crate) mod isolation;
#[cfg(test)]
pub(crate) mod split_sources;
#[cfg(test)]
mod split_sources_twin;
#[cfg(test)]
pub(crate) mod test_paths;
pub mod typed_failure;

#[cfg(test)]
mod depcheck_twin_tests {
    #[cfg(p11scope_journal_roots)]
    fn journal_roots_active() -> bool {
        true
    }

    #[cfg(not(p11scope_journal_roots))]
    fn journal_roots_active() -> bool {
        false
    }

    #[cfg(p11scope_image_bank_proof)]
    fn image_bank_proof_active() -> bool {
        true
    }

    #[cfg(not(p11scope_image_bank_proof))]
    fn image_bank_proof_active() -> bool {
        false
    }

    /// Healthy twin (round 5): the real lib crate passes the
    /// cross-check. Lib-unit only (integration units compile different
    /// roots): the dep-info unit is selected deterministically as the
    /// `.d` file sharing this test binary's metadata hash (same unit,
    /// same flags, `cfg(test)` active). Flag values come from this
    /// unit's own compilation, so pruning matches the dep-info unit
    /// exactly.
    #[test]
    fn real_tree_passes_depcheck() {
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let exe = std::env::current_exe().expect("current test binary path");
        let stem = exe.file_stem().expect("test binary file name");
        let depinfo_path = exe
            .parent()
            .expect("deps dir")
            .join(stem)
            .with_extension("d");
        let depinfo = std::fs::read_to_string(&depinfo_path).unwrap_or_else(|_| {
            panic!(
                "dep-info missing at {}: rebuild before testing",
                depinfo_path.display()
            )
        });
        let active = |flag: &str| {
            flag == "test"
                || flag == "p11scope_journal_roots" && journal_roots_active()
                || flag == "p11scope_image_bank_proof" && image_bank_proof_active()
        };
        let count = super::split_sources::depcheck(&manifest, "src/lib.rs", &depinfo, &active)
            .expect("real tree passes depcheck");
        assert!(count > 0, "non-vacuous file set");
    }
}
