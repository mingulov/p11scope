//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared test support.
//!
//! Process isolation stays unit-test-only; the typed failure envelope is
//! also written by privileged integration cells running under a cell
//! runner, so it ships in the library. Without the runner's environment
//! it records nothing and local behavior is unchanged.

#[cfg(test)]
pub(crate) mod fn_prefix;
#[cfg(test)]
pub(crate) mod isolation;
#[cfg(test)]
pub(crate) mod split_sources;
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
    /// exactly. OUT_DIR candidates come from the build layout beside
    /// the unit's deps dir (round 7: typed provenance for
    /// `concat!(env!("OUT_DIR"), ...)` targets, selected by
    /// dep-info consistency inside depcheck).
    #[test]
    fn real_tree_passes_depcheck() {
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let exe = std::env::current_exe().expect("current test binary path");
        let deps = exe.parent().expect("deps dir");
        let stem = exe.file_stem().expect("test binary file name");
        let depinfo_path = deps.join(stem).with_extension("d");
        let depinfo = std::fs::read_to_string(&depinfo_path).unwrap_or_else(|_| {
            panic!(
                "dep-info missing at {}: rebuild before testing",
                depinfo_path.display()
            )
        });
        let mut out_dirs = Vec::new();
        if let Some(profile) = deps.parent() {
            let build = profile.join("build");
            if let Ok(entries) = std::fs::read_dir(&build) {
                for entry in entries.flatten() {
                    let out = entry.path().join("out");
                    if out.is_dir() {
                        out_dirs.push(out);
                    }
                }
            }
        }
        out_dirs.sort();
        let active = |flag: &str| {
            flag == "test"
                || flag == "p11scope_journal_roots" && journal_roots_active()
                || flag == "p11scope_image_bank_proof" && image_bank_proof_active()
        };
        let allow = read_committed_allowlist(&manifest);
        let count = super::split_sources::depcheck(
            &manifest,
            "src/lib.rs",
            &depinfo,
            &active,
            &out_dirs,
            &allow,
        )
        .expect("real tree passes depcheck");
        assert!(count > 0, "non-vacuous file set");
    }

    /// Non-circular census twin (round 10 B1 item 5): every
    /// include-family invocation in each walked real-tree file's
    /// independently lexed tokens is a recorded site. Catches the
    /// scanner missing a position (nested, attribute, body) that the
    /// allowlist would otherwise silently never see.
    #[test]
    fn real_tree_scanner_census_complete() {
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let active = |flag: &str| {
            flag == "test"
                || flag == "p11scope_journal_roots" && journal_roots_active()
                || flag == "p11scope_image_bank_proof" && image_bank_proof_active()
        };
        super::split_sources::check_scanner_census(&manifest, "src/lib.rs", &active)
            .expect("real-tree census complete");
    }

    /// Shape gate (round 7, allowlisted in round 8): every
    /// include-adjacent invocation in the walked real-tree closure
    /// is a modeled form or an explicitly rowed R1/R2/R3 site. New
    /// shapes fail here loudly instead of widening a skip.
    #[test]
    fn real_tree_include_shapes_modeled() {
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let active = |flag: &str| {
            flag == "test"
                || flag == "p11scope_journal_roots" && journal_roots_active()
                || flag == "p11scope_image_bank_proof" && image_bank_proof_active()
        };
        let allow = read_committed_allowlist(&manifest);
        super::split_sources::check_include_shapes(&manifest, "src/lib.rs", &active, &allow)
            .expect("real-tree include shapes modeled");
    }

    /// Read the committed depcheck allowlist (round 8): every
    /// data-only mapping and R1/R2/R3 site in the real tree carries
    /// one explicit row (file:line plus reason), staleness-checked
    /// on every run.
    fn read_committed_allowlist(manifest: &std::path::Path) -> super::split_sources::Allowlist {
        let path = manifest.join("crates/devtools/cutscan/depcheck-allowlist.json");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("allowlist missing at {}", path.display()));
        super::split_sources::Allowlist::parse(&text).expect("allowlist parses")
    }
}
