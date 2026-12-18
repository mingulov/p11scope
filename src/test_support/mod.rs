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
pub(crate) mod item_pins;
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

    fn feature_flag_active(flag: &str) -> Option<bool> {
        match flag {
            "feature=\"default\"" => Some(cfg!(feature = "default")),
            "feature=\"wide-detailed-2112\"" => Some(cfg!(feature = "wide-detailed-2112")),
            "feature=\"unsafe-unvalidated-metadata\"" => {
                Some(cfg!(feature = "unsafe-unvalidated-metadata"))
            }
            "feature=\"stub-object-attributes\"" => Some(cfg!(feature = "stub-object-attributes")),
            "feature=\"skip-attribution\"" => Some(cfg!(feature = "skip-attribution")),
            "feature=\"h6-reexec-diagnostic\"" => Some(cfg!(feature = "h6-reexec-diagnostic")),
            "feature=\"getter-read-sites\"" => Some(cfg!(feature = "getter-read-sites")),
            _ => None,
        }
    }

    fn known_feature_flag_active(flag: &str) -> bool {
        feature_flag_active(flag).unwrap_or_else(|| panic!("unknown feature cfg flag {flag:?}"))
    }

    fn walker_flag_active(flag: &str) -> bool {
        if flag.starts_with("feature=") {
            return known_feature_flag_active(flag);
        }
        flag == "test"
            || flag == "p11scope_journal_roots" && journal_roots_active()
            || flag == "p11scope_image_bank_proof" && image_bank_proof_active()
    }

    fn cfg_predicate_tokens(text: &str) -> proc_macro2::TokenStream {
        text.parse().expect("cfg predicate tokens lex")
    }

    #[test]
    fn cfg_feature_key_values_compose() {
        let active = |flag: &str| flag == "test" || flag == "feature=\"enabled\"";
        assert!(super::split_sources::cfg_tokens_active(
            &cfg_predicate_tokens(r#"feature = "enabled""#),
            &active
        ));
        assert!(!super::split_sources::cfg_tokens_active(
            &cfg_predicate_tokens(r#"feature = "disabled""#),
            &active
        ));
        assert!(super::split_sources::cfg_tokens_active(
            &cfg_predicate_tokens(r#"all(test, feature = "enabled",)"#),
            &active
        ));
        assert!(!super::split_sources::cfg_tokens_active(
            &cfg_predicate_tokens(r#"not(feature = "enabled")"#),
            &active
        ));
    }

    #[test]
    fn cfg_unknown_key_values_stay_conservative() {
        let inactive = |_: &str| false;
        assert!(super::split_sources::cfg_tokens_active(
            &cfg_predicate_tokens(r#"target_os = "linux""#),
            &inactive
        ));
        assert!(super::split_sources::cfg_tokens_active(
            &cfg_predicate_tokens(r#"feature = 1"#),
            &inactive
        ));
    }

    #[test]
    fn feature_flags_follow_this_units_compilation() {
        assert_eq!(
            feature_flag_active("feature=\"default\""),
            Some(cfg!(feature = "default"))
        );
        assert_eq!(
            feature_flag_active("feature=\"wide-detailed-2112\""),
            Some(cfg!(feature = "wide-detailed-2112"))
        );
        assert_eq!(
            feature_flag_active("feature=\"unsafe-unvalidated-metadata\""),
            Some(cfg!(feature = "unsafe-unvalidated-metadata"))
        );
        assert_eq!(
            feature_flag_active("feature=\"stub-object-attributes\""),
            Some(cfg!(feature = "stub-object-attributes"))
        );
        assert_eq!(
            feature_flag_active("feature=\"skip-attribution\""),
            Some(cfg!(feature = "skip-attribution"))
        );
        assert_eq!(
            feature_flag_active("feature=\"h6-reexec-diagnostic\""),
            Some(cfg!(feature = "h6-reexec-diagnostic"))
        );
        assert_eq!(
            feature_flag_active("feature=\"getter-read-sites\""),
            Some(cfg!(feature = "getter-read-sites"))
        );
        assert_eq!(feature_flag_active("feature=\"mystery\""), None);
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
        let active = walker_flag_active;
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

    /// Module-closure dep-info leg: the recursive declaration
    /// enumeration of the journal facade agrees with what rustc
    /// compiled into this very unit (same binary, same flags, so the
    /// probes below match the dep-info unit exactly). Direction A:
    /// every member whose gating chain is active here appears in this
    /// unit's dep-info. Direction B: every dep-info file under the
    /// module directory is an active enumerated member. Unknown cfg
    /// flags fail closed (panic) instead of silently pruning or
    /// keeping. Together with the integration self-check
    /// (enumeration equals the golden list), this pins the golden
    /// list against rustc itself — including the out-of-directory
    /// descendants no directory walk can see.
    #[test]
    fn journal_module_closure_matches_depinfo() {
        const FACADE: &str = "src/semantics_objects/journal.rs";
        const MODULE_DIR: &str = "src/semantics_objects/journal/";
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
        let prereqs = super::split_sources::parse_depinfo(&depinfo).expect("dep-info parses");
        let manifest_str = manifest.to_str().expect("utf8 manifest path");
        let prefix = format!("{manifest_str}/");
        // rustc records includes and path edges as spelled
        // (`journal/../../x.rs`); normalize lexically so the
        // subtree filter sees the real location. Anything
        // escaping the root is outside the crate's sources.
        let normalize = |path: &str| -> Option<String> {
            let mut parts: Vec<&str> = Vec::new();
            for component in path.split('/') {
                match component {
                    "" | "." => {}
                    ".." => {
                        parts.pop()?;
                    }
                    normal => parts.push(normal),
                }
            }
            Some(parts.join("/"))
        };
        let compiled: std::collections::HashSet<String> = prereqs
            .into_iter()
            .filter_map(|path| {
                let rel = if let Some(rel) = path.strip_prefix(&prefix) {
                    rel.to_string()
                } else if std::path::Path::new(&path).is_absolute() {
                    return None;
                } else {
                    path
                };
                normalize(&rel)
            })
            .collect();
        assert!(compiled.len() > 100, "non-vacuous dep-info file set");
        let members = super::split_sources::module_closure_members_at(&manifest, FACADE)
            .expect("journal declarations resolve");
        let mut pruned = std::collections::HashSet::new();
        for member in &members {
            let active = member
                .chain
                .iter()
                .all(|pred| super::split_sources::cfg_tokens_active(pred, &closure_flag_active));
            if active {
                pruned.insert(member.file.clone());
            }
        }
        assert!(!pruned.is_empty(), "non-vacuous pruned member set");
        for file in &pruned {
            assert!(
                compiled.contains(file),
                "{file} enumerated but not compiled here"
            );
        }
        let mut under_dir = 0;
        for file in &compiled {
            // Rust sources only: data includes are not modules
            // (include shapes are governed crate-wide elsewhere).
            if file.starts_with(MODULE_DIR) && file.ends_with(".rs") {
                under_dir += 1;
                assert!(pruned.contains(file), "{file} compiled but not enumerated");
            }
        }
        assert!(under_dir > 0, "non-vacuous module-subtree dep-info set");
    }

    /// Cfg flags the dep-info leg understands: `test` is always
    /// active in test units, the proof flags come from this unit's
    /// own compilation. Anything else panics (fail closed) instead
    /// of silently pruning a member rustc compiled or keeping one
    /// it did not.
    fn closure_flag_active(flag: &str) -> bool {
        match flag {
            "test" => true,
            "p11scope_journal_roots" => journal_roots_active(),
            "p11scope_image_bank_proof" => image_bank_proof_active(),
            _ if flag.starts_with("feature=") => known_feature_flag_active(flag),
            unknown => panic!("dep-info leg: unknown cfg flag {unknown:?}"),
        }
    }

    #[test]
    fn closure_flag_active_pins_test_and_refuses_unknown() {
        assert!(closure_flag_active("test"));
        assert_eq!(
            closure_flag_active("p11scope_journal_roots"),
            journal_roots_active()
        );
        assert_eq!(
            closure_flag_active("p11scope_image_bank_proof"),
            image_bank_proof_active()
        );
    }

    #[test]
    #[should_panic(expected = "unknown cfg flag")]
    fn closure_flag_active_refuses_unknown() {
        closure_flag_active("mystery_flag");
    }

    /// Non-circular census twin (round 10 B1 item 5): every
    /// include-family invocation in each walked real-tree file's
    /// independently lexed tokens is a recorded site. Catches the
    /// scanner missing a position (nested, attribute, body) that the
    /// allowlist would otherwise silently never see.
    #[test]
    fn real_tree_scanner_census_complete() {
        let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let active = walker_flag_active;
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
        let active = walker_flag_active;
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
