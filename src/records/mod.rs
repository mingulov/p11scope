//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed gap, refusal, skip, deferral and coverage kinds.
//!
//! Beside-built owner (v0.7.3 lane `v073-beside-records`, base
//! "810cadbdb"): this module will own every record kind once the wave 4B
//! producer switches land. Until the switch it is declared
//! `#[cfg(test)]` and changes no shipped byte.
//!
//! Old owners, all mirrored live (`MIRRORS.toml`, `CALLERS.md`):
//! `plan` (refusal kinds and classifiers), `discovery::scan` and
//! `render` (skip vocabulary and the capture projection),
//! `discovery::{inventory_coordinator, handle_table, identity}` and
//! `discovery::engine` (deferral vocabulary), `discovery::caller_registry`
//! and `render` (coverage vocabulary and the verdict gate).
//!
//! Same behaviour as the old owners: same bounds, same refusals, same
//! text. Every port is byte-identical; the differential tests call the
//! old items directly. No PKCS#11 name appears here: function-name
//! recognition stays in `kinds` (taken as a verdict input), and the
//! manifest selection types appear only in one coverage fixture.

pub(crate) mod catalogue;
pub(crate) mod coverage;
pub(crate) mod deferral;
pub(crate) mod gap;
pub(crate) mod parse_facts;
pub(crate) mod refusal;
pub(crate) mod skip;

#[cfg(test)]
mod tests {
    use std::process::Command;

    /// Every lane file carries its SPDX identity: comment-capable files
    /// inline, commentless files (strict JSON, byte-exact TSV) through
    /// an adjacent `.license` sidecar. A new file without either fails.
    #[test]
    fn license_annotations_cover_every_lane_file() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let inline: &[(&str, &str)] = &[
            ("rs", "SPDX-License-Identifier: GPL-3.0-or-later"),
            ("sh", "SPDX-License-Identifier: GPL-3.0-or-later"),
            ("py", "SPDX-License-Identifier: GPL-3.0-or-later"),
            ("md", "SPDX-License-Identifier: GPL-3.0-or-later"),
            ("toml", "SPDX-License-Identifier: GPL-3.0-or-later"),
        ];
        let mut checked = 0;
        for dir in ["src/records", "architecture"] {
            let entries = std::fs::read_dir(root.join(dir)).expect("read lane dir");
            for entry in entries {
                let path = entry.expect("dir entry").path();
                if !path.is_file() {
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name.ends_with(".license") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read lane file");
                let covered = match path.extension().and_then(|ext| ext.to_str()) {
                    Some(ext) if inline.iter().any(|(wanted, _)| *wanted == ext) => {
                        let marker = inline.iter().find(|(wanted, _)| *wanted == ext).unwrap().1;
                        text.lines().take(3).any(|line| line.contains(marker))
                    }
                    _ => {
                        let sidecar = path.with_extension(format!(
                            "{}.license",
                            path.extension().and_then(|ext| ext.to_str()).unwrap_or("")
                        ));
                        sidecar.is_file()
                            && std::fs::read_to_string(&sidecar)
                                .map(|side| {
                                    side.contains("SPDX-License-Identifier:")
                                        && side.contains("SPDX-FileCopyrightText:")
                                })
                                .unwrap_or(false)
                    }
                };
                assert!(covered, "no SPDX annotation for {}", path.display());
                checked += 1;
            }
        }
        assert!(
            checked >= 10,
            "lane file coverage went backwards: {checked}"
        );
    }

    /// Writes the probe fixture tree (v4 layout) into `dir`.
    fn write_probe_fixture(dir: &std::path::Path) {
        for (name, content) in [
            ("src/lib.rs", PROBE_LIB_RS),
            ("src/owner.rs", PROBE_OWNER_RS),
            ("src/user.rs", PROBE_USER_RS),
            ("src/user2.rs", PROBE_USER2_RS),
            ("src/mid.rs", PROBE_MID_RS),
            ("src/off.rs", PROBE_OFF_RS),
            ("src/inner.rs", PROBE_INNER_RS),
            ("src/inner/deep.rs", PROBE_DEEP_RS),
            ("tests/t1.rs", PROBE_T1_RS),
            ("tests/t2.rs", PROBE_T2_RS),
            ("tests/support/helper.rs", PROBE_HELPER_RS),
            ("stray.rs", PROBE_STRAY_RS),
            ("MIRRORS.toml", PROBE_MIRRORS_TOML),
            ("CALLERS.md", PROBE_CALLERS_MD),
        ] {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).expect("fixture dir");
            std::fs::write(&path, content).expect("write fixture");
        }
    }

    /// Live (bare, method) mirrors from a MIRRORS.toml (strict
    /// mini-parse: anything unexpected fails loudly).
    fn read_mirror_sets(
        path: &std::path::Path,
    ) -> (Vec<String>, Vec<super::parse_facts::MethodMirror>) {
        let toml = std::fs::read_to_string(path).expect("read mirrors");
        let mut bare = Vec::new();
        let mut methods = Vec::new();
        let mut item: Option<String> = None;
        let mut live = false;
        let mut flush = |item: &mut Option<String>, live: &mut bool| {
            if std::mem::replace(live, false) {
                if let Some(name) = item.take() {
                    if name.contains("::") {
                        let ident = name.rsplit("::").next().expect("ident").to_string();
                        methods.push(super::parse_facts::MethodMirror { ident, item: name });
                    } else {
                        bare.push(name);
                    }
                }
            } else {
                item.take();
            }
        };
        for line in toml.lines() {
            let line = line.trim();
            if line == "[[mirrors]]" {
                flush(&mut item, &mut live);
            } else if let Some(value) = line.strip_prefix("item = ") {
                item = Some(value.trim().trim_matches('"').to_string());
            } else if let Some(value) = line.strip_prefix("live = ") {
                live = value.trim() == "true";
            } else if line.is_empty()
                || line.starts_with('#')
                || line.starts_with("old")
                || line.starts_with("state")
                || line.starts_with("schema")
                || line.starts_with("crate")
            {
                continue;
            } else {
                panic!("unexpected mirrors line: {line:?}");
            }
        }
        flush(&mut item, &mut live);
        (bare, methods)
    }

    /// Writes facts JSON for a fixture tree (in-process syn).
    ///
    /// Mirrors come from the fixture's own MIRRORS.toml; the probe
    /// re-parses the same file and refuses on any drift, so the
    /// two sides cannot disagree silently.
    fn write_probe_facts(dir: &std::path::Path) -> std::path::PathBuf {
        let (bare, methods) = read_mirror_sets(&dir.join("MIRRORS.toml"));
        let mirrored = super::parse_facts::MirroredIdents::new(bare, methods).expect("mirrored");
        let mut files = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(top) = stack.pop() {
            let mut entries: Vec<_> = std::fs::read_dir(&top)
                .expect("read fixture dir")
                .map(|entry| entry.expect("fixture entry").path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                    files.push(
                        path.strip_prefix(dir)
                            .expect("relative")
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
        files.sort();
        let facts = super::parse_facts::facts_for_tree(dir, &files, &mirrored);
        let json = serde_json::to_string(&facts).expect("serialize facts");
        let out = dir.join("facts.json");
        std::fs::write(&out, &json).expect("write facts");
        out
    }

    /// Runs a probe fixture subcommand against `dir`.
    fn probe_output(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
        let root = env!("CARGO_MANIFEST_DIR");
        let facts = write_probe_facts(dir);
        let mut command = Command::new("python3");
        command
            .arg("-I")
            .arg(format!("{root}/src/records/callers_probe.py"))
            .arg("--root")
            .arg(dir)
            .arg("--mirrors")
            .arg(dir.join("MIRRORS.toml"))
            .arg("--callers")
            .arg(dir.join("CALLERS.md"))
            .arg("--facts")
            .arg(&facts);
        for arg in args {
            command.arg(arg);
        }
        command.output().expect("run probe")
    }

    /// Probe apply: declaration renames at marker lines, same-file
    /// impl headers, twin-impl verdicts, and import rewrites through
    /// braces, aliases, re-exports, bare-enum-first paths, `super`
    /// paths, `#[path]` modules and cross-crate roots.
    #[test]
    fn probe_apply_pins_renames_verdicts_and_imports() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-apply-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_probe_fixture(&dir);
        let output = probe_output(&dir, &["apply"]);
        assert!(
            output.status.success(),
            "probe apply failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(got, PROBE_APPLY_EXPECTED, "fixture dir: {}", dir.display());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Probe parse: canned compiler errors attribute exactly --
    /// resolution failures to bare idents, E0599 pairs (dot and
    /// UFCS) to methods, unknown shapes to typed R rows.
    /// Probe-suffixed receivers (aliased or glob imports keep
    /// resolving the renamed type) attribute to their scope.
    #[test]
    fn probe_parse_pins_error_attribution() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-parse-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_probe_fixture(&dir);
        let errors = dir.join("errors.json");
        std::fs::write(&errors, PROBE_ERRORS_JSON).expect("write errors");
        let output = probe_output(&dir, &["parse", "--errors", errors.to_str().unwrap()]);
        assert!(
            output.status.success(),
            "probe parse failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(got, PROBE_PARSE_EXPECTED, "fixture dir: {}", dir.display());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Probe parse refuses loudly: unrewritten imports (suppressed
    /// use sites), botched rewrites (probe name in a failed
    /// import), and E0599 scope drift.
    #[test]
    fn probe_parse_refuses_loudly() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-refuses-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_probe_fixture(&dir);
        for (name, payload, reason) in [
            (
                "unrewritten",
                PROBE_BAD_UNREWRITTEN_JSON,
                "probe-unrewritten-import",
            ),
            ("scope", PROBE_BAD_SCOPE_JSON, "probe-e0599-scope-mismatch"),
            ("leak", PROBE_BAD_LEAK_JSON, "probe-rewrite-broke-import"),
        ] {
            let errors = dir.join(format!("{name}.json"));
            std::fs::write(&errors, payload).expect("write errors");
            let output = probe_output(&dir, &["parse", "--errors", errors.to_str().unwrap()]);
            assert_eq!(
                output.status.code(),
                Some(2),
                "{name}: expected refusal, got {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(reason),
                "{name}: missing {reason}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Probe scan: refusal rows on the fixture -- platform-off
    /// cfg, intra-doc links, doctests, uninvoked and invoked
    /// macros, opaque macro arguments, and files unreachable from
    /// any target root. Method mentions carry their full scoped
    /// items; `cfg(not(test))` code stays rowless (it compiles).
    /// Compiled-region macro rows keep const idents only (other
    /// classes self-report through the compiler), plus
    /// `stringify!` (which consumes its idents silently).
    #[test]
    fn probe_scan_pins_refusal_rows() {
        let dir =
            std::env::temp_dir().join(format!("records-probe-fixture-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        write_probe_fixture(&dir);
        let output = probe_output(&dir, &["scan"]);
        assert!(
            output.status.success(),
            "probe scan failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(got, PROBE_SCAN_EXPECTED, "fixture dir: {}", dir.display());
        assert!(
            !got.contains("live_in_lib") && !got.contains(":42:"),
            "cfg(not(test)) compiles in the lib target and must stay rowless"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Probe scan shadowing: a macro-opaque row drops when its
    /// path+line+item key verifies (the U-shadow rule).
    #[test]
    fn probe_scan_shadow_drops_verified_macro_rows() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-shadow-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_probe_fixture(&dir);
        let output = probe_output(&dir, &["scan", "--shadow", "src/off.rs:18:LIMIT"]);
        assert!(
            output.status.success(),
            "probe scan failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        let want = PROBE_SCAN_EXPECTED.replace("src/off.rs:18:R:LIMIT:macro-def-opaque:used\n", "");
        assert_eq!(got, want, "fixture dir: {}", dir.display());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Probe patterns: const uses in pattern positions (match
    /// arms, or-patterns, struct patterns, `matches!`, if-let,
    /// while-let, `let ... else`) that renaming silences into
    /// bindings. Twin-shadowed arms, `@`/`ref` bindings and
    /// qualified/range endpoints (which resolve loudly) stay
    /// absent.
    #[test]
    fn probe_patterns_pin_silent_const_uses() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-patterns-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_probe_fixture(&dir);
        let output = probe_output(&dir, &["patterns"]);
        assert!(
            output.status.success(),
            "probe patterns failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            PROBE_PATTERNS_EXPECTED,
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Probe separate: bins/tests/examples never error in probe
    /// runs (cargo skips dependents of the broken lib), so their
    /// imports and paths resolve exactly (U) while unprovable
    /// method calls and bare mentions refuse with typed reasons.
    /// Macro arguments are opaque (R in the scan), never claimed U.
    #[test]
    fn probe_separate_pins_cross_crate_rows() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-separate-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_probe_fixture(&dir);
        let output = probe_output(&dir, &["separate"]);
        assert!(
            output.status.success(),
            "probe separate failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            PROBE_SEPARATE_EXPECTED,
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Probe resolve: use-path queries pin every resolution avenue
    /// (crate/self/super/lib-crate/bare-first, re-export hops,
    /// `#[path]` modules, twin shadowing) and every miss.
    #[test]
    fn probe_resolve_pins_use_paths() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-resolve-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_probe_fixture(&dir);
        let queries = dir.join("queries.json");
        std::fs::write(&queries, PROBE_QUERIES_JSON).expect("write queries");
        let output = probe_output(&dir, &["resolve", "--queries", queries.to_str().unwrap()]);
        assert!(
            output.status.success(),
            "probe resolve failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            PROBE_RESOLVE_EXPECTED,
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writes a mini fixture: files plus mirror/contract inputs.
    fn write_mini_fixture(
        dir: &std::path::Path,
        files: &[(&str, &str)],
        mirrors: &str,
        callers: &str,
    ) {
        for (name, content) in files {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).expect("mini dir");
            std::fs::write(&path, content).expect("write mini");
        }
        std::fs::write(dir.join("MIRRORS.toml"), mirrors).expect("write mirrors");
        std::fs::write(dir.join("CALLERS.md"), callers).expect("write callers");
    }

    /// A mirrored method declared in a trait impl refuses: renaming
    /// it would break trait conformance instead of resolving uses.
    #[test]
    fn probe_apply_refuses_trait_method_mirrors() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-trait-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\n"),
                (
                    "src/owner.rs",
                    "pub struct Handle(u32);\npub trait Greeter {\n    fn state(&self) -> u32;\n}\nimpl Greeter for Handle {\n    fn state(&self) -> u32 {\n        42\n    }\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"Handle::state\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:6` `Handle::state` | state | PORTED (`records::x::s`) |\n",
        );
        let output = probe_output(&dir, &["apply"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-trait-method-mirror"),
            "missing trait refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Import rows map byte offsets to lines on byte starts: a
    /// multibyte comment above shifts nothing (a `str` read would
    /// misattribute the import to the next line).
    #[test]
    fn probe_apply_computes_lines_from_byte_offsets() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-byteline-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod o;\npub mod user;\n"),
                ("src/o.rs", "pub const L: u32 = 1;\n"),
                (
                    "src/user.rs",
                    "// h\u{e9}llo w\u{f6}rld \u{2192} h\u{e9}llo w\u{f6}rld \u{2192}\nuse crate::o::L;\nfn f() -> u32 {\n    L\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/o.rs\"\nitem = \"L\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/o.rs:1` `L` | ell | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["apply"]);
        assert!(
            output.status.success(),
            "probe apply failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "renamed src/o.rs:1 L -> L__probe0XQ\nimport src/user.rs:2 L\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Same-file twin declarations resolve by marker line, not by
    /// file uniqueness: the rename lands on the marked twin.
    #[test]
    fn probe_apply_picks_marker_decls() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-marker-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\n"),
                (
                    "src/owner.rs",
                    "pub const LIMIT: u32 = 1;\npub const LIMIT: u32 = 2;\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:2` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["apply"]);
        assert!(
            output.status.success(),
            "probe apply failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "renamed src/owner.rs:2 LIMIT -> LIMIT__probe0XQ\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Entry-level attributes fail the whole file parse (syn
    /// rejects them), so the file takes the loud parse-failed
    /// fallback: conservative word-match rows, never a silent
    /// drop of the gate.
    #[test]
    fn probe_scan_falls_back_on_unparsed_files() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-useattr-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub fn helper() {}\n"),
                (
                    "src/user.rs",
                    "use crate::owner::{helper, #[cfg(unix)] other};\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"helper\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `helper` | helper | PORTED (`records::x::h`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert!(
            output.status.success(),
            "probe scan failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:1:R:helper:parse-failed\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A compiled macro call holding `impl Mirror` refuses: the
    /// expansion breaks silently when the declaration renames.
    #[test]
    fn probe_scan_refuses_impl_holding_macro_calls() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-macrocall-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub struct Handle;\n"),
                (
                    "src/user.rs",
                    "fn f() {\n    maker!(impl Handle {\n    });\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"Handle\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `Handle` | handle | PORTED (`records::x::H`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-macro-arg-impl"),
            "missing macro-arg refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An invoked macro definition holding `impl Mirror` refuses
    /// for the same silent-expansion reason.
    #[test]
    fn probe_scan_refuses_impl_holding_macro_defs() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-macrodef-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub struct Handle;\n"),
                (
                    "src/user.rs",
                    "macro_rules! maker {\n    () => {\n        impl Handle {\n        }\n    };\n}\nfn f() {\n    maker!();\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"Handle\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `Handle` | handle | PORTED (`records::x::H`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-macro-impl-candidate"),
            "missing macro-def refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A qualified const path in macro args rows its mirrored
    /// segment; the foreign head stays silent (no refusal).
    #[test]
    fn probe_scan_rows_qualified_const_in_macro_args() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-macropath-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 1;\n"),
                (
                    "src/user.rs",
                    "use crate::owner::LIMIT;\nfn f() {\n    let _ = format!(\"{}\", d::LIMIT);\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert!(
            output.status.success(),
            "probe scan failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:3:R:LIMIT:macro-arg-opaque:format\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A compiled macro call holding `impl crate::Mirror`
    /// refuses: qualification must not dodge the audit.
    #[test]
    fn probe_scan_refuses_qualified_impl_in_macro_calls() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-macroqimpl-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub struct Handle;\n"),
                (
                    "src/user.rs",
                    "fn f() {\n    maker!(impl crate::Handle {});\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"Handle\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `Handle` | handle | PORTED (`records::x::H`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-macro-arg-impl"),
            "missing qualified macro-arg refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sibling inline modules do not share imports: the mention in
    /// `importer` resolves only through its scoped import (refused),
    /// the sibling's is a binding (refused: unprovable without scope
    /// resolution), and the top-level twin stays a proven `U`.
    #[test]
    fn probe_patterns_rows_unscoped_inline_uses() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-inline-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                (
                    "src/lib.rs",
                    "pub mod owner;\npub mod user;\npub mod scoped;\n",
                ),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/user.rs",
                    "use crate::owner::LIMIT;\npub fn top(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
                (
                    "src/scoped.rs",
                    "mod importer {\n    use crate::owner::LIMIT;\n    pub fn f(x: u32) -> u32 {\n        match x {\n            LIMIT => 1,\n            _ => 0,\n        }\n    }\n}\nmod sibling {\n    pub fn g(x: u32) -> u32 {\n        match x {\n            LIMIT => 1,\n            _ => 0,\n        }\n    }\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["patterns"]);
        assert!(
            output.status.success(),
            "probe patterns failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:4:U:LIMIT\n\
             src/scoped.rs:5:R:LIMIT:use-scope-unmodeled\n\
             src/scoped.rs:13:R:LIMIT:use-scope-unmodeled\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Block-level imports are block-scoped: the mention inside the
    /// block refuses instead of resolving file-wide; the top-level
    /// twin in a clean file stays `U`.
    #[test]
    fn probe_patterns_rows_unscoped_block_uses() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-block-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                (
                    "src/lib.rs",
                    "pub mod owner;\npub mod user;\npub mod blocked;\n",
                ),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/user.rs",
                    "use crate::owner::LIMIT;\npub fn top(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
                (
                    "src/blocked.rs",
                    "pub fn f(x: u32) -> u32 {\n    use crate::owner::LIMIT;\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["patterns"]);
        assert!(
            output.status.success(),
            "probe patterns failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:4:U:LIMIT\nsrc/blocked.rs:4:R:LIMIT:use-scope-unmodeled\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Glob imports are scope-bound too: an inline-module glob refuses
    /// its dependent mentions; the top-level glob twin stays `U`.
    #[test]
    fn probe_patterns_rows_unscoped_glob_uses() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-glob-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                (
                    "src/lib.rs",
                    "pub mod owner;\npub mod user;\npub mod scoped;\n",
                ),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/user.rs",
                    "use crate::owner::*;\npub fn top(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
                (
                    "src/scoped.rs",
                    "mod m {\n    use crate::owner::*;\n    pub fn f(x: u32) -> u32 {\n        match x {\n            LIMIT => 1,\n            _ => 0,\n        }\n    }\n}\npub fn g(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["patterns"]);
        assert!(
            output.status.success(),
            "probe patterns failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:4:U:LIMIT\nsrc/scoped.rs:5:R:LIMIT:use-scope-unmodeled\nsrc/scoped.rs:12:R:LIMIT:use-scope-unmodeled\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Import rewriting refuses unscoped mirror-binding imports (no
    /// splice, `refused` record) while the top-level twin rewrites.
    #[test]
    fn probe_apply_refuses_unscoped_imports() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-apply-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/user.rs",
                    "use crate::owner::LIMIT;\nmod inner {\n    use crate::owner::LIMIT;\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["apply"]);
        assert!(
            output.status.success(),
            "probe apply failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "renamed src/owner.rs:1 LIMIT -> LIMIT__probe0XQ\n\
             import src/user.rs:1 LIMIT\n\
             refused src/user.rs:3 LIMIT:use-scope-unmodeled\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Path resolution refuses queries through unscoped bindings
    /// (`REFUSED`) instead of resolving file-wide; the top-level
    /// twin still resolves to the marker.
    #[test]
    fn probe_resolve_refuses_unscoped_paths() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-resolve-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod a;\npub mod b;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                ("src/a.rs", "mod m {\n    use crate::owner::LIMIT;\n}\n"),
                ("src/b.rs", "use crate::owner::LIMIT;\n"),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let queries = dir.join("queries.json");
        std::fs::write(
            &queries,
            r##"[
  {"file": "src/a.rs", "line": 2, "segments": ["LIMIT"]},
  {"file": "src/b.rs", "line": 1, "segments": ["LIMIT"]},
  {"file": "src/a.rs", "line": 1, "segments": ["m", "LIMIT"]}
]"##,
        )
        .expect("write queries");
        let output = probe_output(&dir, &["resolve", "--queries", queries.to_str().unwrap()]);
        assert!(
            output.status.success(),
            "probe resolve failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/a.rs LIMIT -> REFUSED\nsrc/b.rs LIMIT -> src/owner.rs LIMIT\nsrc/a.rs m::LIMIT -> REFUSED\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Errors on suppressed (refused) lines are tolerated: a broken
    /// skipped import and its knock-on mention error stay silent,
    /// while the control error still rows.
    #[test]
    fn probe_parse_tolerates_suppressed_lines() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-parse-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/user.rs",
                    "pub fn f() -> u32 {\n    LIMIT\n    LIMIT\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let errors = dir.join("errors.json");
        std::fs::write(
            &errors,
            r##"{"methods_only": false, "errors": [
  ["E0432", "unresolved import `crate::owner::LIMIT`", "", [["src/user.rs", 1, 1]]],
  ["E0425", "cannot find value `LIMIT` in this scope", "", [["src/user.rs", 2, 2]]],
  ["E0425", "cannot find value `LIMIT` in this scope", "", [["src/user.rs", 3, 3]]]
]}"##,
        )
        .expect("write errors");
        let output = probe_output(
            &dir,
            &[
                "parse",
                "--errors",
                errors.to_str().unwrap(),
                "--suppress",
                "src/user.rs:1:LIMIT,src/user.rs:2:LIMIT",
            ],
        );
        assert!(
            output.status.success(),
            "probe parse failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:3:U:LIMIT\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Suppression spans wrapped imports: rustc reports E0432 at the
    /// failing segment, which may sit lines below the `use` keyword.
    #[test]
    fn probe_parse_tolerates_multiline_suppressed_imports() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-multiline-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                ("src/user.rs", "use crate::owner::{\n    LIMIT,\n};\n"),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let errors = dir.join("errors.json");
        std::fs::write(
            &errors,
            r##"{"methods_only": false, "errors": [
  ["E0432", "unresolved import `crate::owner::LIMIT`", "", [["src/user.rs", 2, 2]]]
]}"##,
        )
        .expect("write errors");
        let output = probe_output(
            &dir,
            &[
                "parse",
                "--errors",
                errors.to_str().unwrap(),
                "--suppress",
                "src/user.rs:1-3:LIMIT",
            ],
        );
        assert!(
            output.status.success(),
            "probe parse failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(got, "", "fixture dir: {}", dir.display());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Macro-opaque twin filtering keeps rows it cannot prove are
    /// twins: an unscoped same-named import blocks the twin-drop.
    #[test]
    fn probe_scan_keeps_macro_rows_on_unscoped_twins() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-twinkeep-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                (
                    "src/lib.rs",
                    "pub mod owner;\npub mod user;\npub mod twin;\npub mod other;\n",
                ),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                ("src/twin.rs", "pub const LIMIT: u32 = 1;\n"),
                ("src/other.rs", "pub const LIMIT: u32 = 2;\n"),
                (
                    "src/user.rs",
                    "use crate::twin::LIMIT;\npub fn f() -> u32 {\n    use crate::other::LIMIT;\n    let _ = m!(LIMIT);\n    0\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert!(
            output.status.success(),
            "probe scan failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:4:R:LIMIT:macro-arg-opaque:m\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mentions inside an inline module never resolve through
    /// file-top imports: the inline mention refuses while the
    /// top-level twin in the same clean file stays `U`.
    #[test]
    fn probe_patterns_rows_inline_mentions_unscoped() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-usescope-mirror-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/user.rs",
                    "use crate::owner::LIMIT;\npub fn top(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\nmod inner {\n    pub fn g(x: u32) -> u32 {\n        match x {\n            LIMIT => 1,\n            _ => 0,\n        }\n    }\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["patterns"]);
        assert!(
            output.status.success(),
            "probe patterns failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:4:U:LIMIT\nsrc/user.rs:11:R:LIMIT:use-scope-unmodeled\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An invoked macro definition holding an `impl` behind
    /// `#[cfg(...)]` refuses: cfg-gating never excuses the audit.
    #[test]
    fn probe_scan_refuses_cfg_impl_in_macro_defs() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-cfgimpldef-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub struct Handle;\n"),
                (
                    "src/user.rs",
                    "macro_rules! maker {\n    () => {\n        #[cfg(test)]\n        impl Handle {\n        }\n    };\n}\nfn f() {\n    maker!();\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"Handle\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `Handle` | handle | PORTED (`records::x::H`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-macro-impl-candidate"),
            "missing cfg macro-def refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A compiled macro call holding an `impl` behind `#[cfg(...)]`
    /// refuses: cfg-gating never excuses the audit.
    #[test]
    fn probe_scan_refuses_cfg_impl_in_macro_calls() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-cfgimplcall-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub struct Handle;\n"),
                (
                    "src/user.rs",
                    "fn f() {\n    maker!(#[cfg(test)] impl Handle {});\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"Handle\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `Handle` | handle | PORTED (`records::x::H`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-macro-arg-impl"),
            "missing cfg macro-arg refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A macro call that never compiles (cfg-off) stays silent:
    /// dead invocations cannot smuggle impls into any build, and
    /// their mentions row as ordinary cfg-off refusals.
    #[test]
    fn probe_scan_skips_cfg_off_macro_calls() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-cfgimploff-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub struct Handle;\n"),
                (
                    "src/user.rs",
                    "#[cfg(target_os = \"none\")]\nfn f() {\n    maker!(impl Handle {});\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"Handle\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `Handle` | handle | PORTED (`records::x::H`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert!(
            output.status.success(),
            "probe scan failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:3:R:Handle:cfg-off:target_os = \"none\"\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An `impl` naming nothing mirrored is rename-inert: cfg-bearing
    /// or not, it never refuses and rows nothing.
    #[test]
    fn probe_scan_ignores_nonmirror_cfg_impl_macros() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-cfgimpltwin-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub struct Handle;\n"),
                (
                    "src/user.rs",
                    "macro_rules! maker {\n    () => {\n        #[cfg(test)]\n        impl Foreign {\n        }\n    };\n}\nfn f() {\n    maker!();\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"Handle\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `Handle` | handle | PORTED (`records::x::H`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert!(
            output.status.success(),
            "probe scan failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(got, "", "fixture dir: {}", dir.display());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `#[path]` module pointing nowhere refuses loudly.
    #[test]
    fn probe_scan_refuses_missing_path_targets() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-pathmiss-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "#[path = \"nope.rs\"]\nmod missing;\n"),
                ("src/owner.rs", "pub fn helper() {}\n"),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"helper\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `helper` | helper | PORTED (`records::x::h`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-path-missing"),
            "missing path refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Same-module duplicate declarations refuse instead of
    /// resolving one silently.
    #[test]
    fn probe_patterns_refuses_shadow_ambiguity() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-ambiguity-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/user.rs",
                    "use crate::owner::LIMIT;\npub const LIMIT: u32 = 1;\npub const LIMIT: u32 = 2;\npub fn f(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["patterns"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-shadow-ambiguous"),
            "missing shadow refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unknown cfg mentioning a mirror refuses instead of
    /// guessing a polarity.
    #[test]
    fn probe_scan_refuses_unknown_cfg_mentions() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-unknowncfg-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub fn helper() {}\n"),
                (
                    "src/user.rs",
                    "#[cfg(miri)]\nfn gated() {\n    let _ = helper();\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"helper\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `helper` | helper | PORTED (`records::x::h`) |\n",
        );
        let output = probe_output(&dir, &["scan"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected refusal, got {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("probe-unknown-cfg"),
            "missing unknown-cfg refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A nested shadowing declaration stays lexical: a sibling
    /// block's const does not shadow an import in another block.
    #[test]
    fn probe_patterns_respects_block_scopes() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-nested-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/user.rs",
                    "use crate::owner::LIMIT;\npub fn f() {\n    const LIMIT: u32 = 1;\n}\npub fn g(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["patterns"]);
        assert!(
            output.status.success(),
            "probe patterns failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs:7:U:LIMIT\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Leading-colon imports resolve foreign and stay untouched:
    /// they name extern crates, never lib items.
    #[test]
    fn probe_apply_leaves_rooted_imports() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-rooted-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod owner;\npub mod user;\n"),
                ("src/owner.rs", "pub fn helper() {}\n"),
                (
                    "src/user.rs",
                    "use ::p11scope::owner::helper;\npub fn f() {\n    helper();\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"helper\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `helper` | helper | PORTED (`records::x::h`) |\n",
        );
        let output = probe_output(&dir, &["apply"]);
        assert!(
            output.status.success(),
            "probe apply failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert!(!got.contains("import "), "rooted import rewritten: {got:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Private imports hop only to ancestor-or-self modules: a
    /// non-descendant query through a private re-export misses.
    #[test]
    fn probe_resolve_denies_foreign_private_hops() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-vishop-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                (
                    "src/lib.rs",
                    "pub mod owner;\npub mod mid;\npub mod user;\n",
                ),
                ("src/owner.rs", "pub fn helper() {}\n"),
                ("src/mid.rs", "use crate::owner::helper;\npub fn m() {}\n"),
                ("src/user.rs", "use crate::mid::helper;\npub fn f() {}\n"),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"helper\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `helper` | helper | PORTED (`records::x::h`) |\n",
        );
        let queries = dir.join("queries.json");
        std::fs::write(
            &queries,
            r##"[{"file": "src/user.rs", "line": 1, "segments": ["crate", "mid", "helper"]}]"##,
        )
        .expect("write queries");
        let output = probe_output(&dir, &["resolve", "--queries", queries.to_str().unwrap()]);
        assert!(
            output.status.success(),
            "probe resolve failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user.rs crate::mid::helper -> None\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sibling inline-module `pub use` bindings must not leak into
    /// each other's resolution: `mid::a::LIMIT` names the twin
    /// through `a`'s own re-export, so it refuses instead of
    /// resolving to the mirror through sibling `b` — and `apply`
    /// rows the use as refused, never as an import.
    #[test]
    fn probe_resolve_refuses_sibling_pub_use() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-sibpub-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                (
                    "src/lib.rs",
                    "pub mod mid;\npub mod owner;\npub mod twin;\nuse mid::a::LIMIT;\n",
                ),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                ("src/twin.rs", "pub const LIMIT: u32 = 9;\n"),
                (
                    "src/mid.rs",
                    "pub mod a {\n    pub use crate::twin::LIMIT;\n}\npub mod b {\n    pub use crate::owner::LIMIT;\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let queries = dir.join("queries.json");
        std::fs::write(
            &queries,
            r##"[
  {"file": "src/lib.rs", "line": 4, "segments": ["mid", "a", "LIMIT"]},
  {"file": "src/lib.rs", "line": 4, "segments": ["crate", "mid", "LIMIT"]}
]"##,
        )
        .expect("write queries");
        let output = probe_output(&dir, &["resolve", "--queries", queries.to_str().unwrap()]);
        assert!(
            output.status.success(),
            "probe resolve failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/lib.rs mid::a::LIMIT -> REFUSED\nsrc/lib.rs crate::mid::LIMIT -> REFUSED\n",
            "fixture dir: {}",
            dir.display()
        );
        let output = probe_output(&dir, &["apply"]);
        assert!(
            output.status.success(),
            "probe apply failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "renamed src/owner.rs:1 LIMIT -> LIMIT__probe0XQ\nrefused src/lib.rs:4 LIMIT:use-scope-unmodeled\nrefused src/mid.rs:2 LIMIT:use-scope-unmodeled\nrefused src/mid.rs:5 LIMIT:use-scope-unmodeled\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Absolute and bare-first paths through inline modules refuse
    /// instead of resolving or vanishing: the tail crosses an
    /// unmodeled namespace, a file-top re-export must never answer
    /// for an empty inline child, and neither may a bound module
    /// extended through one.
    #[test]
    fn probe_resolve_refuses_inline_module_paths() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-inlpath-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                (
                    "src/lib.rs",
                    "pub mod mid;\npub mod mid2;\npub mod owner;\npub mod t;\n",
                ),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/mid.rs",
                    "pub mod b {\n    pub use crate::owner::LIMIT;\n}\n",
                ),
                (
                    "src/mid2.rs",
                    "pub use crate::owner::LIMIT;\npub mod b {\n}\n",
                ),
                ("src/t.rs", "use crate::mid2;\n"),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let queries = dir.join("queries.json");
        std::fs::write(
            &queries,
            r##"[
  {"file": "src/lib.rs", "line": 1, "segments": ["p11scope", "mid", "b", "LIMIT"]},
  {"file": "src/lib.rs", "line": 1, "segments": ["mid2", "b", "LIMIT"]},
  {"file": "src/lib.rs", "line": 1, "segments": ["crate", "mid2", "b", "LIMIT"]},
  {"file": "src/t.rs", "line": 1, "segments": ["mid2", "b", "LIMIT"]}
]"##,
        )
        .expect("write queries");
        let output = probe_output(&dir, &["resolve", "--queries", queries.to_str().unwrap()]);
        assert!(
            output.status.success(),
            "probe resolve failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/lib.rs p11scope::mid::b::LIMIT -> REFUSED\nsrc/lib.rs mid2::b::LIMIT -> REFUSED\nsrc/lib.rs crate::mid2::b::LIMIT -> REFUSED\nsrc/t.rs mid2::b::LIMIT -> REFUSED\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Separate-crate imports through inline modules row a typed
    /// refusal instead of vanishing: the file-backed control rows
    /// `U`, the inline tail rows `R`, and the foreign import stays
    /// silent.
    #[test]
    fn probe_separate_refuses_inline_tail_imports() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-inlsep-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod mid;\npub mod owner;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/mid.rs",
                    "pub mod b {\n    pub use crate::owner::LIMIT;\n}\n",
                ),
                (
                    "tests/t1.rs",
                    "use p11scope::owner::LIMIT;\nuse p11scope::mid::b::LIMIT as INLINE;\nuse elsewhere::LIMIT;\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["separate"]);
        assert!(
            output.status.success(),
            "probe separate failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "tests/t1.rs:1:U:LIMIT\ntests/t1.rs:2:R:LIMIT:use-scope-unmodeled\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A glob whose base crosses an inline module refuses instead
    /// of resolving or vanishing: the file-backed glob twin still
    /// rows `U`.
    #[test]
    fn probe_patterns_refuses_glob_through_inline() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-inlglob-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                (
                    "src/lib.rs",
                    "pub mod mid;\npub mod owner;\npub mod user;\npub mod user2;\n",
                ),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/mid.rs",
                    "pub mod inner {\n    pub use crate::owner::LIMIT;\n}\n",
                ),
                (
                    "src/user.rs",
                    "use crate::mid::inner::*;\n\npub fn f(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
                (
                    "src/user2.rs",
                    "use crate::owner::*;\n\npub fn g(x: u32) -> u32 {\n    match x {\n        LIMIT => 1,\n        _ => 0,\n    }\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let output = probe_output(&dir, &["patterns"]);
        assert!(
            output.status.success(),
            "probe patterns failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/user2.rs:5:U:LIMIT\nsrc/user.rs:5:R:LIMIT:use-scope-unmodeled\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A re-export chain through an inline module refuses at the
    /// traversal instead of resolving or vanishing. Already
    /// refused via prefix recording; pins the composed chain
    /// behavior (and fails if that recording is removed).
    #[test]
    fn probe_resolve_refuses_reexport_chain_through_inline() {
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-chain-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_mini_fixture(
            &dir,
            &[
                ("src/lib.rs", "pub mod mid;\npub mod owner;\n"),
                ("src/owner.rs", "pub const LIMIT: u32 = 7;\n"),
                (
                    "src/mid.rs",
                    "pub use self::a::LIMIT;\npub mod a {\n    pub use crate::owner::LIMIT;\n}\n",
                ),
            ],
            "[[mirrors]]\nold_file = \"src/owner.rs\"\nitem = \"LIMIT\"\nlive = true\n",
            "| site | notes | disposition |\n|---|---|---|\n| `src/owner.rs:1` `LIMIT` | limit | PORTED (`records::x::L`) |\n",
        );
        let queries = dir.join("queries.json");
        std::fs::write(
            &queries,
            r##"[{"file": "src/lib.rs", "line": 1, "segments": ["crate", "mid", "LIMIT"]}]"##,
        )
        .expect("write queries");
        let output = probe_output(&dir, &["resolve", "--queries", queries.to_str().unwrap()]);
        assert!(
            output.status.success(),
            "probe resolve failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(
            got,
            "src/lib.rs crate::mid::LIMIT -> REFUSED\n",
            "fixture dir: {}",
            dir.display()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The use-scope allowlist is exact: every allowlisted
    /// (file, line, reason) names a `use-scope-unmodeled` R row
    /// in the checked-in inventory, and every such row is
    /// allowlisted. A new refusal without a row fails (missing
    /// cover); a row without a refusal fails (stale).
    #[test]
    fn use_scope_allowlist_is_exact() {
        use std::collections::BTreeSet;
        let root = env!("CARGO_MANIFEST_DIR");
        let list = std::fs::read_to_string(format!("{root}/src/records/callers.tsv"))
            .expect("read caller list");
        let allow = std::fs::read_to_string(format!("{root}/src/records/use_scope_allowlist.tsv"))
            .expect("read use-scope allowlist");
        let mut allowed = BTreeSet::new();
        for (index, line) in allow.lines().enumerate() {
            let mut parts = line.split(':');
            let (path, number, reason) = (
                parts.next().expect("allowlist path"),
                parts.next().expect("allowlist line"),
                parts.next().expect("allowlist reason"),
            );
            assert!(parts.next().is_none(), "allowlist row {index}: {line:?}");
            assert!(
                number.parse::<u32>().is_ok(),
                "allowlist row {index} line not numeric: {line:?}"
            );
            assert_eq!(
                reason, "use-scope-unmodeled",
                "allowlist row {index} reason: {line:?}"
            );
            assert!(
                allowed.insert((path.to_string(), number.to_string(), reason.to_string())),
                "allowlist duplicate row: {line:?}"
            );
        }
        let mut rowed = BTreeSet::new();
        for line in list.lines() {
            let mut parts = line.split(':');
            let (path, number, tag) = (
                parts.next().expect("row path"),
                parts.next().expect("row line"),
                parts.next().expect("row tag"),
            );
            if tag != "R" {
                continue;
            }
            let rest: Vec<&str> = parts.collect();
            assert!(rest.len() >= 2, "malformed R row: {line:?}");
            let reason = rest[rest.len() - 1];
            if reason != "use-scope-unmodeled" {
                continue;
            }
            rowed.insert((path.to_string(), number.to_string(), reason.to_string()));
        }
        let missing: Vec<_> = rowed.difference(&allowed).collect();
        let stale: Vec<_> = allowed.difference(&rowed).collect();
        assert!(
            missing.is_empty() && stale.is_empty(),
            "allowlist drift: {} missing {:?}, {} stale {:?}",
            missing.len(),
            missing.iter().take(5).collect::<Vec<_>>(),
            stale.len(),
            stale.iter().take(5).collect::<Vec<_>>()
        );
    }

    /// The metadata roots the inventory compiles: adding or removing
    /// a target changes coverage, so the golden pins the set.
    /// Regenerate with the probe `roots` subcommand and review.
    #[test]
    fn probe_roots_match_golden() {
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg(format!("{root}/src/records/callers_probe.py"))
            .arg("--root")
            .arg(root)
            .arg("roots")
            .output()
            .expect("run probe roots");
        assert!(
            output.status.success(),
            "probe roots failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        let want = std::fs::read_to_string(format!("{root}/src/records/target_roots.tsv"))
            .expect("read roots golden");
        assert_eq!(got, want, "target set drifted; regenerate and review");
    }

    /// File enumeration is NUL-separated (`git ls-files -z`):
    /// a hermetic repo with a spaced path lists intact and the
    /// count matches git's own listing (no whitespace splitting).
    /// Hermetic, so it runs everywhere with no self-skip.
    #[test]
    fn probe_files_pin_nul_separated_listing() {
        use std::process::Stdio;
        let root = env!("CARGO_MANIFEST_DIR");
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-files-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("repo dir");
        let init = Command::new("git")
            .arg("init")
            .arg("-q")
            .current_dir(&dir)
            .output()
            .expect("run git init");
        assert!(init.status.success(), "git init failed");
        std::fs::write(dir.join("plain.rs"), "pub fn f() {}\n").expect("write");
        std::fs::write(dir.join("sp ace.rs"), "pub fn g() {}\n").expect("write");
        let add = Command::new("git")
            .arg("add")
            .arg("-A")
            .current_dir(&dir)
            .output()
            .expect("run git add");
        assert!(add.status.success(), "git add failed");
        let output = Command::new("python3")
            .arg("-I")
            .arg(format!("{root}/src/records/callers_probe.py"))
            .arg("--root")
            .arg(&dir)
            .arg("files")
            .output()
            .expect("run probe files");
        assert!(
            output.status.success(),
            "probe files failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert_eq!(got, "plain.rs\nsp ace.rs\n", "spaced path mangled");
        let git = Command::new("git")
            .arg("ls-files")
            .arg("-z")
            .arg("*.rs")
            .current_dir(&dir)
            .stdout(Stdio::piped())
            .output()
            .expect("run git ls-files");
        let want = git
            .stdout
            .split(|b| *b == 0)
            .filter(|chunk| chunk.ends_with(b".rs"))
            .count();
        assert_eq!(got.lines().count(), want, "file count drifted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every unclassified reason maps to its typed refusal
    /// code: synthetic facts through `check_unclassified` pin the
    /// table, so a dropped mapping fails loudly here.
    #[test]
    fn probe_unclassified_reasons_map_to_refusals() {
        let root = env!("CARGO_MANIFEST_DIR");
        let script = format!(
            "import sys, json\nsys.path.insert(0, {proberoot:?})\nimport callers_probe\nreasons = json.loads(sys.argv[1])\nfor reason, want in reasons:\n facts = {{'f.rs': {{'unclassified': [{{'reason': reason, 'line': 1, 'detail': 'x'}}]}}}}\n try:\n  callers_probe.check_unclassified(facts)\n  sys.__stdout__.write(f'MISS={{reason}}\\n')\n except callers_probe.Refusal as refusal:\n  assert refusal.reason == want, (reason, refusal.reason)\n  sys.__stdout__.write(f'HIT={{reason}}\\n')\n",
            proberoot = format!("{root}/src/records"),
        );
        let table = serde_json::json!([
            ["concat-idents-call", "probe-concat-idents"],
            ["doc-include-unresolved", "probe-doc-include"],
            ["raw-attr-name", "probe-raw-attr"],
            ["attr-payload-unreadable", "probe-attr-payload-unreadable"],
            ["region-unverifiable", "probe-region-unverifiable"],
            ["verbatim-item", "probe-verbatim-item"],
            ["attr-unprocessed", "probe-attr-unprocessed"],
            ["attr-double-processed", "probe-attr-double-processed"],
            ["matches-attr-present", "probe-matches-attr"],
        ]);
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(&script)
            .arg(table.to_string())
            .output()
            .expect("run refusal mapping");
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert!(
            output.status.success(),
            "mapping failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(got.lines().count(), 9, "missing mappings: {got:?}");
        assert!(!got.contains("MISS="), "unmapped reason: {got:?}");
    }

    /// A broken downstream pipe is a failure, never a success:
    /// the probe exits 1 when stdout refuses its bytes. Hermetic
    /// (own git repo): the remote build tree is not a repo, so the
    /// worktree root would refuse before printing anything.
    #[test]
    fn probe_broken_pipe_fails_loudly() {
        let root = env!("CARGO_MANIFEST_DIR");
        let dir = std::env::temp_dir().join(format!(
            "records-probe-fixture-epipe-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("repo dir");
        let init = Command::new("git")
            .arg("init")
            .arg("-q")
            .current_dir(&dir)
            .output()
            .expect("run git init");
        assert!(init.status.success(), "git init failed");
        std::fs::write(dir.join("one.rs"), "pub fn f() {}\n").expect("write");
        let add = Command::new("git")
            .arg("add")
            .arg("-A")
            .current_dir(&dir)
            .output()
            .expect("run git add");
        assert!(add.status.success(), "git add failed");
        let script = format!(
            "import sys\nsys.path.insert(0, {proberoot:?})\nimport callers_probe\nclass Broken:\n def write(self, s):\n  raise BrokenPipeError()\n def flush(self):\n  raise BrokenPipeError()\nsys.stdout = Broken()\ncode = callers_probe.main(['--root', {root:?}, 'files'])\nsys.__stdout__.write(f'RC={{code}}\\n')\n",
            proberoot = format!("{root}/src/records"),
            root = dir.to_string_lossy(),
        );
        let output = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(&script)
            .output()
            .expect("run probe with broken stdout");
        let got = String::from_utf8(output.stdout).expect("probe output is UTF-8");
        assert!(
            got.contains("RC=1"),
            "broken pipe must exit 1, got {got:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The real-tree twins: the `reason.code()`/`detail()` pair is
    /// listed with compiler-resolved receivers, the foreign
    /// `ours.state()` calls are not listed at all, and no `M` tag
    /// survives (unresolvable sites refuse with typed reasons).
    #[test]
    fn probe_real_tree_twins() {
        let root = env!("CARGO_MANIFEST_DIR");
        let list = std::fs::read_to_string(format!("{root}/src/records/callers.tsv"))
            .expect("read caller list");
        for row in [
            "src/inventory/dashboard_run.rs:2206:U:UnknownReason::code\n",
            "src/inventory/dashboard_run.rs:2206:U:UnknownReason::detail\n",
        ] {
            assert!(list.contains(row), "missing positive twin {row:?}");
        }
        for line in [3776, 3814] {
            let prefix = format!("src/inventory/dashboard_tests.rs:{line}:");
            for row in list.lines().filter(|row| row.starts_with(&prefix)) {
                assert!(
                    !row.ends_with(":UseCoverage::state"),
                    "foreign negative twin listed: {row:?}"
                );
            }
        }
        assert!(
            !list.contains(":M:"),
            "the M tag is extinct; unresolvable sites must refuse"
        );
        assert!(
            list.contains(":R:"),
            "expected typed refusals (cfg-off, doctest, uncompiled)"
        );
    }

    /// The caller inventory is exact: the committed probe script's
    /// output equals the checked-in list byte for byte, and the
    /// method-exclusion list matches too. Regenerate on this host
    /// with `muse/bin/p11-lock bash src/records/callers.sh
    /// --exclusions-out src/records/method_exclusions.tsv >
    /// src/records/callers.tsv` (CI runs it unwrapped), and review
    /// both diffs: a new caller joins the switch list, a lost one
    /// is a bug.
    #[test]
    fn caller_inventory_is_exact() {
        let root = env!("CARGO_MANIFEST_DIR");
        let script = format!("{root}/src/records/callers.sh");
        let dir =
            std::env::temp_dir().join(format!("records-probe-inventory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("inventory dir");
        let exclusions = dir.join("method_exclusions.tsv");
        let output = Command::new("bash")
            .arg(&script)
            .arg("--exclusions-out")
            .arg(&exclusions)
            .current_dir(root)
            .output()
            .expect("run callers.sh");
        assert!(
            output.status.success(),
            "callers.sh failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("callers.sh output is UTF-8");
        let want =
            std::fs::read_to_string(format!("{root}/src/records/callers.tsv")).expect("read list");
        assert_eq!(got, want, "caller list drifted; regenerate and review");
        let got_ex = std::fs::read_to_string(&exclusions).expect("read exclusions output");
        let want_ex = std::fs::read_to_string(format!("{root}/src/records/method_exclusions.tsv"))
            .expect("read exclusions");
        assert_eq!(
            got_ex, want_ex,
            "exclusion list drifted; regenerate and review"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every caller row names exactly a mirrored item (never a
    /// bare method identifier): the item field longest-matches one
    /// of the 118 MIRRORS items, `U` rows carry nothing else.
    #[test]
    fn caller_rows_name_mirrored_items() {
        let root = env!("CARGO_MANIFEST_DIR");
        let (bare, methods) = read_mirror_sets(std::path::Path::new(&format!(
            "{root}/src/records/MIRRORS.toml"
        )));
        let mut items: Vec<String> = bare;
        items.extend(methods.into_iter().map(|method| method.item));
        items.sort_by_key(|item| std::cmp::Reverse(item.len()));
        let list = std::fs::read_to_string(format!("{root}/src/records/callers.tsv"))
            .expect("read caller list");
        assert!(!list.is_empty(), "caller list is empty");
        for line in list.lines() {
            let rest = line.splitn(4, ':').nth(3).expect("row shape");
            let item = items
                .iter()
                .find(|item| rest == *item || rest.starts_with(&format!("{item}:")))
                .unwrap_or_else(|| panic!("row names no mirrored item: {line:?}"));
            let tag = line.split(':').nth(2).expect("tag");
            if tag == "U" {
                assert_eq!(rest, *item, "U row carries a suffix: {line:?}");
            } else {
                assert!(
                    rest.len() > item.len() && rest.starts_with(&format!("{item}:")),
                    "R row lacks a reason: {line:?}"
                );
            }
        }
    }

    /// Every excluded method row sits on a call-shaped line: the
    /// run-B E0599 verification is corroborated syntactically (a
    /// `.method` call or `::method` path on the row's own line).
    #[test]
    fn method_exclusions_are_call_sites() {
        let root = env!("CARGO_MANIFEST_DIR");
        let (bare, methods) = read_mirror_sets(std::path::Path::new(&format!(
            "{root}/src/records/MIRRORS.toml"
        )));
        let _ = bare;
        let mut items: Vec<String> = methods.into_iter().map(|method| method.item).collect();
        items.sort_by_key(|item| std::cmp::Reverse(item.len()));
        let text = std::fs::read_to_string(format!("{root}/src/records/method_exclusions.tsv"))
            .expect("read exclusions");
        for line in text.lines() {
            let mut parts = line.splitn(3, ':');
            let path = parts.next().expect("path");
            let number: usize = parts.next().expect("line").parse().expect("number");
            let rest = parts.next().expect("item");
            let item = items
                .iter()
                .find(|item| rest == *item || rest.starts_with(&format!("{item}:")))
                .unwrap_or_else(|| panic!("exclusion names no method: {line:?}"));
            let reason = rest[item.len()..].strip_prefix(':').expect("reason");
            assert_eq!(reason, "suppressed-in-run-a", "bad reason: {line:?}");
            let method = item.rsplit("::").next().expect("method");
            let source = std::fs::read_to_string(format!("{root}/{path}")).expect("read source");
            let text_line = source.lines().nth(number - 1).expect("row line exists");
            assert!(
                has_call_shape(text_line, method),
                "excluded row is not call-shaped: {path}:{number}: {text_line:?}"
            );
        }
    }

    /// True when `method` appears as `.method` or `::method` with
    /// word boundaries (a call or UFCS path, never a longer word).
    fn has_call_shape(line: &str, method: &str) -> bool {
        let bytes = line.as_bytes();
        let name = method.as_bytes();
        let mut start = 0;
        while let Some(found) = line[start..].find(method) {
            let at = start + found;
            let dot = at >= 1 && bytes[at - 1] == b'.';
            let path = at >= 2 && bytes[at - 2] == b':' && bytes[at - 1] == b':';
            let end = at + name.len();
            let boundary =
                end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if (dot || path) && boundary {
                return true;
            }
            start = at + 1;
        }
        false
    }

    const PROBE_LIB_RS: &str = r##"pub mod owner;
pub mod user;
pub mod user2;
pub mod mid;
pub mod off;
pub mod inner;
"##;

    const PROBE_OWNER_RS: &str = r##"pub enum Reason {
    Timeout(u64),
    Plain,
}
pub struct Handle(u32);
impl Handle {
    pub fn state(&self) -> u32 {
        self.0
    }
}
pub fn helper(x: u32) -> u32 { // héllo wörld →
    x + 1
}
pub const LIMIT: u32 = 7;
mod twin {
    pub fn helper() -> u32 {
        0
    }
}
"##;

    const PROBE_USER_RS: &str = r##"use crate::owner::{Handle, Reason, helper, LIMIT};
use crate::owner::Reason as R2;
use Reason::Timeout;
pub use crate::owner::helper as reh;

pub fn calls() -> u32 {
    let h = Handle(3);
    let a = h.state();
    let b = helper(1);
    let r = Reason::Timeout(9);
    let t = Timeout(4);
    let c = R2::Plain;
    let arr = [0u32; LIMIT as usize];
    let d = Handle::state(&h);
    let _ = (c, t);
    a + b + arr[0] + d
}

pub fn patterns(x: u32, o: Option<u32>) -> u32 {
    let m = match x {
        LIMIT => 1,
        _ => 0,
    };
    let _ = matches!(o, Some(LIMIT));
    if let Some(LIMIT) = o {
        m + 2
    } else {
        m + 3
    }
}

pub fn extra(o: Option<u32>, x: u32) -> u32 {
    let a = match o {
        Some(LIMIT) | None => 1,
        _ => 0,
    };
    let b = match x {
        y @ _ => 1,
        _ => 0,
    };
    let c = match x {
        E::LIMIT => 2,
        0..LIMIT => 3,
        _ => 0,
    };
    a + b + c
}

pub fn let_else_case(o: Option<u32>) -> u32 {
    let Some(LIMIT) = o else {
        return 0;
    };
    let mut rest = o;
    while let Some(LIMIT) = rest {
        break;
    }
    1
}

pub struct Wrap {
    pub field: u32,
}

pub fn struct_case(w: Wrap) -> u32 {
    match w {
        Wrap { field: LIMIT } => 1,
        _ => 0,
    }
}
"##;

    const PROBE_USER2_RS: &str = r##"use crate::mid::Reason;

pub fn second() -> u32 {
    let r = Reason::Plain;
    let _ = r;
    1
}

mod inner {
    use super::Reason;

    pub fn third() -> u32 {
        let r = Reason::Plain;
        let _ = r;
        2
    }
}
"##;

    const PROBE_MID_RS: &str = r##"pub use crate::owner::Reason;
"##;

    const PROBE_INNER_RS: &str = r##"pub mod deep;
"##;

    const PROBE_DEEP_RS: &str = r##"use crate::owner::helper;

pub fn deep_call() -> u32 {
    helper(6)
}
"##;

    const PROBE_OFF_RS: &str = r##"#[cfg(target_os = "none")]
fn dead() {
    let _ = helper(2);
}
/// [`helper`] sees this doc link.
fn docced() {}
/// ```
/// let _ = helper(3);
/// ```
fn _doc() {}
macro_rules! unused {
    () => {
        helper(LIMIT)
    };
}
macro_rules! used {
    () => {
        helper(LIMIT)
    };
}
fn trap() {
    let _ = b'{';
    let _ = '\x1b';
} // ✓ héllo
use crate::owner::LIMIT;
fn plain() {
    let _ = helper(5);
    let _ = (used!(), stringify!(Handle));
}

pub const LIMIT: u32 = 2;

pub fn shadowed(x: u32) -> u32 {
    match x {
        LIMIT => 1,
        _ => 0,
    }
}

#[cfg(not(test))]
fn live_in_lib() {
    let _ = helper(8);
}

#[cfg(target_os = "none")]
fn dead_method_user(h: Handle) -> u32 {
    h.state() + helper(9)
}
/// A scoped doc link [`Handle::state`] for the scan.
fn _doc2() {}
"##;

    const PROBE_T1_RS: &str = r##"use p11scope::owner::{Handle, helper};
#[path = "support/helper.rs"]
mod support;
pub struct Handle(u32);
impl Handle {
    pub fn state(&self) -> u32 {
        self.0 + 100
    }
}
fn foreign() -> u32 {
    let h = Handle(1);
    h.state() + helper(2) + support::lim()
}
use p11scope::owner::LIMIT;

fn more() -> u32 {
    let q = p11scope::owner::helper(9);
    let b = LIMIT + 1;
    let v = (format!("{}", LIMIT), stringify!(Handle));
    let _ = (q, b, v);
    0
}
"##;

    const PROBE_T2_RS: &str = r##"fn unresolved() -> u32 {
    let x = LIMIT;
    let _ = format!("{}", helper);
    x
}

fn cause_word(x: u32) -> u32 {
    let cause = match x {
        LIMIT => 1,
        _ => 0,
    };
    cause + helper(1)
}
"##;

    const PROBE_HELPER_RS: &str = r##"use p11scope::owner::LIMIT;

pub fn lim() -> u32 {
    LIMIT
}
"##;

    const PROBE_STRAY_RS: &str = r##"fn stray() {
    let _ = helper(9);
    let h = Handle(1);
    let _ = h.state();
}
"##;

    const PROBE_MIRRORS_TOML: &str = r##"[[mirrors]]
old_file = "src/owner.rs"
item = "Reason"
live = true
[[mirrors]]
old_file = "src/owner.rs"
item = "Handle"
live = true
[[mirrors]]
old_file = "src/owner.rs"
item = "Handle::state"
live = true
[[mirrors]]
old_file = "src/owner.rs"
item = "helper"
live = true
[[mirrors]]
old_file = "src/owner.rs"
item = "LIMIT"
live = true
"##;

    const PROBE_CALLERS_MD: &str = r##"| site | notes | disposition |
|---|---|---|
| `src/owner.rs:1` `Reason` | reason | PORTED (`records::x::Reason`) |
| `src/owner.rs:5` `Handle` | handle | PORTED (`records::x::Handle`) |
| `src/owner.rs:7` `Handle::state` | state | PORTED (`records::x::Handle::state`) |
| `src/owner.rs:11` `helper` | helper | PORTED (`records::x::helper`) |
| `src/owner.rs:14` `LIMIT` | limit | PORTED (`records::x::LIMIT`) |
"##;

    const PROBE_ERRORS_JSON: &str = r##"{"methods_only": false, "errors": [
  ["E0433", "failed to resolve: use of undeclared type `Handle`", "", [["src/user.rs", 7, 7]]],
  ["E0599", "no method named `state` found for struct `Handle__probe1XQ` in the current scope", "", [["src/user.rs", 8, 8]]],
  ["E0599", "no method named `state` found for mutable reference `&mut Handle__probe1XQ` in the current scope", "", [["src/user.rs", 8, 8]]],
  ["E0425", "cannot find function `helper` in this scope", "", [["src/user.rs", 9, 9]]],
  ["E0433", "failed to resolve: use of undeclared type `Reason`", "", [["src/user.rs", 10, 10]]],
  ["E0425", "cannot find value `LIMIT` in this scope", "", [["src/user.rs", 13, 13]]],
  ["E0599", "no function or associated item named `state` found for struct `Handle` in the current scope", "", [["src/user.rs", 14, 14]]],
  ["E0308", "mismatched types", "", [["src/user.rs", 13, 13]]],
  ["E0433", "failed to resolve: use of undeclared type `Reason`", "", [["src/user2.rs", 4, 4]]],
  ["E0425", "cannot find function `helper` in this scope", "", [["src/inner/deep.rs", 4, 4]]],
  ["E0422", "cannot find struct `Handle` in this scope", "", [["src/user.rs", 7, 7]]],
  ["E0408", "variable `Reason` is not bound in all patterns", "", [["src/user.rs", 10, 10]]]
]}"##;

    const PROBE_QUERIES_JSON: &str = r##"[
  {"file": "src/user2.rs", "line": 12, "segments": ["super", "Reason"]},
  {"file": "src/user.rs", "line": 7, "segments": ["crate", "owner", "Handle"]},
  {"file": "src/user.rs", "line": 7, "segments": ["Reason", "Timeout"]},
  {"file": "src/user.rs", "line": 7, "segments": ["crate", "owner", "Nope"]},
  {"file": "src/user2.rs", "line": 3, "segments": ["crate", "mid", "Reason"]},
  {"file": "src/inner/deep.rs", "line": 3, "segments": ["crate", "owner", "helper"]},
  {"file": "src/off.rs", "line": 26, "segments": ["super", "owner", "LIMIT"]},
  {"file": "tests/t1.rs", "line": 12, "segments": ["p11scope", "owner", "helper"]},
  {"file": "tests/t1.rs", "line": 12, "segments": ["crate", "support", "lim"]},
  {"file": "tests/t1.rs", "line": 12, "segments": ["crate", "Handle"]},
  {"file": "tests/support/helper.rs", "line": 3, "segments": ["p11scope", "owner", "LIMIT"]}
]"##;

    const PROBE_BAD_UNREWRITTEN_JSON: &str = r##"{"errors": [
  ["E0432", "unresolved import `crate::owner::helper`", "", [["src/user.rs", 1, 1]]]
]}"##;

    const PROBE_BAD_SCOPE_JSON: &str = r##"{"errors": [
  ["E0599", "no method named `state` found for struct `Other` in the current scope", "", [["src/user.rs", 8, 8]]]
]}"##;

    const PROBE_BAD_LEAK_JSON: &str = r##"{"errors": [
  ["E0432", "unresolved import `crate::owner::Handle__probe1XQ`", "", [["src/user.rs", 1, 1]]]
]}"##;

    const PROBE_APPLY_EXPECTED: &str = "renamed src/owner.rs:1 Reason -> Reason__probe0XQ\n\
        renamed src/owner.rs:5 Handle -> Handle__probe1XQ\n\
        renamed src/owner.rs:7 Handle::state -> state__probe2XQ\n\
        renamed src/owner.rs:11 helper -> helper__probe3XQ\n\
        renamed src/owner.rs:14 LIMIT -> LIMIT__probe4XQ\n\
        impl src/owner.rs:6 Handle same-file\n\
        impl tests/t1.rs:5 Handle twin\n\
        import src/inner/deep.rs:1 helper\n\
        import src/mid.rs:1 Reason\n\
        import src/off.rs:25 LIMIT\n\
        import src/user.rs:1 Handle\n\
        import src/user.rs:1 LIMIT\n\
        import src/user.rs:1 Reason\n\
        import src/user.rs:1 helper\n\
        import src/user.rs:2 Reason\n\
        import src/user.rs:3 Reason\n\
        import src/user.rs:4 helper\n\
        import src/user2.rs:1 Reason\n\
        import tests/support/helper.rs:1 LIMIT\n\
        import tests/t1.rs:1 Handle\n\
        import tests/t1.rs:1 helper\n\
        import tests/t1.rs:14 LIMIT\n\
        refused src/user2.rs:10 Reason:use-scope-unmodeled\n";

    const PROBE_PARSE_EXPECTED: &str = "src/inner/deep.rs:4:U:helper\n\
        src/user.rs:7:U:Handle\n\
        src/user.rs:8:U:Handle::state\n\
        src/user.rs:9:U:helper\n\
        src/user.rs:10:U:Reason\n\
        src/user.rs:13:U:LIMIT\n\
        src/user.rs:14:U:Handle::state\n\
        src/user2.rs:4:U:Reason\n\
        src/user.rs:13:R:LIMIT:ambiguous-error:E0308\n";

    const PROBE_SCAN_EXPECTED: &str = "src/off.rs:3:R:helper:cfg-off:target_os = \"none\"\n\
        src/off.rs:5:R:helper:doc-mention\n\
        src/off.rs:8:R:helper:doctest\n\
        src/off.rs:13:R:LIMIT:macro-unexpanded:unused\n\
        src/off.rs:18:R:LIMIT:macro-def-opaque:used\n\
        src/off.rs:28:R:Handle:macro-arg-opaque:stringify\n\
        src/off.rs:46:R:Handle:cfg-off:target_os = \"none\"\n\
        src/off.rs:47:R:Handle::state:cfg-off:target_os = \"none\"\n\
        src/off.rs:47:R:helper:cfg-off:target_os = \"none\"\n\
        src/off.rs:49:R:Handle:doc-mention\n\
        src/off.rs:49:R:Handle::state:doc-mention\n\
        stray.rs:2:R:helper:not-compiled:unreachable\n\
        stray.rs:3:R:Handle:not-compiled:unreachable\n\
        stray.rs:4:R:Handle::state:not-compiled:unreachable\n\
        tests/t1.rs:19:R:LIMIT:macro-arg-opaque:format\n";

    const PROBE_PATTERNS_EXPECTED: &str = "src/user.rs:21:U:LIMIT\n\
        src/user.rs:24:U:LIMIT\n\
        src/user.rs:25:U:LIMIT\n\
        src/user.rs:34:U:LIMIT\n\
        src/user.rs:50:U:LIMIT\n\
        src/user.rs:54:U:LIMIT\n\
        src/user.rs:66:U:LIMIT\n";

    const PROBE_SEPARATE_EXPECTED: &str = "tests/support/helper.rs:1:U:LIMIT\n\
        tests/support/helper.rs:4:U:LIMIT\n\
        tests/t1.rs:1:U:Handle\n\
        tests/t1.rs:1:U:helper\n\
        tests/t1.rs:12:U:helper\n\
        tests/t1.rs:14:U:LIMIT\n\
        tests/t1.rs:17:U:helper\n\
        tests/t1.rs:18:U:LIMIT\n\
        tests/t1.rs:12:R:Handle::state:cross-crate-method-unproven\n\
        tests/t2.rs:2:R:LIMIT:cross-crate-bare-unresolved\n\
        tests/t2.rs:9:R:LIMIT:cross-crate-bare-unresolved\n\
        tests/t2.rs:12:R:helper:cross-crate-bare-unresolved\n";

    const PROBE_RESOLVE_EXPECTED: &str = "src/user2.rs super::Reason -> REFUSED\n\
        src/user.rs crate::owner::Handle -> src/owner.rs Handle\n\
        src/user.rs Reason::Timeout -> src/owner.rs Reason\n\
        src/user.rs crate::owner::Nope -> None\n\
        src/user2.rs crate::mid::Reason -> src/owner.rs Reason\n\
        src/inner/deep.rs crate::owner::helper -> src/owner.rs helper\n\
        src/off.rs super::owner::LIMIT -> src/owner.rs LIMIT\n\
        tests/t1.rs p11scope::owner::helper -> src/owner.rs helper\n\
        tests/t1.rs crate::support::lim -> None\n\
        tests/t1.rs crate::Handle -> None\n\
        tests/support/helper.rs p11scope::owner::LIMIT -> src/owner.rs LIMIT\n";
}
