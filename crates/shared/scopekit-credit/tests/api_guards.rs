//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural guards: properties that must hold by construction and
//! cannot be pinned by behavior alone (absence of `Clone`, manual
//! bounded `Debug`). Each guard fails if the forbidden shape returns,
//! so it kills the corresponding mutant (see MUTATION.md).

use std::path::PathBuf;

fn src_file(name: &str) -> String {
    // Runtime (not compile-time) manifest dir: remote-built test
    // binaries run here with `CARGO_MANIFEST_DIR` set to this package.
    let path = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("src")
        .join(name);
    std::fs::read_to_string(&path).expect("crate source present")
}

/// Derive tokens on `#[derive(...)]` lines only (doc comments often name
/// the forbidden traits while forbidding them).
fn derives_in(window: &[&str]) -> String {
    window
        .iter()
        .filter(|line| line.trim_start().starts_with("#[derive"))
        .copied()
        .collect::<Vec<_>>()
        .join(",")
}

/// Source lines above the struct declaration (`struct Metered<` etc.).
fn window_above<'a>(lines: &'a [&'a str], number: usize) -> &'a [&'a str] {
    &lines[number.saturating_sub(6)..number]
}

/// Crate root (the package dir) for file-enumerating guards.
fn crate_root() -> PathBuf {
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
}

/// The committed oracle capture agrees with the committed corpora: runs
/// the real merge script in `--check` mode so the corpus cannot drift
/// silently from its oracle. Building this workspace already requires
/// `python3` (dependency preparation), so the test requires it too.
#[test]
fn oracle_merge_check_is_clean() {
    let root = crate_root();
    let output = std::process::Command::new("python3")
        .args([
            "-I",
            root.join("scripts/merge_oracle.py").to_str().unwrap(),
            "--check",
            root.join("tests/corpus/oracle.txt").to_str().unwrap(),
        ])
        .output()
        .expect("python3 runs the merge script");
    assert!(
        output.status.success(),
        "merge --check failed:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// Every in-scope file (tracked `.rs`/`.py`/`.md`, mirroring the
/// artifact license contract's scope for this crate) carries its exact
/// SPDX header line. This is the negative control for the license
/// class: break any header and this test names the file.
#[test]
fn spdx_headers_cover_every_crate_source_file() {
    fn walk(dir: &PathBuf, out: &mut Vec<PathBuf>) {
        let entries = std::fs::read_dir(dir).expect("crate dir readable");
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                // `target/` never lives here, but never scan build output.
                if path.file_name().is_some_and(|name| name != "target") {
                    walk(&path, out);
                }
            } else {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&crate_root(), &mut files);
    let mut checked = 0;
    for path in &files {
        let name = path.to_string_lossy().into_owned();
        let expected = if name.ends_with(".rs") {
            Some("//! SPDX-License-Identifier: GPL-3.0-or-later")
        } else if name.ends_with(".py") {
            Some("# SPDX-License-Identifier: GPL-3.0-or-later")
        } else if name.ends_with(".md") {
            Some("<!-- SPDX-License-Identifier: GPL-3.0-or-later -->")
        } else {
            None
        };
        let Some(expected) = expected else { continue };
        checked += 1;
        let text = std::fs::read_to_string(path).expect("source readable");
        let mut lines = text.lines();
        let mut first = lines.next().unwrap_or("");
        if name.ends_with(".py") && first.starts_with("#!") {
            first = lines.next().unwrap_or("");
        }
        assert_eq!(
            first,
            expected,
            "{} must start with exactly `{expected}`",
            path.display()
        );
    }
    assert!(
        checked >= 30,
        "guard must cover the whole crate (checked {checked} files)"
    );
}

/// `Metered` must never implement `Clone`: cloning a table copies every
/// entry with no credit. `Clone` appears in `metered.rs` only in trait
/// bounds (`K: Clone` for cursors) and `key.clone()` calls, never in a
/// derive or impl for `Metered` itself.
#[test]
fn metered_has_no_clone() {
    let source = src_file("metered.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if line.contains("struct Metered<") {
            assert!(
                !derives_in(window_above(&lines, number)).contains("Clone"),
                "Metered must not derive Clone (whole-table copy without credit)"
            );
        }
        assert!(
            !code.contains("impl") || !code.contains("Clone for Metered"),
            "metered.rs:{} implements Clone for Metered: {line}",
            number + 1
        );
    }
}

/// `Credit` and `IoPermit` must never implement `Clone` (or `Copy`): an
/// allowance or a paid permit cannot be duplicated; the only deliberate
/// copy is `Credit::snapshot`.
#[test]
fn credit_and_permit_have_no_clone_or_copy() {
    let source = src_file("credit.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if line.contains("struct Credit<") || line.contains("struct IoPermit<") {
            let derives = derives_in(window_above(&lines, number));
            assert!(
                !derives.contains("Clone") && !derives.contains("Copy"),
                "Credit/IoPermit must not derive Clone/Copy (duplicated allowance)"
            );
        }
        assert!(
            !code.contains("Clone for Credit")
                && !code.contains("Clone for IoPermit")
                && !code.contains("Copy for Credit")
                && !code.contains("Copy for IoPermit"),
            "credit.rs:{} implements Clone/Copy: {line}",
            number + 1
        );
    }
}

/// `Metered` and `Credit` debug through manual bounded impls, never a
/// derived entry dump.
#[test]
fn debug_is_manual_and_bounded() {
    let metered = src_file("metered.rs");
    assert!(
        metered.contains("impl<C: Table> std::fmt::Debug for Metered<C>"),
        "Metered keeps its manual bounded Debug"
    );
    let lines: Vec<&str> = metered.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        if line.contains("struct Metered<") {
            assert!(
                !derives_in(window_above(&lines, number)).contains("Debug"),
                "Metered must not derive Debug (entries would print for free)"
            );
        }
    }
    let credit = src_file("credit.rs");
    assert!(
        credit.contains("impl<C: Clock> std::fmt::Debug for Credit<C>"),
        "Credit keeps its manual Debug"
    );
}

/// Every `retain` requires `MemoryOnly` values: drops free in place,
/// so a table holding descriptors must close them through explicit
/// permit-charged loops instead of silently dropping them in a sweep.
#[test]
fn retains_require_memory_only_values() {
    let source = src_file("metered.rs");
    let lines: Vec<&str> = source.lines().collect();
    let mut retains = 0;
    for (number, line) in lines.iter().enumerate() {
        if line.contains("pub fn retain") {
            retains += 1;
            let signature = lines[number..number + 12.min(lines.len() - number)].join("\n");
            assert!(
                signature.contains("MemoryOnly"),
                "metered.rs:{} retain without a MemoryOnly bound drops unchecked values",
                number + 1
            );
        }
    }
    assert_eq!(
        retains, 4,
        "four retains carry the bound (BTree x2, Vec, VecDeque)"
    );
}

/// The site enums are closed lists: `PostDebitSite`, `UnpacedReason`
/// and `DebtSite` name every row, and the count test pins each list's
/// length, so the wave-3 census can only shrink them. Reopening one
/// with `#[non_exhaustive]` would let a row be added without updating
/// the exhaustive matches in the count test.
#[test]
fn site_enums_are_closed() {
    let source = src_file("sites.rs");
    for (number, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        assert!(
            !code.contains("non_exhaustive"),
            "sites.rs:{} reopens a site enum: {line}",
            number + 1
        );
    }
    for name in ["PostDebitSite", "UnpacedReason", "DebtSite"] {
        assert!(
            source.contains(&format!("pub enum {name}")),
            "the {name} site enum is missing"
        );
    }
}

/// The hot credit primitives carry `#[inline]`: they run once per
/// unit of paced work on the observer's main loop. (Constructors run
/// once per credit, not per unit, so they need none.)
#[test]
fn hot_primitives_are_inline() {
    fn check(source: &str, file: &str, fns: &[&str]) {
        let lines: Vec<&str> = source.lines().collect();
        for name in fns {
            let number = lines
                .iter()
                .position(|line| line.contains(&format!("fn {name}(")))
                .unwrap_or_else(|| panic!("{file} has no fn {name}"));
            assert!(
                window_above(&lines, number)
                    .join("\n")
                    .contains("#[inline]"),
                "{file} fn {name} lost its #[inline]"
            );
        }
    }
    check(
        &src_file("credit.rs"),
        "credit.rs",
        &[
            "try_unit",
            "try_units",
            "io",
            "available",
            "within_deadline",
            "spend_after",
            "spent",
            "remaining",
            "deadline",
        ],
    );
}

/// Unordered containers offer no `retain`: without an order there is no
/// bounded resume position (CALLERS.md §9.11). The `HashMap`/`HashSet`
/// impl blocks must not grow one.
#[test]
fn hash_tables_have_no_retain() {
    let source = src_file("metered.rs");
    let mut current: &str = "";
    for (number, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if code.contains("impl<") && code.contains("Metered<") {
            current = if code.contains("HashMap") {
                "hashmap"
            } else if code.contains("HashSet") {
                "hashset"
            } else {
                "other"
            };
        }
        if (current == "hashmap" || current == "hashset") && code.contains("pub fn retain") {
            panic!(
                "metered.rs:{} adds retain to an unordered table: {line}",
                number + 1
            );
        }
    }
}
