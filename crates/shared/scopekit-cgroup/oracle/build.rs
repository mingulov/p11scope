//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Extract the real base implementations into OUT_DIR.
//!
//! The oracle executes the REAL code, never a copy of the port: every build
//! re-extracts the base blobs with `git show` (content-addressed; git verifies
//! object hashes on read) and applies the documented mechanical cuts. There is
//! no committed copy of the base sources to drift.

use std::path::PathBuf;
use std::process::Command;

const BASE: &str = "656260c35d2369127db323794ef40ffc83156cb7";

/// (source path at BASE, output name, line ranges to keep, 1-based inclusive).
/// Ranges are the only transformation; everything kept is byte-identical.
const SOURCES: &[(&str, &str, &[(usize, usize)])] = &[
    (
        "src/scope/inventory_cgroup.rs",
        "real_inventory_cgroup.rs",
        &[(1, usize::MAX)],
    ),
    (
        "src/caller_metadata/acquisition.rs",
        "real_acquisition.rs",
        &[(1, usize::MAX)],
    ),
    // Membership-parser subset: consts/types/parser/validators (13-259) and
    // the hint grammars (424-671). Cut 1-12 (module docs, submodule decls
    // unresolvable standalone), 260-423 (systemd-unit helpers: out of the
    // crate's scope, see DIFFS.md D-out), 672-end (workload label: needs the
    // presentation module; out of scope).
    (
        "src/caller_metadata.rs",
        "real_caller_metadata.rs",
        &[(13, 259), (424, 671)],
    ),
    (
        "src/process/cgroup_context.rs",
        "real_cgroup_context.rs",
        &[(1, usize::MAX)],
    ),
];

fn git(toplevel: &std::path::Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(toplevel)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("spawn git {args:?}: {error}"));
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("git output is UTF-8")
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let toplevel = git(&manifest_dir, &["rev-parse", "--show-toplevel"]);
    let toplevel = std::path::Path::new(toplevel.trim());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    // Re-run when the base moves or this script changes; the corpus check
    // itself is a runtime comparison, not a build dependency.
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=P11_ORACLE_BASE");
    let base = std::env::var("P11_ORACLE_BASE").unwrap_or_else(|_| BASE.to_owned());
    assert!(
        base.chars().all(|c| c.is_ascii_hexdigit()) && base.len() >= 7,
        "P11_ORACLE_BASE must be a hex commit prefix"
    );
    let commit = git(toplevel, &["rev-parse", &format!("{base}^{{commit}}")]);
    assert_eq!(
        commit.trim(),
        BASE,
        "oracle base moved: expected {BASE}, P11_ORACLE_BASE resolved elsewhere"
    );
    let mut manifest = format!("base commit: {BASE}\n");
    for (path, name, ranges) in SOURCES {
        let blob = git(toplevel, &["rev-parse", &format!("{BASE}:{path}")]);
        let text = git(toplevel, &["show", &format!("{BASE}:{path}")]);
        let lines: Vec<&str> = text.lines().collect();
        let mut kept = String::new();
        for (lo, hi) in *ranges {
            let hi = (*hi).min(lines.len());
            assert!(
                *lo >= 1 && *lo <= hi,
                "cut range {lo}-{hi} out of bounds for {path} ({} lines)",
                lines.len()
            );
            for line in &lines[lo - 1..hi] {
                // Leading `//!` header lines cannot survive `include!` into a
                // module (E0753); they are docs only, so drop them here. The
                // same holds for inner attributes (`#![...]`, here only the
                // lint-level `#![forbid(unsafe_code)]`, which the file already
                // satisfies). These drops plus the documented caller_metadata
                // cuts are the only non-verbatim transformations.
                if line.starts_with("//!") || line.starts_with("#![") {
                    continue;
                }
                kept.push_str(line);
                kept.push('\n');
            }
        }
        // Guard the cut points against silent base drift: the kept head and
        // tail lines are pinned, so a shifted base fails loudly instead of
        // extracting the wrong span.
        if *name == "real_caller_metadata.rs" {
            let anchor = |n: usize| lines.get(n - 1).copied().unwrap_or("<missing>");
            assert_eq!(anchor(12), "", "cut anchor 12");
            assert_eq!(
                anchor(13),
                "/// Maximum complete cgroup-file size accepted by the parser.",
                "cut anchor 13"
            );
            assert_eq!(anchor(259), "}", "cut anchor 259");
            assert_eq!(anchor(260), "", "cut anchor 260");
            assert!(
                anchor(261).starts_with("/// Unit suffixes"),
                "cut anchor 261"
            );
            assert_eq!(anchor(422), "}", "cut anchor 422");
            assert_eq!(anchor(423), "", "cut anchor 423");
            assert_eq!(anchor(424), "#[derive(Clone, Copy)]", "cut anchor 424");
            assert_eq!(anchor(671), "}", "cut anchor 671");
            assert_eq!(anchor(672), "", "cut anchor 672");
            assert!(
                anchor(673).starts_with("/// Plain workload label"),
                "cut anchor 673"
            );
        }
        manifest.push_str(&format!("{path} -> {name} blob {}\n", blob.trim()));
        std::fs::write(out.join(name), &kept).expect("write extracted source");
    }
    std::fs::write(out.join("extraction_manifest.txt"), &manifest).expect("write manifest");
}
