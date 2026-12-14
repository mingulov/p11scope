//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CALLERS.md closure: the committed inventory script must confirm that
//! every worktree line outside `crates/shared` that names the old crate
//! has exactly one caller row, that every caller row matches a real hit
//! line, and that the PORTED rows equal the sibling MIRRORS.toml rows
//! with each marker on its item's declaration line. A new mention of
//! the old crate without a row fails here.

use std::path::PathBuf;
use std::process::Command;

#[test]
fn callers_inventory_closed() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .ancestors()
        .nth(3)
        .expect("crate sits three levels under the repo root")
        .to_path_buf();
    let script = manifest.join("scripts").join("check-callers.py");
    assert!(script.is_file(), "missing {}", script.display());
    let output = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg(&root)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the inventory script");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "CALLERS.md closure check failed:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("OK: inventory closed"),
        "closure check must print its OK verdict:\n{stdout}\n{stderr}"
    );
    // The test itself asserts set equality: the script reports hit-record
    // and cited-tuple counts, which must be equal and nonzero.
    let eq = stdout
        .lines()
        .find_map(|l| {
            let (a, b) = l.strip_prefix("equality: ")?.split_once(" hit records, ")?;
            let b = b.strip_suffix(" cited tuples")?;
            Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
        })
        .expect("closure check must print equality counts");
    assert!(
        eq.0 > 0 && eq.0 == eq.1,
        "hit records == cited tuples, got {eq:?}"
    );
    // The ported count must equal the sibling MIRRORS.toml row count, so
    // a dropped PORTED row fails here as well as in the script.
    let ported = stdout
        .lines()
        .find_map(|l| {
            l.strip_prefix("ported: ")?
                .strip_suffix(" items")?
                .parse::<usize>()
                .ok()
        })
        .expect("closure check must print the ported count");
    let mirrors = std::fs::read_to_string(manifest.join("MIRRORS.toml"))
        .expect("sibling MIRRORS.toml is readable");
    let rows = mirrors
        .lines()
        .filter(|l| l.trim() == "[[mirrors]]")
        .count();
    assert!(rows > 0, "MIRRORS.toml carries no rows");
    assert_eq!(ported, rows, "ported items == mirror rows");
}
