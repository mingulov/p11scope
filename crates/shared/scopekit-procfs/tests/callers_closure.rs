//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CALLERS.md closure: the committed inventory script must confirm that
//! every in-tree production `/proc` reader/parser line has exactly one
//! inventory row with the same (path, line, symbol, kind) tuple, that
//! every row matches a real hit, and that every row's classification
//! obeys the strict grammar. A new reader without a row fails here,
//! even in a function that already has rows.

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
    // Outer bound (the run takes ~10 min; 1800 allows 3x): a hung
    // checker must fail, never block the suite forever.
    let output = Command::new("timeout")
        .arg("1800")
        .arg("python3")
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
}
