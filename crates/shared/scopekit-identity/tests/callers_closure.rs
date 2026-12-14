//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! CALLERS.md closure: the committed inventory script must confirm that
//! every in-tree production device-conversion line has exactly one site
//! row with the same (path, line, symbol, kind) tuple, that every row
//! matches a live record, that test-span lines are blanket-covered by
//! file glob, and that the `MIRRORS.toml` rows equal the PORTED
//! definition rows with token-identical frozen copies. A new conversion
//! without a row fails here, even in a function that already has rows.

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
        .arg("--root")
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
    // The test itself asserts set equality: the script reports the
    // production-record and site-row counts, which must be equal and
    // nonzero (a zero-match run is not coverage).
    let line = stdout
        .lines()
        .find(|line| line.starts_with("ok: "))
        .expect("closure check must print its ok verdict");
    let numbers: Vec<usize> = line
        .split_whitespace()
        .filter_map(|word| word.parse::<usize>().ok())
        .collect();
    assert_eq!(
        numbers.len(),
        5,
        "ok verdict must carry five counts (prod, test, rows, blankets, fragments): {line}"
    );
    let (prod_records, test_records, site_rows, _blankets, fragments) =
        (numbers[0], numbers[1], numbers[2], numbers[3], numbers[4]);
    assert!(prod_records > 0, "no production records matched");
    assert!(test_records > 0, "no test records matched");
    assert!(fragments > 0, "no fragment rows checked");
    assert_eq!(
        prod_records, site_rows,
        "production records must equal site rows"
    );
}
