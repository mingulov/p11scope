//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Mechanical caller-inventory check: `scan_safe_open.py` greps every
//! safe-open-family line in the pre-existing tree and requires
//! CALLERS.md's inventory block to list exactly that set (strict
//! equality both directions, stable sort), each row carrying a valid
//! disposition. Fails loudly on any missed, stale, duplicated or
//! mis-dispositioned row; never skips (a missing interpreter is a
//! failure, not a skip).

use std::path::PathBuf;
use std::process::Command;

#[test]
fn callers_inventory_matches_mechanical_scan() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest.join("tests").join("scan_safe_open.py");
    assert!(
        script.is_file(),
        "inventory script missing: {}",
        script.display()
    );
    let output = Command::new("python3")
        .arg(&script)
        .current_dir(&manifest)
        .output()
        .expect("python3 must run the inventory scan");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "safe-open inventory mismatch (see CALLERS.md \
         regeneration workflow):\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("MATCH: CALLERS.md lists exactly the scanned set"),
        "scan passed without the match line:\n{stdout}"
    );
}
