//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Standing in-crate privacy proof: each case compiles this crate from
//! source with one privacy-probe cfg (`src/metered/probe.rs`) enabled
//! and asserts compilation FAILS with the exact expected error code.
//! Widening the probed visibility lets the probe compile, so the case
//! goes red. The crate has no dependencies, so a direct `rustc`
//! invocation is faithful (no `--extern` flags to drift). `rustc` is
//! found via `$RUSTC`, then `PATH`, then the `rustc` sitting beside
//! `env!("CARGO")`.

use std::path::PathBuf;
use std::process::{Command, Output};

/// Compile this crate's `src/lib.rs` with one probe cfg enabled.
fn compile_with_probe(cfg: &str) -> Output {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let scratch = std::env::temp_dir().join(format!(
        "scopekit-privacy-wall-{}-{cfg}",
        std::process::id()
    ));
    std::fs::create_dir_all(&scratch).expect("probe scratch dir");
    let mut candidates = Vec::new();
    if let Some(rustc) = std::env::var_os("RUSTC") {
        candidates.push(PathBuf::from(rustc));
    }
    candidates.push(PathBuf::from("rustc"));
    candidates.push(
        PathBuf::from(env!("CARGO"))
            .with_file_name(format!("rustc{}", std::env::consts::EXE_SUFFIX)),
    );
    let mut last_error = None;
    for rustc in &candidates {
        let mut command = Command::new(rustc);
        command
            .arg("--edition=2024")
            .arg("--crate-type=lib")
            .arg("--emit=metadata")
            .arg(format!("--cfg={cfg}"))
            .arg(root.join("src").join("lib.rs"))
            .arg("-o")
            .arg(scratch.join("probe.rmeta"));
        match command.output() {
            Ok(output) => {
                std::fs::remove_dir_all(&scratch).ok();
                return output;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                last_error = Some(error);
            }
            Err(error) => panic!("cannot run {}: {error}", rustc.display()),
        }
    }
    panic!(
        "no rustc found (tried {}): {}",
        candidates
            .iter()
            .map(|c| c.display().to_string())
            .collect::<Vec<_>>()
            .join(", "),
        last_error.map(|e| e.to_string()).unwrap_or_default()
    );
}

/// Assert the probe fails with exactly the expected error code. A
/// successful compile means the probed visibility was widened; any
/// other failure means the probe itself bit-rotted.
fn assert_probe_fails(cfg: &str, code: &str) {
    let output = compile_with_probe(cfg);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "probe {cfg} COMPILED (widened visibility?): {stderr}"
    );
    assert!(
        stderr.contains(&format!("error[{code}]")),
        "probe {cfg} failed without {code} (probe bit-rot?): {stderr}"
    );
}

#[test]
fn wall_refuses_the_wrapper_field() {
    assert_probe_fails("scopekit_probe_field", "E0616");
}

#[test]
fn wall_refuses_the_visit_driver_type() {
    assert_probe_fails("scopekit_probe_visits", "E0603");
}

#[test]
fn wall_refuses_the_paid_loop_driver() {
    assert_probe_fails("scopekit_probe_drive", "E0603");
}

#[test]
fn wall_refuses_raw_iteration_through_the_bound() {
    assert_probe_fails("scopekit_probe_table", "E0599");
}
