// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Refusal paths of `scripts/check-callers.py`: broken facts, an
//! unusable `P11_CALL_EXTRACT`, and the extractor-run timeout must
//! fail loudly (nonzero + refusal lines), never silently or with a
//! Python traceback.

use std::path::PathBuf;
use std::process::Command;

fn script_and_root() -> (PathBuf, PathBuf) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest.join("scripts").join("check-callers.py");
    let root = manifest
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    (script, root)
}

fn combined_of(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn emit_records_refuses_broken_facts() {
    let (script, root) = script_and_root();
    let out = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg("--facts")
        .arg("/nonexistent-facts-zz.json")
        .arg(&root)
        .output()
        .expect("run check-callers.py");
    let combined = combined_of(&out);
    assert_ne!(
        out.status.code(),
        Some(0),
        "broken facts must refuse, got:\n{combined}"
    );
    assert!(
        combined.contains("FAIL"),
        "refusal lines must print, got:\n{combined}"
    );
    assert!(
        !combined.contains("Traceback"),
        "typed refusal, not a traceback, got:\n{combined}"
    );
}

#[test]
fn bogus_p11_call_extract_refuses() {
    let (script, root) = script_and_root();
    let out = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg(&root)
        .env("P11_CALL_EXTRACT", "/nonexistent-call-extract-zz")
        .output()
        .expect("run check-callers.py");
    let combined = combined_of(&out);
    assert_ne!(
        out.status.code(),
        Some(0),
        "bogus P11_CALL_EXTRACT must refuse, got:\n{combined}"
    );
    assert!(
        combined.contains("call-extract refused"),
        "typed refusal must print, got:\n{combined}"
    );
    assert!(
        !combined.contains("Traceback"),
        "typed refusal, not a traceback, got:\n{combined}"
    );
}

#[test]
fn extractor_run_timeout_refuses() {
    let (script, root) = script_and_root();
    let stub = std::env::temp_dir().join(format!(
        "p11-sweep-hang-{}-{}.sh",
        std::process::id(),
        "call-extract"
    ));
    std::fs::write(&stub, "#!/bin/sh\nexec sleep 300\n").expect("write stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(&stub).expect("stub stat").permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&stub, perm).expect("chmod stub");
    }
    let out = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg("--emit-records")
        .arg(&root)
        .env("P11_CALL_EXTRACT", &stub)
        .env("P11_CALL_EXTRACT_TIMEOUT", "5")
        .output()
        .expect("run check-callers.py");
    let _ = std::fs::remove_file(&stub);
    let combined = combined_of(&out);
    assert_ne!(
        out.status.code(),
        Some(0),
        "timed-out extractor must refuse, got:\n{combined}"
    );
    assert!(
        combined.contains("timed out"),
        "timeout refusal must print, got:\n{combined}"
    );
}
