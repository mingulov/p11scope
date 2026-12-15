//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Meta-tests for `scripts/check-callers.py` itself: resolver
//! totality (every row resolution goes through the ONE exact
//! function) and the L1 row-enclosing unit probe (synthetic facts,
//! no extraction). Both run committed Python scripts and assert
//! their OK markers.

use std::path::{Path, PathBuf};
use std::process::Command;

fn lane_scripts() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts")
}

fn run_selftest(script: &str, extra_args: &[&str]) -> (bool, String) {
    let scripts = lane_scripts();
    let mut cmd = Command::new("timeout");
    cmd.arg("120")
        .arg("python3")
        .arg("-I")
        .arg(scripts.join(script));
    for arg in extra_args {
        cmd.arg(arg);
    }
    let out = cmd.output().expect("run checker self-test");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), combined)
}

#[test]
fn resolver_totality_holds() {
    let checker = lane_scripts().join("check-callers.py");
    let (ok, combined) = run_selftest(
        "check-resolver-totality.py",
        &[checker.to_str().expect("utf-8 checker path")],
    );
    assert!(ok, "resolver totality failed:\n{combined}");
    assert!(
        combined.contains("TOTALITY-OK"),
        "totality marker missing:\n{combined}"
    );
}

#[test]
fn row_enclosing_probe_passes() {
    let (ok, combined) = run_selftest("probe-row-enclosing.py", &[]);
    assert!(ok, "row-enclosing probe failed:\n{combined}");
    assert!(
        combined.contains("PROBE-OK"),
        "probe marker missing:\n{combined}"
    );
}

const LOOKUP_DEFS: &str = r#"

def lookup_defs(facts_map, path, item):
    segs = item.split("::")
    hits = []
    f = facts_map.get(path)
    if f is None:
        return hits
    for _d in f.get("defs", []):
        dp = _d.get("path", [_d.get("name", "")])
        if dp[-len(segs):] == segs:
            hits.append(_d)
    return hits
"#;

fn scratch_checker(test: &str, edits: &[(&str, &str)]) -> PathBuf {
    let checker = lane_scripts().join("check-callers.py");
    let mut text = std::fs::read_to_string(&checker).expect("read checker");
    for (old, new) in edits {
        assert_eq!(
            text.matches(old).count(),
            1,
            "anchor not unique in {test}: {old:?}"
        );
        text = text.replacen(old, new, 1);
    }
    let dir = std::env::temp_dir().join(format!("p11-totality-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join("check-callers.py");
    std::fs::write(&path, text).expect("write scratch checker");
    path
}

fn run_totality_on(path: &Path) -> (bool, String) {
    run_selftest(
        "check-resolver-totality.py",
        &[path.to_str().expect("utf-8 scratch path")],
    )
}

#[test]
fn renamed_matcher_goes_red() {
    let anchor = "    return [d for d in fe.get(\"defs\", [])\n            \
         if (d.get(\"path\") or [d.get(\"name\", \"\")]) == segs]\n";
    let with_lookup = format!("{anchor}{LOOKUP_DEFS}");
    let path = scratch_checker(
        "rename",
        &[
            (anchor, with_lookup.as_str()),
            (
                "            _hits = resolve_item_identity(\
                 prod_facts, _old, _segs)",
                "            _hits = lookup_defs(prod_facts, _old, _item)",
            ),
        ],
    );
    let (ok, combined) = run_totality_on(&path);
    assert!(!ok, "renamed matcher stayed green:\n{combined}");
    assert!(
        combined.contains("lookup_defs"),
        "renamed matcher unnamed:\n{combined}"
    );
}

#[test]
fn dead_call_padding_goes_red() {
    let checker = lane_scripts().join("check-callers.py");
    let text = std::fs::read_to_string(&checker).expect("read checker");
    let dir = std::env::temp_dir().join(format!("p11-totality-{}-padding", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join("check-callers.py");
    std::fs::write(
        &path,
        format!(
            "{text}\nif False:\n    resolve_item_identity({{}}, \
             \"zz.rs\", [\"q\"])\n"
        ),
    )
    .expect("write scratch checker");
    let (ok, combined) = run_totality_on(&path);
    assert!(!ok, "dead-call padding stayed green:\n{combined}");
    assert!(
        combined.contains("want exactly 6"),
        "padding count unpinned:\n{combined}"
    );
}

const INLINE_SNEAKY: &str = r#"
    _sneaky = [d for d in prod_facts.get("x.rs", {}).get("defs", [])
               if (d.get("path") or [""]) == ["y"]]
"#;

const MODULE_SNEAKY: &str = r#"
_inline_probe = [d for _f in {} for d in _f.get("defs", [])
                 if d.get("path") == ["x"]]
"#;

#[test]
fn inline_matcher_in_main_goes_red() {
    let anchor = "    _mirror_gaps = []\n";
    let checker = lane_scripts().join("check-callers.py");
    let text = std::fs::read_to_string(&checker).expect("read checker");
    assert_eq!(text.matches(anchor).count(), 1, "inline anchor moved");
    let dir = std::env::temp_dir().join(format!("p11-totality-{}-inline", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join("check-callers.py");
    std::fs::write(
        &path,
        text.replacen(anchor, &format!("{anchor}{INLINE_SNEAKY}"), 1),
    )
    .expect("write scratch checker");
    let (ok, combined) = run_totality_on(&path);
    assert!(!ok, "inline matcher stayed green:\n{combined}");
    assert!(
        combined.contains("main@"),
        "inline matcher unattributed:\n{combined}"
    );
}

#[test]
fn module_level_matcher_goes_red() {
    let checker = lane_scripts().join("check-callers.py");
    let text = std::fs::read_to_string(&checker).expect("read checker");
    let dir = std::env::temp_dir().join(format!("p11-totality-{}-module", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join("check-callers.py");
    std::fs::write(&path, format!("{text}{MODULE_SNEAKY}")).expect("write scratch checker");
    let (ok, combined) = run_totality_on(&path);
    assert!(!ok, "module-level matcher stayed green:\n{combined}");
    assert!(
        combined.contains("module level"),
        "module-level unattributed:\n{combined}"
    );
}

#[test]
fn nested_singleton_goes_red() {
    let checker = lane_scripts().join("check-callers.py");
    let text = std::fs::read_to_string(&checker).expect("read checker");
    let mut nested = String::from("if True:\n");
    for line in text.split('\n') {
        if line.trim().is_empty() {
            nested.push('\n');
        } else {
            nested.push_str("    ");
            nested.push_str(line);
            nested.push('\n');
        }
    }
    let dir = std::env::temp_dir().join(format!("p11-totality-{}-nested", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join("check-callers.py");
    std::fs::write(&path, nested).expect("write scratch checker");
    let (ok, combined) = run_totality_on(&path);
    assert!(!ok, "nested singleton stayed green:\n{combined}");
    assert!(
        combined.contains("module level"),
        "nesting unattributed:\n{combined}"
    );
}

fn hygiene_scratch(test: &str, plant: &str) -> (bool, String) {
    let dir =
        std::env::temp_dir().join(format!("p11-hygiene-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let lane = dir.join("crates/shared/scopekit-procfs");
    std::fs::create_dir_all(&lane).expect("scratch lane dir");
    let callers = lane.join("CALLERS.md");
    std::fs::write(&callers, "# scratch\n\nBase: `0000000`.\n").expect("seed callers");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "user.email=controls@test", "-c", "user.name=controls"])
            .args(args)
            .current_dir(&dir)
            .output()
            .expect("git runs in tests");
        assert!(out.status.success(), "git {args:?} succeeds");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "base"]);
    let base = git(&["rev-parse", "HEAD"]);
    std::fs::write(&callers, format!("# scratch\n\nBase: `{base}`.\n"))
        .expect("pin callers base");
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "inventory"]);
    match plant {
        "profraw" => {
            std::fs::write(dir.join("default_1_0_2.profraw"), b"raw").expect("plant profraw");
        }
        "source" => {
            std::fs::create_dir_all(dir.join("src")).expect("scratch src");
            std::fs::write(dir.join("src/evil.rs"), "fn evil() {}\n").expect("plant source");
        }
        other => panic!("bad plant {other:?}"),
    }
    let (ok, combined) = run_selftest(
        "check-callers.py",
        &[dir.to_str().expect("utf-8 scratch root")],
    );
    let _ = std::fs::remove_dir_all(&dir);
    (ok, combined)
}

#[test]
fn hygiene_ignores_untracked_profraw_artifacts() {
    // Coverage artifacts from instrumented binaries spawned with a
    // scrubbed environment are not source dirt: hygiene passes them
    // (the run still fails later on the scratch tree's missing tool,
    // which is fine -- the hygiene verdict is the controlled seam).
    let (_ok, combined) = hygiene_scratch("profraw", "profraw");
    assert!(
        combined.contains("hygiene: worktree matches base outside lane"),
        "profraw dirt tripped hygiene:\n{combined}"
    );
}

#[test]
fn hygiene_still_refuses_source_dirt() {
    let (_ok, combined) = hygiene_scratch("source", "source");
    // Porcelain collapses the untracked directory to `?? src/`.
    assert!(
        combined.contains("worktree dirt outside") && combined.contains("?? src/"),
        "source dirt not refused by hygiene:\n{combined}"
    );
}

#[test]
fn renamed_singleton_stays_green() {
    let checker = lane_scripts().join("check-callers.py");
    let text = std::fs::read_to_string(&checker).expect("read checker");
    assert!(
        text.contains("resolve_item_identity"),
        "resolver name moved?"
    );
    let dir = std::env::temp_dir().join(format!("p11-totality-{}-singleton", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join("check-callers.py");
    std::fs::write(&path, text.replace("resolve_item_identity", "lookup_item"))
        .expect("write scratch checker");
    let (ok, combined) = run_totality_on(&path);
    assert!(ok, "renamed singleton went red:\n{combined}");
    assert!(
        combined.contains("TOTALITY-OK"),
        "totality marker missing:\n{combined}"
    );
}
