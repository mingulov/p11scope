//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Killing tests for the mutation sweep runner itself
//! (`scripts/mutation-sweep.py`): selector validation must fail loudly
//! (exit 2, before anything runs or is logged) and the verdict algebra
//! must never count an unrun mutant as expected. No cargo runs here;
//! every case is milliseconds.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn lane_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn script_path() -> PathBuf {
    lane_dir().join("scripts").join("mutation-sweep.py")
}

fn scratch_results(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "scopekit-hostenv-sweep-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock runs forward")
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn run_sweep(args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new("python3")
        .arg("-I")
        .arg(script_path())
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the sweep script");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code(), text)
}

fn assert_rejected(args: &[&str], results: &Path, want: &str) {
    let (code, text) = run_sweep(args);
    assert!(
        code == Some(2) && text.contains(want),
        "args {args:?} must exit 2 naming the problem, got exit {code:?}:\n{text}"
    );
    assert!(
        !results.exists(),
        "rejected selection must not write {}",
        results.display()
    );
}

#[test]
fn sweep_refuses_stale_results_without_append() {
    // A non-empty results file refuses a fresh run (stale rows would
    // taint the new evidence); nothing is appended.
    let results = scratch_results("stale");
    std::fs::write(&results, "stale rows\n").expect("stale file writes");
    let path = results.to_string_lossy().into_owned();
    let (code, text) = run_sweep(&[&path, "--only=U01"]);
    assert!(
        code == Some(2) && text.contains("non-empty"),
        "stale results without --append must exit 2, got exit {code:?}:\n{text}"
    );
    assert_eq!(
        std::fs::read_to_string(&results).expect("stale file reads"),
        "stale rows\n",
        "refused run must not append"
    );
}

#[test]
fn sweep_rejects_unknown_only_token() {
    let results = scratch_results("only");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(&[&path, "--only=BOGUS"], &results, "BOGUS");
}

#[test]
fn sweep_rejects_unknown_skip_token() {
    let results = scratch_results("skip");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(&[&path, "--only=U01", "--skip=BOGUS"], &results, "BOGUS");
}

#[test]
fn sweep_rejects_empty_selection() {
    let results = scratch_results("empty");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(
        &[&path, "--only=U01", "--skip=U01"],
        &results,
        "empty selection",
    );
}

#[test]
fn sweep_rejects_malformed_range() {
    let results = scratch_results("range");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(&[&path, "--only=U01-G02"], &results, "malformed range");
}

#[test]
fn sweep_rejects_option_typo() {
    // A typo'd flag must fail fast, never silently select the full sweep.
    let results = scratch_results("typo");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(&[&path, "--onyl=U01"], &results, "unrecognized arguments");
}

#[test]
fn sweep_rejects_split_form() {
    // Brief-literal compliance: `--only U01` is refused (the bare value
    // would otherwise be mistaken for a results path and select the
    // full sweep). Use `--only=U01`.
    let results = scratch_results("split");
    let path = results.to_string_lossy().into_owned();
    assert_rejected(&[&path, "--only", "U01"], &results, "split form");
}

fn git(root: &std::path::Path, args: &[&str]) {
    let status = Command::new("git")
        .args(["-c", "user.email=controls@test", "-c", "user.name=controls"])
        .args(args)
        .current_dir(root)
        .status()
        .expect("git runs in tests");
    assert!(status.success(), "git {args:?} succeeds");
}

struct Mirror {
    dir: PathBuf,
    script: PathBuf,
}

impl Drop for Mirror {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Scratch mirror of the runner lane: byte-identical script copy plus a
/// `check-callers.py` whose K01 needle is absent, so `--only=K01`
/// exercises the setup-failure branch with no cargo involved.
fn broken_needle_mirror(tag: &str) -> Mirror {
    let dir = std::env::temp_dir().join(format!(
        "scopekit-hostenv-sweep-mirror-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock runs forward")
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let scripts = dir.join("lane").join("scripts");
    std::fs::create_dir_all(&scripts).expect("mirror scripts dir creates");
    std::fs::copy(script_path(), scripts.join("mutation-sweep.py"))
        .expect("runner copies to mirror");
    let checker = std::fs::read_to_string(lane_dir().join("scripts").join("check-callers.py"))
        .expect("checker reads");
    let needle = "bad_manifest = check_manifest_delta(root, base, set(touched) & manifest)";
    assert_eq!(checker.matches(needle).count(), 1, "K01 needle unique");
    std::fs::write(
        scripts.join("check-callers.py"),
        checker.replacen(needle, "bad_manifest = \"\"", 1),
    )
    .expect("broken checker writes");
    git(&dir, &["init", "-q", "-b", "main"]);
    Mirror {
        script: scripts.join("mutation-sweep.py"),
        dir,
    }
}

fn run_mirror(script: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the mirrored runner");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code(), text)
}

#[test]
fn sweep_setup_failure_is_logged_and_red() {
    // End-to-end through main(): the real committed runner against a
    // scratch mirror whose K01 needle is absent must exit 1 with a
    // typed SETUP-FAIL row (deleting the record call reintroduces the
    // fix-4 `0/0 as expected` false green instead). No cargo runs: the
    // setup branch precedes every cargo invocation.
    let mirror = broken_needle_mirror("setup");
    let results = mirror.dir.join("results.txt");
    let path = results.to_string_lossy().into_owned();
    let (code, text) = run_mirror(&mirror.script, &[&path, "--only=K01"]);
    let logged = std::fs::read_to_string(&results).expect("results file written");
    assert_eq!(code, Some(1), "missing needle must exit 1, got:\n{text}");
    assert!(
        text.contains("verdict=SETUP-FAIL"),
        "stdout must carry the SETUP-FAIL row, got:\n{text}"
    );
    assert!(
        logged.contains("K01 expect=kill verdict=SETUP-FAIL")
            && logged.contains("# 0/1 as expected"),
        "results file must carry the row and the 0/1 summary, got:\n{logged}"
    );
}

#[test]
fn sweep_append_counts_prior_unexpected_rows() {
    // Continuation semantics end-to-end: a pre-seeded unexpected row
    // plus one new setup failure must exit 1 with a cumulative 0/2
    // summary. Dropping the prior-rows inclusion (T02) yields 0/1
    // instead. No cargo runs (fresh selection setup-fails).
    let mirror = broken_needle_mirror("append");
    let results = mirror.dir.join("results.txt");
    std::fs::write(
        &results,
        "U01 expect=kill verdict=SURVIVED note=prior-interrupted-row :: full suite green\n",
    )
    .expect("prior row writes");
    let path = results.to_string_lossy().into_owned();
    let (code, text) = run_mirror(&mirror.script, &[&path, "--append", "--only=K01"]);
    let logged = std::fs::read_to_string(&results).expect("results file written");
    assert_eq!(code, Some(1), "cumulative red must exit 1, got:\n{text}");
    assert!(
        logged.contains("verdict=SURVIVED")
            && logged.contains("verdict=SETUP-FAIL")
            && logged.contains("# 0/2 as expected"),
        "file must carry both rows and the cumulative summary, got:\n{logged}"
    );
}

#[test]
fn sweep_apply_failure_is_typed_setup_fail() {
    // A mutant the runner cannot write (read-only lane dir) must still
    // produce a typed SETUP-FAIL row and exit 1 — never a bare
    // traceback. Mirror keeps the K01 needle intact so the count
    // check passes and the apply path is the check under test.
    let mirror = std::env::temp_dir().join(format!(
        "scopekit-hostenv-sweep-ro-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock runs forward")
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&mirror);
    let scripts = mirror.join("lane").join("scripts");
    std::fs::create_dir_all(&scripts).expect("mirror scripts dir creates");
    std::fs::copy(script_path(), scripts.join("mutation-sweep.py"))
        .expect("runner copies to mirror");
    std::fs::copy(
        lane_dir().join("scripts").join("check-callers.py"),
        scripts.join("check-callers.py"),
    )
    .expect("checker copies to mirror");
    git(&mirror, &["init", "-q", "-b", "main"]);
    let orig_mode = std::fs::metadata(&scripts)
        .expect("scripts metadata reads")
        .permissions()
        .mode();
    std::fs::set_permissions(
        &scripts,
        std::fs::Permissions::from_mode(orig_mode & !0o222),
    )
    .expect("scripts dir locks");
    let results = mirror.join("results.txt");
    let path = results.to_string_lossy().into_owned();
    let output = Command::new("python3")
        .arg("-I")
        .arg(scripts.join("mutation-sweep.py"))
        .arg(&path)
        .arg("--only=K01")
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the mirrored runner");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let logged = std::fs::read_to_string(&results).expect("results file written");
    let code = output.status.code();
    std::fs::set_permissions(&scripts, std::fs::Permissions::from_mode(orig_mode))
        .expect("scripts dir unlocks");
    let _ = std::fs::remove_dir_all(&mirror);
    assert_eq!(code, Some(1), "failed apply must exit 1, got:\n{text}");
    assert!(
        logged.contains("K01 expect=kill verdict=SETUP-FAIL") && logged.contains("apply failed"),
        "results file must carry the typed apply-failure row, got:\n{logged}"
    );
}

#[test]
fn sweep_append_refuses_closed_and_malformed_files() {
    // --append continues interrupted runs only: a summarized file or a
    // malformed row is refused (exit 2) before anything runs, and the
    // file is left byte-identical. No mirror needed: refusal precedes
    // every lane read.
    for (tag, seed, want) in [
        ("closed", "# 1/1 as expected\n", "already closed"),
        ("malformed", "this is not a result row\n", "malformed row"),
    ] {
        let results = scratch_results(tag);
        std::fs::write(&results, seed).expect("seed writes");
        let path = results.to_string_lossy().into_owned();
        let (code, text) = run_sweep(&[&path, "--append", "--only=U01"]);
        assert!(
            code == Some(2) && text.contains(want),
            "{tag} file must exit 2 naming the problem, got exit {code:?}:\n{text}"
        );
        assert_eq!(
            std::fs::read_to_string(&results).expect("seed reads back"),
            seed,
            "refused run must not touch the file"
        );
        let _ = std::fs::remove_file(&results);
    }
}

#[test]
fn sweep_selection_and_verdict_algebra() {
    // Pure-function checks over the runner's own selection/verdict
    // code: range expansion, empty selection, and the meets-expectation
    // matrix (SETUP-FAIL and NOT-RUN meet nothing).
    let lines = [
        "import importlib.util".to_string(),
        format!(
            "spec = importlib.util.spec_from_file_location('ms', {script:?})",
            script = lane_dir()
                .join("scripts")
                .join("mutation-sweep.py")
                .to_string_lossy()
                .into_owned()
        ),
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)".to_string(),
        "assert m.expand_token('U01') == ['U01']".to_string(),
        "assert m.expand_token('U01-U03') == ['U01', 'U02', 'U03']".to_string(),
        "assert m.expand_token('G01-G02') == ['G01', 'G02']".to_string(),
        "for b in ['BOGUS', 'U01-G02', 'U08-U01', 'U01-U02-U03', '', 'U1-U8']:".to_string(),
        "    try:".to_string(),
        "        m.expand_token(b)".to_string(),
        "    except m.SelectionError:".to_string(),
        "        pass".to_string(),
        "    else:".to_string(),
        "        raise AssertionError(f'bogus accepted: {b}')".to_string(),
        "assert [x[0] for x in m.select_mutants(['U01-U02'], [])] == ['U01', 'U02']".to_string(),
        "assert [x[0] for x in m.select_mutants([], ['U01'])] == [i for i in m.KNOWN_IDS if i != 'U01']"
            .to_string(),
        "try:".to_string(),
        "    m.select_mutants(['U01'], ['U01'])".to_string(),
        "except m.SelectionError:".to_string(),
        "    pass".to_string(),
        "else:".to_string(),
        "    raise AssertionError('empty selection accepted')".to_string(),
        "M = m.meets_expectation".to_string(),
        "assert M('kill', 'KILLED') and M('kill', 'KILLED-ELSEWHERE')".to_string(),
        "assert not M('kill', 'SURVIVED') and not M('kill', 'SETUP-FAIL') and not M('kill', 'NOT-RUN')"
            .to_string(),
        "assert M('survive-nopriv', 'SURVIVED')".to_string(),
        "assert not M('survive-nopriv', 'KILLED') and not M('survive-nopriv', 'KILLED-ELSEWHERE') and not M('survive-nopriv', 'SETUP-FAIL') and not M('survive-nopriv', 'NOT-RUN')"
            .to_string(),
        "C = m.classify_run".to_string(),
        "assert C(0, []) == 'PASS' and C(0, ['x']) == 'PASS'".to_string(),
        "assert C(101, ['t ... FAILED']) == 'TEST-FAILED'".to_string(),
        "assert C(101, []) == 'NO-VERDICT'".to_string(),
        "assert C(1, []) == 'NO-VERDICT' and C(2, ['t ... FAILED']) == 'NO-VERDICT' and C(None, []) == 'NO-VERDICT'"
            .to_string(),
        "P = m.parse_cli".to_string(),
        "assert P(['r.txt', '--only=U01']) == ('r.txt', ['U01'], [], False)".to_string(),
        "assert P(['r.txt', '--only=A', '--only=B']) == ('r.txt', ['A', 'B'], [], False)"
            .to_string(),
        "assert P(['--append']) == (None, [], [], True)".to_string(),
        "for bad in [['--onyl=U01'], ['a', 'b'], ['--only'], ['--only=U01', '--bogus'], ['--only', 'U01'], ['r.txt', '--skip', 'U01']]:"
            .to_string(),
        "    try:".to_string(),
        "        P(bad)".to_string(),
        "    except m.SelectionError:".to_string(),
        "        pass".to_string(),
        "    else:".to_string(),
        "        raise AssertionError(f'bad argv accepted: {bad}')".to_string(),
        "assert m.run_with_timeout(['true'], '.', 10)[0:2] == ('ok', 0)".to_string(),
        "assert m.run_with_timeout(['sleep', '30'], '.', 1)[0] == 'timeout'".to_string(),
        "import tempfile, os".to_string(),
        "fd, rp = tempfile.mkstemp(prefix='sweep-resolve-')".to_string(),
        "os.close(fd)".to_string(),
        "assert m.resolve_results_path(rp, False) == rp".to_string(),
        "open(rp, 'w').write('stale\\n')".to_string(),
        "try:".to_string(),
        "    m.resolve_results_path(rp, False)".to_string(),
        "except m.SelectionError:".to_string(),
        "    pass".to_string(),
        "else:".to_string(),
        "    raise AssertionError('stale file accepted without --append')".to_string(),
        "assert m.resolve_results_path(rp, True) == rp".to_string(),
        "os.remove(rp)".to_string(),
        "fd, lp = tempfile.mkstemp(prefix='sweep-prior-'); os.close(fd)".to_string(),
        "open(lp, 'w').write('U01 expect=kill verdict=KILLED note=n :: d\\nC01 expect=survive-nopriv verdict=SURVIVED note=n :: d\\n')"
            .to_string(),
        "assert m.load_prior_rows(lp) == [('U01', 'kill', 'KILLED', 'd', 'n'), ('C01', 'survive-nopriv', 'SURVIVED', 'd', 'n')]"
            .to_string(),
        "for bad_content in ['garbage\\n', '# 1/1 as expected\\n', 'U01 expect=kill verdict=BOGUS note=n :: d\\n', 'U99 expect=kill verdict=KILLED note=n :: d\\n', 'U01 expect=maybe verdict=KILLED note=n :: d\\n', '\\n']:"
            .to_string(),
        "    open(lp, 'w').write(bad_content)".to_string(),
        "    try:".to_string(),
        "        m.load_prior_rows(lp)".to_string(),
        "    except m.SelectionError:".to_string(),
        "        pass".to_string(),
        "    else:".to_string(),
        "        raise AssertionError(f'bad prior accepted: {bad_content!r}')".to_string(),
        "os.remove(lp)".to_string(),
        "fd, ap = tempfile.mkstemp(prefix='sweep-apply-'); os.close(fd)".to_string(),
        "open(ap, 'wb').write(b'original')".to_string(),
        "reg = []".to_string(),
        "m.apply_mutant(ap, b'original', b'mutated', reg)".to_string(),
        "assert open(ap, 'rb').read() == b'mutated' and reg == [(ap, b'original')]".to_string(),
        "open(ap, 'wb').write(b'original')".to_string(),
        "real_replace = m.os.replace".to_string(),
        "m.os.replace = lambda *a: (_ for _ in ()).throw(OSError('injected'))".to_string(),
        "try:".to_string(),
        "    m.apply_mutant(ap, b'original', b'mutated', [])".to_string(),
        "except OSError:".to_string(),
        "    pass".to_string(),
        "else:".to_string(),
        "    raise AssertionError('replace failure swallowed')".to_string(),
        "finally:".to_string(),
        "    m.os.replace = real_replace".to_string(),
        "assert open(ap, 'rb').read() == b'original'".to_string(),
        "leftovers = [p for p in m.os.listdir(m.os.path.dirname(ap)) if p.startswith(m.os.path.basename(ap) + '.mutant-')]"
            .to_string(),
        "assert leftovers == [], leftovers".to_string(),
        "m.restore_file(ap, b'restored')".to_string(),
        "assert open(ap, 'rb').read() == b'restored'".to_string(),
        "os.remove(ap)".to_string(),
        "print('SWEEP_SELFTEST_OK')".to_string(),
    ];
    let program = lines.join("\n");
    let output = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(&program)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the algebra probe");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success() && text.contains("SWEEP_SELFTEST_OK"),
        "selection/verdict algebra probe must pass:\n{text}"
    );
}
