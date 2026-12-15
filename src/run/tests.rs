//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;
use crate::attach::BackendSelection;
use crate::discovery::engine::tests::copy_executable_via_waited_child;
use crate::fixture_guard::DieWithParent as _;
use crate::test_support::item_pins::absent_elsewhere;
use std::ffi::OsString;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static ACTUAL_SIGNAL_TEST: Mutex<()> = Mutex::new(());

/// Class guard: whoever installs stop handlers (or dances
/// dispositions) in a test holds this. It locks
/// `ACTUAL_SIGNAL_TEST` and marks this thread; `install_stop_flag`
/// asserts the mark (all profiles), so an unguarded install fails loudly
/// instead of racing a fidelity test's dispositions. Shared
/// crate-wide for tests: external cells that drive owned runs,
/// and re-exec children that cannot inherit the mark, hold it in
/// their own process.
pub(crate) struct ActualSignalTestGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl ActualSignalTestGuard {
    pub(crate) fn hold() -> Self {
        let lock = ACTUAL_SIGNAL_TEST.lock().unwrap();
        super::SIGNAL_TEST_HOLDING.with(|held| held.set(true));
        Self { _lock: lock }
    }
}

impl Drop for ActualSignalTestGuard {
    fn drop(&mut self) {
        super::SIGNAL_TEST_HOLDING.with(|held| held.set(false));
    }
}

/// Installing without the guard panics (the class guard
/// fires before any registration, so no handler is installed).
#[test]
fn installing_without_the_guard_panics() {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = super::install_stop_flag();
    }));
    assert!(result.is_err(), "unguarded install must panic");
}

/// Static call-graph guard for the stop-install class: every
/// in-process caller of the installer — directly, through the
/// public `run_owned`/`capture` entry points, or through a
/// helper that reaches them — must textually hold
/// `ActualSignalTestGuard` between its `fn` line and the call.
/// The runtime assertion stays the backstop; this names a miss
/// with a file:line even when the cell is never curated or run.
/// Integration targets, examples and doctests link the normal
/// library where the assertion is compiled out, so only `src/`
/// is scanned. A bare `capture(` counts only in `run.rs`, and
/// a qualified one only for roots resolving to the installer
/// (other modules define their own helpers or methods of that
/// name). Limitations, kept explicit: block comments are not
/// stripped (no installer call sits in one), and `fn` detection
/// covers plain and simply-qualified definitions.
#[test]
fn installer_callers_hold_the_guard() {
    // (file suffix, fn): callers that reach the installer
    // without holding, each with its reason. Production fns run
    // without the assertion in real builds; in test builds the
    // calling test's hold covers them. Helpers run only under
    // holding callers. Every entry must be hit below (no rot).
    let production: &[(&str, &str)] = &[
        ("src/run/launch_run.rs", "run_owned"),
        ("src/run/launch_run.rs", "capture_with_host"),
        ("src/run/launch_run.rs", "capture"),
        ("src/main.rs", "run"),
    ];
    let helpers: &[(&str, &str)] = &[
        // Pause cells hold; the helpers only forward to run_owned.
        ("src/discovery/pause.rs", "wrapper_profile_inner"),
        ("src/discovery/pause.rs", "wrapper_profile"),
        ("src/discovery/pause.rs", "wrapper_profile_prearmed"),
        // Fork children inherit the holding thread's mark.
        ("src/run/tests.rs", "isolated_fidelity_observer"),
        // Expects the panic; the assertion is the behavior.
        ("src/run/tests.rs", "installing_without_the_guard_panics"),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sources: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    let mut dirs = vec![root];
    while let Some(dir) = dirs.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .expect("src walk")
            .map(|entry| entry.expect("src entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                let text = std::fs::read_to_string(&path).expect("src read");
                let rel = path
                    .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                    .expect("src prefix")
                    .to_string_lossy()
                    .replace('\\', "/");
                let lines: Vec<String> = text.lines().map(str::to_string).collect();
                let code = strip_lines(&lines);
                sources.push((rel, lines, code));
            }
        }
    }
    assert!(!sources.is_empty(), "the src walk found files");
    // Covered fns: (file index, fn name, fn start line, first
    // covered call line). Seed: fns containing an installer
    // call; then callers of allowlisted helpers (bounded
    // fixpoint, depth 4).
    let mut covered: Vec<(usize, String, usize, usize)> = Vec::new();
    let mut seen: std::collections::BTreeSet<(usize, String)> = std::collections::BTreeSet::new();
    let mut seed_names: Vec<String> = Vec::new();
    for (file, (_, _, code_lines)) in sources.iter().enumerate() {
        let bare_capture =
            sources[file].0 == "src/run.rs" || sources[file].0 == "src/run/launch_run.rs";
        for (number, code) in code_lines.iter().enumerate() {
            if is_fn_def(code) {
                continue;
            }
            // Joined with the next line so a call split across
            // lines still reads as one; attributed to this line.
            // A definition next door never joins (its own name
            // must not leak into this line's match).
            let joined;
            let scan: &str = match code_lines.get(number + 1) {
                Some(next) if !is_fn_def(next) => {
                    joined = format!("{code} {next}");
                    &joined
                }
                _ => code,
            };
            if !is_installer_call(scan, &sources[file].0, bare_capture) {
                continue;
            }
            let Some((name, start)) = enclosing_fn(code_lines, number) else {
                panic!("{file} installer call outside a fn: {code}");
            };
            if seen.insert((file, name.clone())) {
                covered.push((file, name, start, number));
            }
        }
    }
    for name in helpers.iter().map(|(_, name)| name.to_string()) {
        seed_names.push(name);
    }
    for _ in 0..4 {
        let mut grown = false;
        let helpers_now: Vec<String> = covered
            .iter()
            .filter(|(file, name, _, _)| {
                helpers.contains(&(sources[*file].0.as_str(), name.as_str()))
            })
            .map(|(_, name, _, _)| name.clone())
            .chain(seed_names.iter().cloned())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        seed_names.clear();
        for helper in &helpers_now {
            for (file, (_, _, code_lines)) in sources.iter().enumerate() {
                for (number, code) in code_lines.iter().enumerate() {
                    if is_fn_def(code) {
                        continue;
                    }
                    let joined;
                    let scan: &str = match code_lines.get(number + 1) {
                        Some(next) if !is_fn_def(next) => {
                            joined = format!("{code} {next}");
                            &joined
                        }
                        _ => code,
                    };
                    if !is_name_call(scan, helper) {
                        continue;
                    }
                    let Some((name, start)) = enclosing_fn(code_lines, number) else {
                        continue;
                    };
                    if name == *helper || !seen.insert((file, name.clone())) {
                        continue;
                    }
                    covered.push((file, name, start, number));
                    grown = true;
                }
            }
        }
        if !grown {
            break;
        }
    }
    let mut misses = Vec::new();
    let mut hit_production = vec![false; production.len()];
    let mut hit_helpers = vec![false; helpers.len()];
    for (file, name, start, call) in covered.iter() {
        let path = sources[*file].0.as_str();
        if let Some(slot) = production
            .iter()
            .position(|(file, want)| *file == path && *want == name)
        {
            hit_production[slot] = true;
            continue;
        }
        if let Some(slot) = helpers
            .iter()
            .position(|(file, want)| *file == path && *want == name)
        {
            hit_helpers[slot] = true;
        }
        let holds = sources[*file].2[*start..=*call]
            .iter()
            .any(|line| line.contains("ActualSignalTestGuard::hold()"));
        if !holds
            && !helpers
                .iter()
                .any(|(file, want)| *file == path && *want == name)
        {
            misses.push(format!(
                "{}:{} fn {} calls the installer without the guard",
                path,
                *call + 1,
                name
            ));
        }
    }
    // Holders that never reach the installer are fine (exclusion
    // holds); allowlist entries that nothing hits are rot.
    for (slot, entry) in production.iter().enumerate() {
        assert!(hit_production[slot], "stale production entry: {entry:?}");
    }
    for (slot, entry) in helpers.iter().enumerate() {
        assert!(hit_helpers[slot], "stale helper entry: {entry:?}");
    }
    assert!(
        misses.is_empty(),
        "unguarded installer callers:\n{}",
        misses.join("\n")
    );
}

/// Lexer mode carried across lines: plain and raw strings
/// span line breaks, and their contents must not read as code.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StripMode {
    Code,
    Str,
    RawStr(usize),
}

/// Strip line comments and string, raw-string and char literal
/// contents, so needles in text do not read as calls. State
/// carries across lines for multi-line literals.
fn strip_lines(lines: &[String]) -> Vec<String> {
    let mut mode = StripMode::Code;
    let mut escaped = false;
    lines
        .iter()
        .map(|line| {
            let chars: Vec<char> = line.chars().collect();
            let mut out = String::new();
            let mut index = 0;
            while index < chars.len() {
                let char = chars[index];
                match mode {
                    StripMode::Str => {
                        if escaped {
                            escaped = false;
                        } else if char == '\\' {
                            escaped = true;
                        } else if char == '"' {
                            mode = StripMode::Code;
                        }
                        index += 1;
                    }
                    StripMode::RawStr(hashes) => {
                        if char == '"' {
                            let mut found = 0;
                            while index + 1 + found < chars.len() && chars[index + 1 + found] == '#'
                            {
                                found += 1;
                            }
                            if found == hashes {
                                mode = StripMode::Code;
                                index += 1 + found;
                                continue;
                            }
                        }
                        index += 1;
                    }
                    StripMode::Code => {
                        if char == '/' && index + 1 < chars.len() && chars[index + 1] == '/' {
                            break;
                        }
                        if char == '"' {
                            mode = StripMode::Str;
                            index += 1;
                            continue;
                        }
                        if char == 'r' {
                            let mut end = index + 1;
                            while end < chars.len() && chars[end] == '#' {
                                end += 1;
                            }
                            if end < chars.len() && chars[end] == '"' {
                                mode = StripMode::RawStr(end - index - 1);
                                index = end + 1;
                                continue;
                            }
                        }
                        if char == '\'' {
                            // A char literal ('x', an escape, or
                            // '\'') is skipped whole; otherwise
                            // this is a lifetime.
                            let literal = index + 1 < chars.len()
                                && chars[index + 1] == '\\'
                                && index + 3 < chars.len()
                                && chars[index + 3] == '\'';
                            let plain = index + 2 < chars.len() && chars[index + 2] == '\'';
                            if literal {
                                index += 4;
                                continue;
                            }
                            if plain {
                                index += 3;
                                continue;
                            }
                        }
                        out.push(char);
                        index += 1;
                    }
                }
            }
            out
        })
        .collect()
}

/// True for a call to the installer or one of the public entry
/// points that reaches it. Definitions, methods (`.name(`) and
/// associated functions (`Type::name(`) never match. A bare
/// `capture(` counts only when `bare_capture` holds (see the
/// test doc); a qualified `capture` counts only for the roots
/// that resolve to the installer.
fn is_installer_call(code: &str, file: &str, bare_capture: bool) -> bool {
    is_entry_call(code, "install_stop_flag", file, true)
        || is_entry_call(code, "run_owned", file, true)
        || is_entry_call(code, "capture_with_host", file, true)
        || is_entry_call(code, "capture", file, bare_capture)
}

/// True when `code` calls the free function or re-export `name`.
/// An unqualified call counts only when `bare` holds; a
/// path-qualified call counts for any lowercase root, except
/// `capture`, whose root must resolve to the installer
/// (`crate`/`run`, or `super` inside the `run` module tree).
fn is_entry_call(code: &str, name: &str, file: &str, bare: bool) -> bool {
    for (index, _) in code.match_indices(name) {
        let after = &code[index + name.len()..];
        let paren = after.trim_start().strip_prefix('(').is_some();
        if !paren {
            continue;
        }
        let before: Vec<char> = code[..index].chars().collect();
        let Some(prev) = before.last() else {
            return bare;
        };
        let prev = *prev;
        if prev == '.' || prev.is_alphanumeric() || prev == '_' {
            continue;
        }
        if prev == ':' {
            // A `path::name` call: allowed only for lowercase
            // path roots (`crate::`, `run::`, ...); an uppercase
            // root is an associated function, not the entry.
            let mut root_end = before.len() - 1;
            while root_end > 0 && before[root_end - 1] == ':' {
                root_end -= 1;
            }
            let mut root_start = root_end;
            while root_start > 0
                && (before[root_start - 1].is_alphanumeric() || before[root_start - 1] == '_')
            {
                root_start -= 1;
            }
            let root: String = before[root_start..root_end].iter().collect();
            if root.chars().next().is_some_and(|char| char.is_uppercase()) {
                continue;
            }
            if name == "capture" && !capture_root_ok(&root, file) {
                continue;
            }
            return true;
        }
        return bare;
    }
    false
}

/// True when `code` calls the helper `name` (same non-method,
/// non-associated rule as entry points).
fn is_name_call(code: &str, name: &str) -> bool {
    is_entry_call(code, name, "", true)
}

/// True when a `root::capture` path resolves to the installer:
/// the crate or `run` roots anywhere, or `super` inside the
/// `run` module tree (whose parent is `run` itself).
fn capture_root_ok(root: &str, file: &str) -> bool {
    root == "crate"
        || root == "run"
        || (root == "super" && (file == "src/run.rs" || file.starts_with("src/run/")))
}

/// True for a `fn` definition line (plain or simply qualified).
fn is_fn_def(code: &str) -> bool {
    fn_name(code).is_some()
}

/// The defined name on a `fn` definition line, if any.
fn fn_name(code: &str) -> Option<String> {
    crate::test_support::fn_prefix::fn_def_name(code)
}

/// The nearest enclosing `fn` at or above `line`, with its name
/// and start line. Takes stripped code lines.
fn enclosing_fn(code: &[String], line: usize) -> Option<(String, usize)> {
    for (index, above) in code[..=line].iter().enumerate().rev() {
        if let Some(name) = fn_name(above) {
            return Some((name, index));
        }
    }
    None
}

/// CLI text: an all-clear newcomer-queue line stays off default
/// stderr (statistics print under `-v` or
/// `P11SCOPE_CAPTURE_DIAGNOSTICS=1`, per the documented stderr
/// contract); the stop-race oracle runs with that variable set.
/// A newcomer line reporting drops is a real warning and stays.
#[test]
fn timing_summaries_gate_all_clear_newcomer_by_default() {
    let summaries = vec![
            "p11scope: timing: stages: scan 6ms".to_string(),
            "p11scope: timing: newcomer queue: admitted 1 (max/mean age 2ms/1ms), pending 0 (oldest -), dropped 0 (max age -)".to_string(),
        ];
    assert_eq!(
        timing_summaries_to_emit(&summaries, false, 0, false),
        Vec::<&String>::new(),
    );
}

/// CLI text: a newcomer-queue line reporting drops is a real
/// warning, so it stays on default stderr; diagnostics emit every
/// timing line.
#[test]
fn timing_summaries_keep_newcomer_drops_and_diagnostics() {
    let summaries = vec![
            "p11scope: timing: stages: scan 6ms".to_string(),
            "p11scope: timing: newcomer queue: admitted 1 (max/mean age 2ms/1ms), pending 0 (oldest -), dropped 2 (max age -)".to_string(),
        ];
    assert_eq!(
        timing_summaries_to_emit(&summaries, false, 2, false),
        vec![&summaries[1]],
    );
    assert_eq!(
        timing_summaries_to_emit(&summaries, true, 0, false),
        vec![&summaries[0], &summaries[1]],
    );
}

// Newcomer stall (RED): a queue line for a stalled queue (pending
// past the stall bound, nothing dropped) is a real warning and
// stays on default stderr; a pending-but-young queue keeps the
// all-clear gate.
#[test]
fn timing_summaries_keep_stalled_newcomer_queue_at_default() {
    let summaries = vec![
            "p11scope: timing: stages: scan 6ms".to_string(),
            "p11scope: timing: newcomer queue: admitted 1 (max/mean age 2ms/1ms), pending 66 (oldest 6916817ms), dropped 0 (max age -)".to_string(),
        ];
    assert_eq!(
        timing_summaries_to_emit(&summaries, false, 0, true),
        vec![&summaries[1]],
    );
    assert_eq!(
        timing_summaries_to_emit(&summaries, false, 0, false),
        Vec::<&String>::new(),
    );
}

/// CLI text: the newcomer-queue line names unknown drops beside
/// known ones, so a line the gate keeps for unknown drops alone
/// never reads "dropped 0". With no unknown drops the shape is
/// unchanged; the oracle's `pending N (oldest …)` substring stays
/// on the line either way.
#[test]
fn timing_summary_lines_show_unknown_drops() {
    let line_for = |dropped: u64, dropped_unknown: u64| {
        let scheduling = render::SchedulingEvidence {
            newcomer_queue: render::NewcomerQueueEvidence {
                admitted: 1,
                max_admitted_age_ms: Some(2),
                mean_admitted_age_ms: Some(1),
                pending: 0,
                oldest_pending_age_ms: None,
                dropped,
                dropped_unknown,
                max_dropped_age_ms: None,
                ..Default::default()
            },
            ..Default::default()
        };
        timing_summary_lines(&scheduling)
            .into_iter()
            .find(|line| line.contains("timing: newcomer queue:"))
            .expect("newcomer line")
    };
    let unknown_only = line_for(0, 3);
    assert!(
        unknown_only.contains("(+3 unknown)"),
        "unknown drops print beside known ones: {unknown_only}"
    );
    assert!(
        unknown_only.contains("pending 0 (oldest n/a)"),
        "the oracle substring stays: {unknown_only}"
    );
    let both = line_for(2, 1);
    assert!(
        both.contains("dropped 2 (+1 unknown)"),
        "known and unknown drops print together: {both}"
    );
    let known_only = line_for(2, 0);
    assert!(
        !known_only.contains("unknown"),
        "no unknown suffix without unknown drops: {known_only}"
    );
}

/// F7: `run --quiet` frames are header, totals and coverage only —
/// no function table, no Evidence, no `-v` hint. Mirrors
/// `render::tests::quiet_live_frame_keeps_header_totals_coverage_only`
/// from run's perspective (run renders through the shared live
/// frame); a quiet-shape regression in the shared renderer would
/// break run's quiet output here as well as there.
#[test]
fn run_quiet_frame_keeps_header_totals_coverage_only() {
    use crate::attach::CapturePolicy;
    use crate::render::tests::evidence;
    use p11scope_ebpf_common::{CounterMode, LATENCY_BUCKETS};
    use std::collections::BTreeMap;
    use std::time::Duration;
    let report = crate::metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec!["C_Sign".into()],
        aliased: false,
        semantic_authorized: true,
        module: None,
        module_ambiguous: false,
        module_unresolved: false,
        mode: CounterMode::Latency,
        calls: 10,
        errors: 0,
        in_flight: 0,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; LATENCY_BUCKETS],
        rv_counts: Default::default(),
    };
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.verdict();
    let out = crate::render::live_scoped_with_verbosity(
        &[report],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Quiet,
    );
    assert!(out.contains("p11scope - PID scope"), "{out}");
    assert!(out.contains("10 completed calls;"), "{out}");
    assert!(out.contains("coverage: partial"), "{out}");
    assert!(!out.contains("FUNCTION"), "{out}");
    assert!(!out.contains("Evidence:"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// The timing summary wraps to short prefixed stderr lines: every line
/// stays greppable under `p11scope: timing:`, every token of the old
/// single line survives, and the oracle's `pending N (oldest X)`
/// substring stays on one physical line.
#[test]
fn timing_summary_wraps_to_short_prefixed_lines() {
    let rss = |kb: u64| render::ResourceSampleEvidence {
        rss_kb: Some(kb),
        ..Default::default()
    };
    let scheduling = render::SchedulingEvidence {
        stage_ms: render::StageMs {
            scan: 6,
            pin: 1,
            bind: 0,
            plan: 0,
            merge: 0,
            projection: 0,
            attach: 7,
            drain: 1,
            cleanup: 0,
        },
        stage_unknown_clock: 0,
        longest_op: render::LongestOpEvidence {
            stage: Some("attach"),
            op: Some("attach_dynamic_loader"),
            duration_ms: Some(7),
        },
        inter_drain_gap: render::InterDrainGapEvidence {
            samples: 6693,
            p50_ms: Some(2),
            p99_ms: Some(2),
            max_ms: Some(2),
        },
        newcomer_queue: render::NewcomerQueueEvidence {
            admitted: 0,
            max_admitted_age_ms: None,
            mean_admitted_age_ms: None,
            pending: 3,
            oldest_pending_age_ms: Some(12),
            dropped: 0,
            max_dropped_age_ms: None,
            ..Default::default()
        },
        tail_publishes: 0,
        tail_skips: 14,
        resource: render::ResourceEvidence {
            start: rss(32524),
            readiness: rss(65684),
            end: rss(74068),
            max_rss_kb: Some(74068),
            ..Default::default()
        },
        ..Default::default()
    };
    let lines = timing_summary_lines(&scheduling);
    assert!(lines.len() >= 3, "one long line became several: {lines:?}");
    for line in &lines {
        assert!(
            line.starts_with("p11scope: timing: "),
            "every line stays prefixed: {line:?}"
        );
        assert!(
            line.len() <= 160,
            "every line stays short enough to read: {line:?}"
        );
    }
    assert!(
        lines
            .iter()
            .any(|line| line.contains("pending 3 (oldest 12ms)")),
        "the oracle substring stays on one physical line: {lines:?}"
    );
    let joined = lines.join("\n");
    for token in [
        "scan=6ms",
        "cleanup=0ms",
        "unknown-clock spans: 0",
        "longest op: attach/attach_dynamic_loader@7ms",
        "2ms/2ms/2ms (6693 samples)",
        "tails: 0 published, 14 skipped",
        "rss start/readiness/end/max: 32524/65684/74068/74068 kB",
    ] {
        assert!(joined.contains(token), "token survives the wrap: {token}");
    }
}

fn spawn(program: &str, args: &[&str]) -> OwnedChild {
    OwnedChild::spawn(
        OsString::from(program),
        args.iter().map(OsString::from).collect(),
    )
    .unwrap()
}

fn wait_for_session_leader(child: &OwnedChild) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while unsafe { libc::getsid(child.pid() as libc::pid_t) } != child.pid() as libc::pid_t {
        assert!(
            Instant::now() < deadline,
            "child never entered its private session"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn wait_until(predicate: impl FnMut() -> bool, message: &str) {
    wait_until_with_timeout(predicate, Duration::from_secs(2), message);
}

fn wait_until_with_timeout(mut predicate: impl FnMut() -> bool, timeout: Duration, message: &str) {
    let deadline = Instant::now() + timeout;
    while !predicate() {
        assert!(Instant::now() < deadline, "{message}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn duplicate_fd(fd: BorrowedFd<'_>) -> OwnedFd {
    // SAFETY: F_DUPFD_CLOEXEC duplicates the retained live descriptor and
    // returns a separately owned descriptor on success.
    let duplicate = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    assert!(
        duplicate >= 0,
        "duplicating the original pidfd: {}",
        io::Error::last_os_error()
    );
    // SAFETY: successful F_DUPFD_CLOEXEC returned a new owned descriptor.
    unsafe { OwnedFd::from_raw_fd(duplicate) }
}

fn original_child_is_stopped(pidfd: BorrowedFd<'_>) -> bool {
    // SAFETY: zeroed siginfo_t is the documented waitid output buffer.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: P_PIDFD consumes only the borrowed descriptor value and
    // WNOWAIT observes without consuming the eventual exit status.
    let waited = unsafe {
        libc::waitid(
            libc::P_PIDFD,
            pidfd.as_raw_fd() as libc::id_t,
            &mut info,
            libc::WSTOPPED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    assert_eq!(
        waited,
        0,
        "observing stopped original child: {}",
        io::Error::last_os_error()
    );
    // SAFETY: waitid initialized the CLD_STOPPED siginfo union fields.
    unsafe {
        info.si_pid() != 0 && info.si_code == libc::CLD_STOPPED && info.si_status() == libc::SIGSTOP
    }
}

fn release_for_cancellation_regression(
    child: &mut OwnedChild,
    deadline: Instant,
    signals: &SignalState,
    pending: impl FnMut(),
) -> String {
    match child.release_until_with_pending(deadline, || signals.first_signal(), pending) {
        Ok(()) => "exec".into(),
        Err(ExecHandoffError::Exec(error)) => format!("exec-error({})", error.errno),
        Err(ExecHandoffError::Cancelled(signal)) => format!("cancelled({signal})"),
        Err(ExecHandoffError::Deadline) => "deadline".into(),
        Err(ExecHandoffError::Io { phase, source }) => format!("io({phase}: {source})"),
    }
}

fn rescue_original_pidfd(fd: i32, rescued: &std::sync::atomic::AtomicBool) -> io::Result<()> {
    rescued.store(true, Ordering::SeqCst);
    // SAFETY: the caller supplies the retained original pidfd; the syscall
    // borrows it only for this exact-child signal operation.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if sent == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[test]
fn stopped_preexec_release_observes_actual_sigterm_before_rescue() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let signals = install_stop_flag().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("ran");
    let mut child = spawn("/usr/bin/touch", &[marker.to_str().unwrap()]);
    wait_for_session_leader(&child);
    let rescue_pidfd = duplicate_fd(child.pin().pidfd().unwrap());
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(rescue_pidfd.as_fd()),
        "the original child never entered the stopped pre-exec state",
    );
    assert!(!marker.exists());

    let release_returned = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rescued = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cleanup_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release_returned_for_rescue = Arc::clone(&release_returned);
    let rescued_for_thread = Arc::clone(&rescued);
    let cleanup_done_for_rescue = Arc::clone(&cleanup_done);
    let rescue = std::thread::spawn(move || -> io::Result<()> {
        let release_deadline = Instant::now() + Duration::from_millis(150);
        while !release_returned_for_rescue.load(Ordering::SeqCst)
            && Instant::now() < release_deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        if !release_returned_for_rescue.load(Ordering::SeqCst) {
            rescue_original_pidfd(rescue_pidfd.as_raw_fd(), &rescued_for_thread)?;
        }
        let cleanup_deadline = Instant::now() + Duration::from_secs(2);
        while !cleanup_done_for_rescue.load(Ordering::SeqCst) && Instant::now() < cleanup_deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        if !cleanup_done_for_rescue.load(Ordering::SeqCst) {
            rescue_original_pidfd(rescue_pidfd.as_raw_fd(), &rescued_for_thread)?;
        }
        Ok(())
    });

    let (released_tx, released_rx) = std::sync::mpsc::sync_channel(1);
    let (pending_tx, pending_rx) = std::sync::mpsc::sync_channel(1);
    let signals_for_release = Arc::clone(&signals);
    let release_returned_for_thread = Arc::clone(&release_returned);
    let release = std::thread::spawn(move || {
        let result = release_for_cancellation_regression(
            &mut child,
            Instant::now() + Duration::from_secs(1),
            &signals_for_release,
            || {
                let _ = pending_tx.try_send(());
            },
        );
        release_returned_for_thread.store(true, Ordering::SeqCst);
        released_tx.send((result, child)).unwrap();
    });
    pending_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("release never reached the actual exec-reader pending boundary");
    // SAFETY: SIGTERM is handled by the installed atomic-only handler.
    assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
    let (result, mut child) = released_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("release did not return even after retained-pidfd rescue");
    assert_eq!(signals.first_signal(), Some(libc::SIGTERM));
    let exit = settle_after_signal_with_grace(&mut child, &signals, Duration::from_millis(20))
        .expect("settling the exact original child after release cancellation");
    cleanup_done.store(true, Ordering::SeqCst);
    release.join().unwrap();
    rescue.join().unwrap().unwrap();

    assert!(
        !rescued.load(Ordering::SeqCst),
        "old release loop required retained-original-pidfd rescue; result after rescue was {result}"
    );
    assert_eq!(result, "cancelled(15)");
    assert_eq!(exit, ChildOutcome::Exited(128 + libc::SIGKILL));
    assert!(child.is_reaped());
    assert!(!marker.exists());
}

#[test]
fn rescue_accounting_precedes_and_retains_signal_failure() {
    let rescued = std::sync::atomic::AtomicBool::new(false);
    let error = rescue_original_pidfd(-1, &rescued).unwrap_err();
    assert!(rescued.load(Ordering::SeqCst));
    assert_eq!(error.raw_os_error(), Some(libc::EBADF));
}

#[test]
fn pending_cancellation_never_releases_the_owned_command() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("ran");
    let mut child = spawn("/usr/bin/touch", &[marker.to_str().unwrap()]);
    let signals = SignalState::new();
    signals.observe(libc::SIGINT);

    assert!(matches!(
        child.release_until(Instant::now() + Duration::from_secs(1), || signals
            .first_signal()),
        Err(ExecHandoffError::Cancelled(libc::SIGINT))
    ));
    let exit = child
        .terminate_with_grace(Duration::from_millis(20))
        .unwrap();

    assert!([127, 128 + libc::SIGTERM, 128 + libc::SIGKILL].contains(&exit));
    assert!(child.is_reaped());
    assert!(!child.released);
    assert!(!marker.exists());
    assert!(child.hand_off_running().is_err());
}

#[test]
fn stopped_preexec_handoff_deadline_is_independent_and_settles_exact_child() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("ran");
    let mut child = spawn("/usr/bin/touch", &[marker.to_str().unwrap()]);
    wait_for_session_leader(&child);
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the original child never stopped behind the barrier",
    );
    let started = Instant::now();
    assert!(matches!(
        child.release_until(started + Duration::from_millis(40), || None),
        Err(ExecHandoffError::Deadline)
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(!child.released);
    assert!(child.hand_off_running().is_err());

    assert_eq!(
        child
            .terminate_with_grace(Duration::from_millis(20))
            .unwrap(),
        128 + libc::SIGKILL
    );
    assert!(child.is_reaped());
    assert!(!marker.exists());
}

/// F-T4-1: a handoff that fails after the release byte was written kills
/// the pre-exec child on the spot. Nothing between that failure and
/// settlement can let it take the byte and run the abandoned command:
/// here an outside SIGCONT stands in for anything that resumes it while
/// the coordinator cleans up. Covers a deadline and a cancellation that
/// is observed only after the write.
#[test]
fn a_failed_handoff_kills_the_pre_exec_child_before_anything_can_resume_it() {
    for cancel in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("ran");
        let mut child = spawn("/usr/bin/touch", &[marker.to_str().unwrap()]);
        wait_for_session_leader(&child);
        let outside = duplicate_fd(child.pin().pidfd().unwrap());
        child.pin().send_signal(libc::SIGSTOP).unwrap();
        wait_until(
            || original_child_is_stopped(outside.as_fd()),
            "the pre-exec child never stopped behind its barrier",
        );

        let written = std::cell::Cell::new(false);
        // Both arms share the long deadline. The cancel=false arm
        // forces its Deadline the way the cancel=true arm forces its
        // cancellation: the pending hook runs only after the release
        // byte was written, so waiting it past the deadline reaches
        // the Deadline path deterministically instead of racing a
        // 40 ms stall through the checks before the write.
        let deadline = Instant::now() + Duration::from_millis(5_000);
        let result = child.release_until_with_pending(
            deadline,
            || (cancel && written.get()).then_some(libc::SIGTERM),
            || {
                written.set(true);
                if !cancel {
                    while Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            },
        );
        assert!(
            written.get(),
            "cancel={cancel}: the release byte was never written"
        );
        if cancel {
            assert!(
                matches!(result, Err(ExecHandoffError::Cancelled(libc::SIGTERM))),
                "{result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(ExecHandoffError::Deadline)),
                "{result:?}"
            );
        }
        assert!(!child.released);

        // Something resumes the child before settlement runs. Best effort:
        // a child the handoff already killed may be gone.
        // SAFETY: the duplicated original pidfd is live for this call.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                outside.as_raw_fd(),
                libc::SIGCONT,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        assert!(
            child
                .pin()
                .wait_ready(Some(Duration::from_secs(5)))
                .unwrap(),
            "cancel={cancel}: the abandoned child neither died nor exited"
        );
        assert_eq!(
            child
                .terminate_with_grace(Duration::from_millis(20))
                .unwrap(),
            128 + libc::SIGKILL,
            "cancel={cancel}: the abandoned child must die by the handoff's SIGKILL"
        );
        assert!(
            !marker.exists(),
            "cancel={cancel}: the abandoned command ran"
        );
    }
}

/// F-T4-1: graceful settlement is for a running command. A child that
/// never confirmed an exec (never released at all, and held in T from
/// outside) is killed where it stands by both settlement paths. It is
/// never resumed, and never sent a stop signal it would sit on through a
/// grace window.
#[test]
fn an_unconfirmed_child_is_killed_where_it_stands_on_either_settlement_path() {
    for signal_path in [false, true] {
        let mut child = spawn("/bin/true", &[]);
        wait_for_session_leader(&child);
        let pidfd = duplicate_fd(child.pin().pidfd().unwrap());
        child.pin().send_signal(libc::SIGSTOP).unwrap();
        wait_until(
            || original_child_is_stopped(pidfd.as_fd()),
            "the pre-exec child never stopped behind its barrier",
        );

        let started = Instant::now();
        let code = if signal_path {
            let signals = SignalState::new();
            signals.observe(libc::SIGTERM);
            match settle_after_signal_with_grace(&mut child, &signals, TERM_GRACE).unwrap() {
                ChildOutcome::Exited(code) => code,
                ChildOutcome::TimedOutRunning => panic!("signal settlement left the child"),
            }
        } else {
            child.terminate_with_grace(TERM_GRACE).unwrap()
        };
        let elapsed = started.elapsed();

        assert_eq!(
            code,
            128 + libc::SIGKILL,
            "signal_path={signal_path}: an unconfirmed child dies by SIGKILL, unresumed"
        );
        assert!(
            elapsed < TERM_GRACE,
            "signal_path={signal_path}: settlement waited {elapsed:?} on an unconfirmed child"
        );
        assert!(child.is_reaped());
    }
}

/// The SIGINT and SIGTERM bits of one `/proc/<pid>/status` signal mask.
fn stop_signal_bits(pid: &str, field: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .unwrap_or_else(|| panic!("/proc/{pid}/status has no {field}"));
    u64::from_str_radix(mask.trim(), 16).unwrap()
        & ((1 << (libc::SIGINT - 1)) | (1 << (libc::SIGTERM - 1)))
}

/// F-T4-1 hardening: the observer's stop handlers stay the observer's.
/// The fork child restores SIGINT and SIGTERM to the observer's startup
/// dispositions (the default unless ignored at startup, which stays
/// ignored) before it becomes a session leader, so a stop signal ends a
/// pre-exec child instead of being swallowed by an inherited handler.
/// exec resets caught signals anyway, so the command starts with the
/// same dispositions either way.
#[test]
fn the_pre_exec_child_does_not_inherit_the_observer_stop_handlers() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let _stop = install_stop_flag().unwrap();
    let both = (1u64 << (libc::SIGINT - 1)) | (1u64 << (libc::SIGTERM - 1));
    assert_eq!(
        stop_signal_bits("self", "SigCgt"),
        both,
        "the observer catches both stop signals"
    );
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut child = spawn(sleeper.to_str().unwrap(), &[]);
    wait_for_session_leader(&child);
    let pid = child.pid().to_string();

    assert_eq!(
        stop_signal_bits(&pid, "SigCgt"),
        0,
        "the pre-exec child still runs the observer's stop handlers"
    );
    assert_eq!(stop_signal_bits(&pid, "SigIgn"), 0);
    child.release().unwrap();
    assert_eq!(
        stop_signal_bits(&pid, "SigCgt"),
        0,
        "the command catches a stop signal"
    );
    assert_eq!(
        stop_signal_bits(&pid, "SigIgn"),
        0,
        "the command ignores a stop signal"
    );
    assert_eq!(child.terminate_and_reap().unwrap(), 128 + libc::SIGTERM);
}

#[test]
fn actual_handoff_helpers_preserve_errno_and_retry_without_renewing_deadlines() {
    let mut interrupted_reads = 0;
    let mut interrupted_bytes = [0u8; 4];
    let mut interrupted_used = 0;
    assert!(matches!(
        drain_exec_with(&mut interrupted_bytes, &mut interrupted_used, |_| {
            interrupted_reads += 1;
            if interrupted_reads > 1 {
                panic!("read EINTR retried without returning to the bounded loop");
            }
            Err(io::Error::from_raw_os_error(libc::EINTR))
        })
        .unwrap(),
        ExecDrain::Pending
    ));
    for attempt in 0..3 {
        assert!(matches!(
            drain_exec_with(&mut interrupted_bytes, &mut interrupted_used, |_| Err(
                io::Error::from_raw_os_error(libc::EINTR)
            ),)
            .unwrap(),
            ExecDrain::Pending
        ));
        let polled = poll_handoff_with(
            Instant::now() + Duration::from_secs(1),
            || (attempt == 2).then_some(libc::SIGTERM),
            |_| Ok([libc::POLLIN, 0]),
        );
        if attempt == 2 {
            assert!(matches!(
                polled,
                Err(ExecHandoffError::Cancelled(libc::SIGTERM))
            ));
        } else {
            assert_eq!(polled.unwrap(), [libc::POLLIN, 0]);
        }
    }

    let errno = libc::EACCES.to_ne_bytes();
    let mut reads = std::collections::VecDeque::from([
        Err(io::Error::from_raw_os_error(libc::EINTR)),
        Ok(errno[..2].to_vec()),
        Err(io::Error::from_raw_os_error(libc::EAGAIN)),
        Ok(errno[2..].to_vec()),
    ]);
    let mut bytes = [0u8; 4];
    let mut used = 0;
    let mut read = |buffer: &mut [u8]| match reads.pop_front().unwrap() {
        Ok(data) => {
            buffer[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        }
        Err(error) => Err(error),
    };
    assert!(matches!(
        drain_exec_with(&mut bytes, &mut used, &mut read).unwrap(),
        ExecDrain::Pending
    ));
    assert!(matches!(
        drain_exec_with(&mut bytes, &mut used, &mut read).unwrap(),
        ExecDrain::Pending
    ));
    assert!(matches!(
        drain_exec_with(&mut bytes, &mut used, &mut read).unwrap(),
        ExecDrain::Errno(libc::EACCES)
    ));

    let mut partial = [0u8; 4];
    let mut partial_used = 0;
    let mut reads = std::collections::VecDeque::from([vec![1], Vec::new()]);
    let error = drain_exec_with(&mut partial, &mut partial_used, |buffer| {
        let data = reads.pop_front().unwrap();
        buffer[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    })
    .unwrap_err();
    assert!(matches!(
        error,
        ExecHandoffError::Io {
            phase: "exec protocol",
            source
        } if source.kind() == io::ErrorKind::UnexpectedEof
    ));

    let mut writes = 0;
    write_release_with(
        Instant::now() + Duration::from_secs(1),
        || None,
        || {
            writes += 1;
            if writes < 3 {
                Err(io::Error::from_raw_os_error(libc::EINTR))
            } else {
                Ok(1)
            }
        },
    )
    .unwrap();
    assert_eq!(writes, 3);

    let mut polls = 0;
    assert_eq!(
        poll_handoff_with(
            Instant::now() + Duration::from_secs(1),
            || None,
            |_| {
                polls += 1;
                if polls < 3 {
                    Err(io::Error::from_raw_os_error(libc::EINTR))
                } else {
                    Ok([libc::POLLIN, 0])
                }
            },
        )
        .unwrap(),
        [libc::POLLIN, 0]
    );
    assert_eq!(polls, 3);

    let deadline = Instant::now() + Duration::from_millis(2);
    let error = poll_handoff_with(
        deadline,
        || None,
        |_| Err(io::Error::from_raw_os_error(libc::EINTR)),
    )
    .unwrap_err();
    assert!(matches!(error, ExecHandoffError::Deadline));
    // No wall-clock upper bound here: observing the deadline within N ms
    // tests the scheduler, not the helper. Non-renewal is proven by the
    // Deadline variant itself (a renewed deadline would never surface it).

    assert!(matches!(
        write_release_with(
            Instant::now() + Duration::from_secs(1),
            || Some(libc::SIGTERM),
            || panic!("pending cancellation wrote the barrier")
        ),
        Err(ExecHandoffError::Cancelled(libc::SIGTERM))
    ));

    let mut reaps = 0;
    assert_eq!(
        retry_reap_with(Some(Instant::now() + Duration::from_secs(1)), || {
            reaps += 1;
            if reaps < 3 {
                Err(io::Error::from_raw_os_error(libc::EINTR))
            } else {
                Ok(Some(137))
            }
        })
        .unwrap(),
        Some(137)
    );
    assert_eq!(reaps, 3);
    assert_eq!(
        retry_reap_with(Some(Instant::now() + Duration::from_secs(1)), || {
            Err(io::Error::from_raw_os_error(libc::ECHILD))
        })
        .unwrap_err()
        .raw_os_error(),
        Some(libc::ECHILD)
    );
    let reap_deadline = Instant::now() + Duration::from_millis(2);
    assert_eq!(
        retry_reap_with(Some(reap_deadline), || {
            Err(io::Error::from_raw_os_error(libc::EINTR))
        })
        .unwrap_err()
        .kind(),
        io::ErrorKind::TimedOut
    );
    // No wall-clock upper bound here either: same scheduler-bound
    // reasoning as above; non-renewal is proven by the TimedOut kind.
}

#[test]
fn exact_exit_races_reap_through_the_original_pidfd() {
    let deadline = Some(Instant::now() + Duration::from_secs(1));
    assert_eq!(
        initial_settlement_probe_with(
            Ok(None),
            Some(Err(io::Error::other("generation changed after exit"))),
            deadline,
            || Ok(Some(23)),
        )
        .unwrap(),
        Some(23)
    );
    assert_eq!(
        initial_signal_forward_with(
            Err(io::Error::other("group vanished before initial signal")),
            deadline,
            || Ok(Some(143)),
        )
        .unwrap(),
        Some(143)
    );

    let unresolved = initial_settlement_probe_with(
        Ok(None),
        Some(Err(io::Error::other("generation still unresolved"))),
        deadline,
        || Ok(None),
    )
    .unwrap_err();
    assert_eq!(unresolved.to_string(), "generation still unresolved");

    let combined = initial_signal_forward_with(
        Err(io::Error::other("initial signal still unresolved")),
        deadline,
        || Err(io::Error::from_raw_os_error(libc::ECHILD)),
    )
    .unwrap_err();
    let rendered = combined.to_string();
    assert!(
        rendered.contains("initial signal still unresolved"),
        "{rendered}"
    );
    assert!(rendered.contains("exact original-child reap"), "{rendered}");
}

#[test]
fn preflight_failure_detaches_before_settlement_and_keeps_every_error() {
    let order = std::sync::Mutex::new(Vec::new());
    let error = combine_preflight_failure_with(
        anyhow!("preflight failed"),
        || {
            order.lock().unwrap().push("detach");
            Err(anyhow!("detach failed"))
        },
        || {
            order.lock().unwrap().push("settle");
            Err(anyhow!("settlement failed"))
        },
    );

    assert_eq!(*order.lock().unwrap(), ["detach", "settle"]);
    let rendered = format!("{error:#}");
    assert!(rendered.contains("preflight failed"), "{rendered}");
    assert!(rendered.contains("detach failed"), "{rendered}");
    assert!(rendered.contains("settlement failed"), "{rendered}");
}

#[test]
fn attach_failure_diagnostics_escape_target_controls() {
    let message = format_attach_failure(3, "p11_hook at /opt/p\u{1b}[2Jevil\r.so+0x10: EPERM");
    assert_eq!(
        message,
        r"attach failed (slot 3): p11_hook at /opt/p\u{1b}[2Jevil\r.so+0x10: EPERM"
    );
    assert!(!message.contains('\u{1b}') && !message.contains('\r'));
}

#[test]
fn total_attach_refusal_summary_escapes_target_controls() {
    let message = format_total_attach_refusal(2, 2, "at /opt/p\u{1b}[2Jevil\r.so: EPERM");
    assert!(message.starts_with("p11scope: 2/2 attach attempts failed"));
    assert!(message.ends_with(r"First underlying error: at /opt/p\u{1b}[2Jevil\r.so: EPERM"));
    assert!(!message.contains('\u{1b}') && !message.contains('\r'));
}

#[test]
fn stored_attach_failures_escape_target_controls_like_the_terminal() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let failures = [(
        3u32,
        "p11_return at /opt/p\u{1b}[2Jevil\r.so+0x10: EPERM".to_string(),
    )];
    let scheduling =
        SchedulingAccumulator::default().snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
    let evidence = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &failures,
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        scheduling,
        None,
        None,
        None,
        0,
    );
    assert_eq!(
        evidence.attach_failures,
        [r"p11_return at /opt/p\u{1b}[2Jevil\r.so+0x10: EPERM".to_string()]
    );
    let stored = &evidence.attach_failures[0];
    assert!(
        !stored.contains('\u{1b}') && !stored.contains('\r'),
        "{stored:?}"
    );
    // The JSON value carries the same escaped form, not raw bytes.
    let value = render::versioned_evidence(&evidence);
    assert_eq!(value["attach_failures"][0].as_str(), Some(stored.as_str()));
}

#[test]
fn forked_child_is_a_session_leader_and_exec_waits_for_the_private_barrier() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("ran");
    let mut child = spawn(
        "/bin/sh",
        &["-c", &format!("printf ran > {}", marker.display())],
    );

    wait_for_session_leader(&child);
    std::thread::sleep(Duration::from_millis(10));
    assert!(
        !marker.exists(),
        "the command crossed the private barrier early"
    );
    assert_ne!(child.generation().get(), 0);
    child.pin().probe_signal_authority().unwrap();

    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "ran");
}

#[test]
fn owned_child_execs_with_no_new_privileges() {
    let directory = tempfile::tempdir().unwrap();
    let status = directory.path().join("status");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!("cat /proc/self/status > {}", status.display()),
        ],
    );

    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    let status = std::fs::read_to_string(status).unwrap();
    assert!(status.lines().any(|line| line == "NoNewPrivs:\t1"));
    for capability in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert!(
            status
                .lines()
                .any(|line| line == format!("{capability}:\t0000000000000000")),
            "owned child retained {capability}"
        );
    }
}

#[test]
fn owned_child_identity_is_the_invoking_user_and_never_implicit_root() {
    let nonroot = ChildIdentity::from_ids(
        [1000; 3],
        [1001; 3],
        Some(OsStr::new("not-an-id")),
        Some(OsStr::new("also-not-an-id")),
    )
    .unwrap();
    assert_eq!(
        nonroot,
        SelectedIdentity {
            uid: 1000,
            gid: 1001,
            sudo_drop: false,
        }
    );

    let sudo = ChildIdentity::from_ids(
        [0; 3],
        [0; 3],
        Some(OsStr::new("1000")),
        Some(OsStr::new("1001")),
    )
    .unwrap();
    assert_eq!(
        sudo,
        SelectedIdentity {
            uid: 1000,
            gid: 1001,
            sudo_drop: true,
        }
    );

    assert!(ChildIdentity::from_ids([0; 3], [0; 3], None, None).is_err());
    assert!(
        ChildIdentity::from_ids(
            [0; 3],
            [0; 3],
            Some(OsStr::new("+1000")),
            Some(OsStr::new("1000")),
        )
        .is_err()
    );
    assert!(
        ChildIdentity::from_ids(
            [0; 3],
            [0; 3],
            Some(OsStr::new("0")),
            Some(OsStr::new("1000")),
        )
        .is_err()
    );
    for spoofed in ["", "4294967295", " 1000", "1000 "] {
        assert!(
            ChildIdentity::from_ids(
                [0; 3],
                [0; 3],
                Some(OsStr::new(spoofed)),
                Some(OsStr::new("1000")),
            )
            .is_err(),
            "spoofed SUDO_UID {spoofed:?} must be refused"
        );
    }
    assert!(
        ChildIdentity::from_ids(
            [1000; 3],
            [0; 3],
            Some(OsStr::new("1000")),
            Some(OsStr::new("1000")),
        )
        .is_err()
    );
    assert!(
        ChildIdentity::from_ids(
            [1000, 0, 0],
            [1000; 3],
            Some(OsStr::new("1000")),
            Some(OsStr::new("1000")),
        )
        .is_err()
    );
}

#[test]
fn child_environment_passes_the_user_environment_through_unchanged() {
    // The base passthrough both paths share; the sudo-drop path then
    // replaces only the account-database variables on top of it
    // (apply_env_overrides), so the workload behaves as without p11scope.
    let environment = child_environment([
        (OsString::from("PATH"), OsString::from("/user/bin:/bin")),
        (OsString::from("HOME"), OsString::from("/home/user")),
        (OsString::from("LANG"), OsString::from("en_US.UTF-8")),
        (
            OsString::from("PKCS11_PROVIDER_MODULE"),
            OsString::from("/usr/lib64/pkcs11/libsofthsm2.so"),
        ),
        (
            OsString::from("XDG_CONFIG_HOME"),
            OsString::from("/home/user/.config"),
        ),
        (OsString::from("TERM"), OsString::from("xterm")),
        (
            OsString::from("SOFTHSM2_CONF"),
            OsString::from("/tmp/softhsm2.conf"),
        ),
    ])
    .unwrap();
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        [
            "PATH=/user/bin:/bin",
            "HOME=/home/user",
            "LANG=en_US.UTF-8",
            "PKCS11_PROVIDER_MODULE=/usr/lib64/pkcs11/libsofthsm2.so",
            "XDG_CONFIG_HOME=/home/user/.config",
            "TERM=xterm",
            "SOFTHSM2_CONF=/tmp/softhsm2.conf",
        ]
    );
}

#[test]
fn child_environment_removes_only_p11scope_controlled_variables() {
    let environment = child_environment([
        (OsString::from("HOME"), OsString::from("/home/user")),
        (OsString::from("SUDO_UID"), OsString::from("1000")),
        (OsString::from("SUDO_GID"), OsString::from("1000")),
        (OsString::from("SUDO_USER"), OsString::from("user")),
        (
            OsString::from("SUDO_COMMAND"),
            OsString::from("/usr/bin/p11scope"),
        ),
        // The whole SUDO_ prefix is controlled, not just the four
        // names above: SUDO_HOME reached a child before this strip.
        (OsString::from("SUDO_HOME"), OsString::from("/root")),
        (OsString::from("SUDO_TTY"), OsString::from("/dev/pts/0")),
        (
            OsString::from("P11SCOPE_LOADER_ENV_SANITIZED"),
            OsString::from("1"),
        ),
        (
            OsString::from("P11SCOPE_TEST_DISCOVERY_PROVIDER"),
            OsString::from("/tmp/x.so"),
        ),
        (OsString::from("NOT_P11SCOPE"), OsString::from("kept")),
        // Near-misses without the underscore stay workload input.
        (OsString::from("SUDOISH"), OsString::from("kept")),
    ])
    .unwrap();
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        ["HOME=/home/user", "NOT_P11SCOPE=kept", "SUDOISH=kept"]
    );
}

#[test]
fn child_env_removal_notice_names_variables_never_values() {
    assert_eq!(child_env_removal_notice([]), None);
    assert_eq!(
        child_env_removal_notice([
            (OsString::from("HOME"), OsString::from("/home/user")),
            (OsString::from("PATH"), OsString::from("/bin")),
        ]),
        None
    );
    let notice = child_env_removal_notice([
        (OsString::from("SUDO_UID"), OsString::from("1000")),
        (OsString::from("HOME"), OsString::from("/home/user")),
        (
            OsString::from("P11SCOPE_LOADER_ENV_SANITIZED"),
            OsString::from("s3cret-value"),
        ),
        (OsString::from("SUDO_COMMAND"), OsString::from("s3cret-cmd")),
    ])
    .unwrap();
    assert_eq!(notice.lines().count(), 1, "{notice:?}");
    assert!(notice.contains("SUDO_UID"), "{notice:?}");
    assert!(notice.contains("SUDO_COMMAND"), "{notice:?}");
    assert!(
        notice.contains("P11SCOPE_LOADER_ENV_SANITIZED"),
        "{notice:?}"
    );
    assert!(!notice.contains("1000"), "{notice:?}");
    assert!(!notice.contains("s3cret"), "{notice:?}");
    assert!(!notice.contains("HOME"), "{notice:?}");
}

#[test]
fn removal_notice_is_absent_without_verbose() {
    // The spawn gate: the same withheld variables that name a notice
    // under -v stay quiet without it, and -v with nothing withheld
    // stays quiet too.
    let variables = || {
        [
            (OsString::from("SUDO_UID"), OsString::from("1000")),
            (OsString::from("HOME"), OsString::from("/home/user")),
        ]
    };
    assert!(verbose_removal_notice(false, variables()).is_none());
    let notice = verbose_removal_notice(true, variables()).unwrap();
    assert!(notice.contains("SUDO_UID"), "{notice:?}");
    assert!(verbose_removal_notice(true, []).is_none());
}

fn fake_passwd(
    name: &str,
    home: &str,
    shell: &str,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> PasswdRecord {
    PasswdRecord {
        name: OsString::from(name),
        home: OsString::from(home),
        shell: OsString::from(shell),
        uid,
        gid,
    }
}

#[test]
fn sudo_drop_restores_the_invokers_groups_home_and_runtime_dir() {
    let probes = InvokerProbes {
        passwd: &|uid: libc::uid_t| -> Option<PasswdRecord> {
            assert_eq!(uid, 1000);
            Some(fake_passwd(
                "testuser",
                "/home/testuser",
                "/bin/bash",
                1000,
                1001,
            ))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("the sudo path resolves by uid, never by name");
        },
        grouplist: &|user: &OsStr, gid: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            assert_eq!(user, OsStr::new("testuser"));
            assert_eq!(gid, 1001);
            Some(vec![27, 1001, 27, 44])
        },
        dir_owner: &|path: &Path| -> Option<(bool, libc::uid_t)> {
            assert_eq!(path, Path::new("/run/user/1000"));
            Some((true, 1000))
        },
    };
    let identity = ChildIdentity::for_invoker_with(
        [0; 3],
        [0; 3],
        Some(OsStr::new("1000")),
        Some(OsStr::new("1001")),
        &probes,
    )
    .unwrap();
    assert_eq!(identity.uid, 1000);
    assert_eq!(identity.gid, 1001);
    let restored = identity
        .sudo_drop
        .as_ref()
        .expect("sudo selects the drop path");
    assert_eq!(restored.user, OsString::from("testuser"));
    assert_eq!(restored.groups, vec![27, 44, 1001]);
    assert_eq!(
        restored.xdg_runtime_dir.as_deref(),
        Some(OsStr::new("/run/user/1000"))
    );
}

#[test]
fn sudo_drop_without_sudo_touches_no_account_database() {
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("non-sudo run must not read passwd");
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("non-sudo run must not read passwd");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            panic!("non-sudo run must not read groups");
        },
        dir_owner: &|_: &Path| -> Option<(bool, libc::uid_t)> {
            panic!("non-sudo run must not stat the runtime dir");
        },
    };
    let identity = ChildIdentity::for_invoker_with(
        [1000; 3],
        [1001; 3],
        Some(OsStr::new("not-an-id")),
        Some(OsStr::new("also-not-an-id")),
        &probes,
    )
    .unwrap();
    assert_eq!(identity.uid, 1000);
    assert_eq!(identity.gid, 1001);
    assert_eq!(identity.sudo_drop, None);
}

#[test]
fn sudo_drop_refuses_an_unresolvable_account() {
    let resolve = |passwd: Option<PasswdRecord>, groups: Option<Vec<libc::gid_t>>| {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| passwd.clone(),
            passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
                panic!("the sudo path resolves by uid, never by name");
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| groups.clone(),
            dir_owner: &|_: &Path| Some((true, 1000)),
        };
        ChildIdentity::for_invoker_with(
            [0; 3],
            [0; 3],
            Some(OsStr::new("1000")),
            Some(OsStr::new("1001")),
            &probes,
        )
    };
    let missing = resolve(None, Some(vec![1001])).unwrap_err();
    assert_eq!(
        missing.to_string(),
        "SUDO_UID/SUDO_GID do not name one existing account"
    );
    let empty_name = resolve(
        Some(fake_passwd("", "/home/x", "/bin/sh", 1000, 1001)),
        Some(vec![1001]),
    )
    .unwrap_err();
    assert_eq!(
        empty_name.to_string(),
        "SUDO_UID/SUDO_GID do not name one existing account"
    );
    let gid_mismatch = resolve(
        Some(fake_passwd(
            "testuser",
            "/home/testuser",
            "/bin/bash",
            1000,
            9999,
        )),
        Some(vec![9999]),
    )
    .unwrap_err();
    assert_eq!(
        gid_mismatch.to_string(),
        "SUDO_UID/SUDO_GID do not name one existing account"
    );
    let no_groups = resolve(
        Some(fake_passwd(
            "testuser",
            "/home/testuser",
            "/bin/bash",
            1000,
            1001,
        )),
        None,
    )
    .unwrap_err();
    assert_eq!(
        no_groups.to_string(),
        "cannot resolve supplementary groups for the sudo invoker"
    );
    let empty_groups = resolve(
        Some(fake_passwd(
            "testuser",
            "/home/testuser",
            "/bin/bash",
            1000,
            1001,
        )),
        Some(Vec::new()),
    )
    .unwrap_err();
    assert_eq!(
        empty_groups.to_string(),
        "cannot resolve supplementary groups for the sudo invoker"
    );
}

#[test]
fn sudo_drop_skips_a_runtime_dir_it_cannot_prove() {
    for dir_owner in [None, Some((false, 1000)), Some((true, 0))] {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| {
                Some(fake_passwd(
                    "testuser",
                    "/home/testuser",
                    "/bin/bash",
                    1000,
                    1001,
                ))
            },
            passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
                panic!("the sudo path resolves by uid, never by name");
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1001]),
            dir_owner: &|_: &Path| dir_owner,
        };
        let identity = ChildIdentity::for_invoker_with(
            [0; 3],
            [0; 3],
            Some(OsStr::new("1000")),
            Some(OsStr::new("1001")),
            &probes,
        )
        .unwrap();
        let restored = identity.sudo_drop.as_ref().expect("account resolves");
        assert_eq!(restored.xdg_runtime_dir, None, "{dir_owner:?}");
    }
}

#[test]
fn production_dir_owner_rejects_symlink_runtime_dir() {
    // M1: a symlink at /run/user/<uid> is not a provable dir, even when
    // it points at a dir owned by the uid (lstat, not stat).
    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let owner = production_dir_owner(&link);
    assert!(
        !matches!(owner, Some((true, _))),
        "symlink must not prove as a runtime dir: {owner:?}"
    );
}

#[test]
fn sudo_drop_refuses_passwd_row_with_mismatched_uid() {
    // M2: the sudo-path row must name the requested uid, not just a
    // non-empty name with a matching gid.
    let probes = InvokerProbes {
        passwd: &|uid: libc::uid_t| -> Option<PasswdRecord> {
            assert_eq!(uid, 1000);
            Some(fake_passwd(
                "testuser",
                "/home/testuser",
                "/bin/bash",
                9999,
                1001,
            ))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("the sudo path resolves by uid, never by name");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1001]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_invoker_with(
        [0; 3],
        [0; 3],
        Some(OsStr::new("1000")),
        Some(OsStr::new("1001")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "SUDO_UID/SUDO_GID do not name one existing account"
    );
}

#[test]
fn run_user_refuses_gid_max_as_unknown() {
    // M3: a passwd row with gid 2^32-1 is no account on the --user path,
    // by name and by uid alike.
    for user in ["alice", "1001"] {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
                Some(fake_passwd(
                    "alice",
                    "/home/alice",
                    "/bin/bash",
                    1001,
                    u32::MAX,
                ))
            },
            passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
                Some(fake_passwd(
                    "alice",
                    "/home/alice",
                    "/bin/bash",
                    1001,
                    u32::MAX,
                ))
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
            dir_owner: &|_: &Path| None,
        };
        let error = ChildIdentity::for_run_selection_with(
            [0; 3],
            [0; 3],
            None,
            None,
            Some(OsStr::new(user)),
            &probes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("--user {user}: unknown account"),
            "user {user}"
        );
    }
}

#[test]
fn run_user_refuses_non_root_name_with_uid_zero() {
    // M4: only "root" and "0" may resolve to uid 0; any other spelling
    // (including a numeric alias like "00") refuses as unknown.
    for user in ["alice", "00", "000"] {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
                Some(fake_passwd("alice", "/root", "/bin/bash", 0, 0))
            },
            passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
                Some(fake_passwd("alice", "/root", "/bin/bash", 0, 0))
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![0]),
            dir_owner: &|_: &Path| Some((true, 0)),
        };
        let error = ChildIdentity::for_run_selection_with(
            [0; 3],
            [0; 3],
            None,
            None,
            Some(OsStr::new(user)),
            &probes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("--user {user}: unknown account"),
            "user {user}"
        );
    }
}

#[test]
fn production_probes_resolve_the_current_user() {
    // SAFETY: getuid/getgid have no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let record = production_passwd_lookup(uid).expect("the test user has a passwd entry");
    assert!(!record.name.is_empty());
    // The by-name lookup agrees with the by-uid row (the `--user` path).
    let by_name = production_passwd_by_name(&record.name).expect("the test user resolves by name");
    assert_eq!((by_name.uid, by_name.gid), (record.uid, record.gid));
    assert_eq!((by_name.home, by_name.shell), (record.home, record.shell));
    let groups =
        production_group_lookup(&record.name, record.gid).expect("the test user has a group list");
    assert!(
        groups.contains(&record.gid),
        "initgroups list carries the primary group: {groups:?}"
    );
    let probes = InvokerProbes {
        passwd: &production_passwd_lookup,
        passwd_by_name: &production_passwd_by_name,
        grouplist: &production_group_lookup,
        dir_owner: &production_dir_owner,
    };
    let account = resolve_invoker_account_with(uid, gid, &probes);
    // The full resolution agrees with the passwd row: it succeeds for
    // the test user's own primary group and refuses any other.
    assert_eq!(account.is_ok(), record.gid == gid, "{account:?}");
    if record.gid == gid {
        let account = account.unwrap();
        assert_eq!(account.user, record.name);
        assert!(account.groups.contains(&gid), "{:?}", account.groups);
    }
}

#[test]
fn child_env_overrides_rewrite_only_the_account_variables() {
    let account = InvokerAccount {
        user: OsString::from("testuser"),
        home: OsString::from("/home/testuser"),
        shell: OsString::from("/bin/bash"),
        groups: vec![1001],
        xdg_runtime_dir: Some(OsString::from("/run/user/1000")),
    };
    let mut environment = child_environment([
        (OsString::from("HOME"), OsString::from("/root")),
        (OsString::from("USER"), OsString::from("root")),
        (OsString::from("LOGNAME"), OsString::from("root")),
        (OsString::from("SHELL"), OsString::from("/bin/sh")),
        (
            OsString::from("XDG_RUNTIME_DIR"),
            OsString::from("/run/user/0"),
        ),
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (OsString::from("SUDO_UID"), OsString::from("1000")),
        (
            OsString::from("SOFTHSM2_CONF"),
            OsString::from("/tmp/x.conf"),
        ),
    ])
    .unwrap();
    // I1: the drop path strips before overrides; a provable dir is re-added.
    strip_drop_mail(&mut environment);
    strip_drop_xdg_runtime_dir(&mut environment);
    apply_env_overrides(&mut environment, &drop_env_overrides(&account)).unwrap();
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        [
            "PATH=/usr/bin:/bin",
            "SOFTHSM2_CONF=/tmp/x.conf",
            "USER=testuser",
            "LOGNAME=testuser",
            "HOME=/home/testuser",
            "SHELL=/bin/bash",
            "XDG_RUNTIME_DIR=/run/user/1000",
        ]
    );
}

#[test]
fn child_env_overrides_leave_empty_passwd_fields_alone() {
    let account = InvokerAccount {
        user: OsString::from("testuser"),
        home: OsString::new(),
        shell: OsString::new(),
        groups: vec![1001],
        xdg_runtime_dir: None,
    };
    assert_eq!(
        drop_env_overrides(&account),
        [
            (OsString::from("USER"), OsString::from("testuser")),
            (OsString::from("LOGNAME"), OsString::from("testuser")),
        ]
    );
    // I1: an unprovable runtime dir strips the inherited value (root's
    // /run/user/0 must not leak to the target); empty HOME/SHELL still
    // leave the inherited values alone. The strips mirror spawn_prepared's
    // drop path (strip before overrides, re-add only when provable).
    let mut environment = child_environment([
        (OsString::from("HOME"), OsString::from("/root")),
        (OsString::from("SHELL"), OsString::from("/bin/sh")),
        (
            OsString::from("XDG_RUNTIME_DIR"),
            OsString::from("/run/user/0"),
        ),
    ])
    .unwrap();
    strip_drop_mail(&mut environment);
    strip_drop_xdg_runtime_dir(&mut environment);
    apply_env_overrides(&mut environment, &drop_env_overrides(&account)).unwrap();
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        [
            "HOME=/root",
            "SHELL=/bin/sh",
            "USER=testuser",
            "LOGNAME=testuser",
        ]
    );
}

#[test]
fn child_env_overrides_with_no_drop_change_nothing() {
    let mut environment = child_environment([
        (OsString::from("HOME"), OsString::from("/home/user")),
        (OsString::from("PATH"), OsString::from("/bin")),
    ])
    .unwrap();
    let before = environment.clone();
    apply_env_overrides(&mut environment, &[]).unwrap();
    assert_eq!(environment, before);
}

#[test]
fn sudo_drop_notice_is_one_plain_line() {
    // M4: the -v notice names the uid alongside the account.
    assert_eq!(
        sudo_drop_notice(OsStr::new("/usr/bin/id"), OsStr::new("testuser"), 1000),
        "running /usr/bin/id as testuser (uid 1000) (groups and home restored)"
    );
    let notice = sudo_drop_notice(OsStr::new("id"), OsStr::new("testuser"), 1000);
    assert_eq!(notice.lines().count(), 1, "{notice:?}");
}

#[test]
fn run_user_resolves_a_named_account_with_groups_and_home() {
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("a name selection must not resolve by uid");
        },
        passwd_by_name: &|user: &OsStr| -> Option<PasswdRecord> {
            assert_eq!(user, OsStr::new("alice"));
            Some(fake_passwd("alice", "/home/alice", "/bin/bash", 1001, 1002))
        },
        grouplist: &|user: &OsStr, gid: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            assert_eq!(user, OsStr::new("alice"));
            assert_eq!(gid, 1002);
            Some(vec![1002, 44])
        },
        dir_owner: &|path: &Path| -> Option<(bool, libc::uid_t)> {
            assert_eq!(path, Path::new("/run/user/1001"));
            Some((true, 1001))
        },
    };
    // SUDO_* names another account: the explicit selection wins.
    let identity = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        Some(OsStr::new("1000")),
        Some(OsStr::new("1000")),
        Some(OsStr::new("alice")),
        &probes,
    )
    .unwrap();
    assert_eq!(identity.uid, 1001);
    assert_eq!(identity.gid, 1002);
    assert_eq!(identity.sudo_drop, None);
    let run_as = identity
        .run_as
        .as_ref()
        .expect("--user selects its own drop");
    assert_eq!(run_as.user, OsString::from("alice"));
    assert_eq!(run_as.home, OsString::from("/home/alice"));
    assert_eq!(run_as.groups, vec![44, 1002]);
    assert_eq!(
        run_as.xdg_runtime_dir.as_deref(),
        Some(OsStr::new("/run/user/1001"))
    );
}

#[test]
fn run_user_accepts_a_numeric_uid() {
    let probes = InvokerProbes {
        passwd: &|uid: libc::uid_t| -> Option<PasswdRecord> {
            assert_eq!(uid, 1001);
            Some(fake_passwd("alice", "/home/alice", "/bin/bash", 1001, 1002))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("a numeric selection must not resolve by name");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
        dir_owner: &|_: &Path| None,
    };
    let identity = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("1001")),
        &probes,
    )
    .unwrap();
    assert_eq!(identity.uid, 1001);
    assert_eq!(identity.gid, 1002);
    let run_as = identity.run_as.as_ref().expect("numeric --user resolves");
    assert_eq!(run_as.user, OsString::from("alice"));
    assert_eq!(run_as.xdg_runtime_dir, None);
}

#[test]
fn run_user_root_stays_root_on_purpose() {
    for value in ["root", "0"] {
        let probes = InvokerProbes {
            passwd: &|uid: libc::uid_t| -> Option<PasswdRecord> {
                assert_eq!(uid, 0);
                Some(fake_passwd("root", "/root", "/bin/bash", 0, 0))
            },
            passwd_by_name: &|user: &OsStr| -> Option<PasswdRecord> {
                assert_eq!(user, OsStr::new("root"));
                Some(fake_passwd("root", "/root", "/bin/bash", 0, 0))
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![0]),
            dir_owner: &|_: &Path| Some((true, 0)),
        };
        let identity = ChildIdentity::for_run_selection_with(
            [0; 3],
            [0; 3],
            None,
            None,
            Some(OsStr::new(value)),
            &probes,
        )
        .unwrap();
        assert_eq!((identity.uid, identity.gid), (0, 0), "{value}");
        let run_as = identity.run_as.as_ref().expect("root resolves");
        assert_eq!(run_as.user, OsString::from("root"), "{value}");
    }
}

#[test]
fn run_user_refuses_unknown_accounts() {
    let resolve = |user: &OsStr| {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| None,
            passwd_by_name: &|_: &OsStr| None,
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1001]),
            dir_owner: &|_: &Path| None,
        };
        ChildIdentity::for_run_selection_with([0; 3], [0; 3], None, None, Some(user), &probes)
    };
    for value in ["alice", "1001", "4294967296", "+1000", " 1000", "1000 ", ""] {
        let error = resolve(OsStr::new(value)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("--user {value}: unknown account"),
            "{value:?}"
        );
    }
    // A NUL cannot reach the by-name lookup at all.
    assert_eq!(
        production_passwd_by_name(OsStr::from_bytes(b"al\x00ice")),
        None
    );
    // A row with an empty name is no account either.
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| None,
        passwd_by_name: &|_: &OsStr| Some(fake_passwd("", "/home/x", "/bin/sh", 1001, 1002)),
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("alice")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "--user alice: unknown account");
    // A numeric selection whose row names another uid is refused, not trusted.
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| {
            Some(fake_passwd(
                "mallory",
                "/home/mallory",
                "/bin/sh",
                6666,
                6666,
            ))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("a numeric selection must not resolve by name");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![6666]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("1001")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "--user 1001: unknown account");
}

#[test]
fn run_user_refuses_uid_max_as_unknown() {
    // Numeric form: a passwd source serving uid 2^32-1 must refuse with
    // the plain preflight message, never reach setresuid(-1).
    let probes = InvokerProbes {
        passwd: &|uid: libc::uid_t| {
            assert_eq!(uid, u32::MAX);
            Some(fake_passwd(
                "maxuser",
                "/home/maxuser",
                "/bin/sh",
                u32::MAX,
                1002,
            ))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("a numeric selection must not resolve by name");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("4294967295")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "--user 4294967295: unknown account");
    // Named form: a row naming uid 2^32-1 is no account either.
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("a name selection must not resolve by uid");
        },
        passwd_by_name: &|user: &OsStr| {
            assert_eq!(user, OsStr::new("alice"));
            Some(fake_passwd(
                "alice",
                "/home/alice",
                "/bin/sh",
                u32::MAX,
                1002,
            ))
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("alice")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "--user alice: unknown account");
}

#[test]
fn run_user_needs_root_and_refuses_set_id_observers() {
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("refused before any lookup");
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("refused before any lookup");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            panic!("refused before any lookup");
        },
        dir_owner: &|_: &Path| -> Option<(bool, libc::uid_t)> {
            panic!("refused before any lookup");
        },
    };
    // Unprivileged, even with sudo variables set: euid decides, and
    // `--user` has no root-group branch.
    for gids in [[1000; 3], [0; 3]] {
        let error = ChildIdentity::for_run_selection_with(
            [1000; 3],
            gids,
            Some(OsStr::new("1000")),
            Some(OsStr::new("1000")),
            Some(OsStr::new("alice")),
            &probes,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "--user needs root (sudo)", "{gids:?}");
    }
    // Set-id observers refuse before the root check, as root or not.
    for (uids, gids) in [
        ([1000, 0, 0], [0; 3]),
        ([0, 0, 1000], [0; 3]),
        ([0; 3], [1000, 0, 0]),
    ] {
        let error = ChildIdentity::for_run_selection_with(
            uids,
            gids,
            None,
            None,
            Some(OsStr::new("alice")),
            &probes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "refusing owned child with set-id observer credentials",
            "{uids:?}/{gids:?}"
        );
    }
}

#[test]
fn run_user_group_failures_name_the_selection() {
    for groups in [None, Some(Vec::new())] {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| None,
            passwd_by_name: &|_: &OsStr| {
                Some(fake_passwd("alice", "/home/alice", "/bin/bash", 1001, 1002))
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| groups.clone(),
            dir_owner: &|_: &Path| None,
        };
        let error = ChildIdentity::for_run_selection_with(
            [0; 3],
            [0; 3],
            None,
            None,
            Some(OsStr::new("alice")),
            &probes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "--user alice: cannot resolve supplementary groups",
            "{groups:?}"
        );
    }
}

#[test]
fn default_selection_without_user_is_unchanged() {
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("no account database on these paths");
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("no account database on these paths");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            panic!("no account database on these paths");
        },
        dir_owner: &|_: &Path| -> Option<(bool, libc::uid_t)> {
            panic!("no account database on these paths");
        },
    };
    // Unprivileged: self, no drop of either kind.
    let identity =
        ChildIdentity::for_run_selection_with([1000; 3], [1001; 3], None, None, None, &probes)
            .unwrap();
    assert_eq!((identity.uid, identity.gid), (1000, 1001));
    assert_eq!(identity.sudo_drop, None);
    assert_eq!(identity.run_as, None);
    // Root without sudo still needs its explicit target (message unchanged).
    let error = ChildIdentity::for_run_selection_with([0; 3], [0; 3], None, None, None, &probes)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "root observer requires a valid non-root SUDO_UID"
    );
}

#[test]
fn run_as_notice_is_one_plain_line() {
    // M4: the -v notice names the uid alongside the account.
    assert_eq!(
        run_as_notice(OsStr::new("/usr/bin/id"), OsStr::new("alice"), 1001),
        "running /usr/bin/id as alice (uid 1001)"
    );
    let notice = run_as_notice(OsStr::new("id"), OsStr::new("alice"), 1001);
    assert_eq!(notice.lines().count(), 1, "{notice:?}");
}

#[test]
fn identity_notices_escape_hostile_names() {
    for notice in [
        sudo_drop_notice(OsStr::new("/bin/x\nINJECTED"), OsStr::new("a\x1blb"), 1000),
        run_as_notice(OsStr::new("/bin/x\nINJECTED"), OsStr::new("a\x1blb"), 1001),
    ] {
        assert_eq!(notice.lines().count(), 1, "{notice:?}");
        assert!(notice.contains(r"/bin/x\nINJECTED"), "{notice:?}");
        assert!(notice.contains(r"a\u{1b}lb"), "{notice:?}");
    }
}

#[test]
fn child_env_removal_notice_escapes_control_characters() {
    let notice = child_env_removal_notice([
        (
            OsString::from("SUDO_EVIL\nINJECTED"),
            OsString::from("s3cret"),
        ),
        (
            OsString::from("P11SCOPE_X\x1b[2J"),
            OsString::from("s3cret"),
        ),
    ])
    .unwrap();
    assert_eq!(notice.lines().count(), 1, "{notice:?}");
    assert!(notice.contains(r"SUDO_EVIL\nINJECTED"), "{notice:?}");
    assert!(notice.contains(r"P11SCOPE_X\u{1b}[2J"), "{notice:?}");
    assert!(!notice.contains("s3cret"), "{notice:?}");
}

#[test]
fn drop_mail_strips_only_the_mailbox_name() {
    let mut environment = child_environment([
        (
            OsString::from("MAIL"),
            OsString::from("/var/spool/mail/root"),
        ),
        (OsString::from("MAILMAN"), OsString::from("kept")),
        (OsString::from("XMAIL"), OsString::from("kept")),
        (OsString::from("PATH"), OsString::from("/bin")),
    ])
    .unwrap();
    strip_drop_mail(&mut environment);
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(environment, ["MAILMAN=kept", "XMAIL=kept", "PATH=/bin"]);
    let mut bare = child_environment([(OsString::from("PATH"), OsString::from("/bin"))]).unwrap();
    let before = bare.clone();
    strip_drop_mail(&mut bare);
    assert_eq!(bare, before);
}

#[test]
fn drop_xdg_runtime_dir_strips_only_the_runtime_name() {
    // I1: exact-name match; near-miss names and other variables stay.
    let mut environment = child_environment([
        (
            OsString::from("XDG_RUNTIME_DIR"),
            OsString::from("/run/user/0"),
        ),
        (OsString::from("XDG_RUNTIME_DIRS"), OsString::from("kept")),
        (OsString::from("XXDG_RUNTIME_DIR"), OsString::from("kept")),
        (OsString::from("PATH"), OsString::from("/bin")),
    ])
    .unwrap();
    strip_drop_xdg_runtime_dir(&mut environment);
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        [
            "XDG_RUNTIME_DIRS=kept",
            "XXDG_RUNTIME_DIR=kept",
            "PATH=/bin"
        ]
    );
    let mut bare = child_environment([(OsString::from("PATH"), OsString::from("/bin"))]).unwrap();
    let before = bare.clone();
    strip_drop_xdg_runtime_dir(&mut bare);
    assert_eq!(bare, before);
}

#[test]
fn runtime_dir_parent_trusted_rejects_untrusted_parents() {
    // M1: root-owned and not group/other-writable, not a symlink, a dir.
    // / is the success witness (0755 root); /tmp fails on writability.
    assert!(runtime_dir_parent_trusted(Path::new("/")), "/ must trust");
    assert!(
        !runtime_dir_parent_trusted(Path::new("/tmp")),
        "/tmp is writable"
    );
    let directory = tempfile::tempdir().unwrap();
    // Ownership: a dir not owned by root never vouches. When running as
    // root (privileged lanes, containers), chown one to a non-root uid
    // first; 65534 need not name an account for the ownership check.
    let owned = directory.path().join("owned");
    std::fs::create_dir(&owned).unwrap();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        let path =
            std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(owned.as_os_str()))
                .unwrap();
        // SAFETY: path is NUL-terminated.
        assert_eq!(unsafe { libc::chown(path.as_ptr(), 65534, 65534) }, 0);
    }
    assert!(
        !runtime_dir_parent_trusted(&owned),
        "a non-root-owned dir never vouches"
    );
    // Perms: group/other-writable never vouches, even when root-owned.
    let writable = directory.path().join("writable");
    std::fs::create_dir(&writable).unwrap();
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(
        !runtime_dir_parent_trusted(&writable),
        "a writable dir never vouches"
    );
    let link = directory.path().join("link");
    std::os::unix::fs::symlink("/", &link).unwrap();
    assert!(
        !runtime_dir_parent_trusted(&link),
        "a symlink parent never vouches"
    );
    let missing = directory.path().join("missing");
    assert!(
        !runtime_dir_parent_trusted(&missing),
        "a missing parent never vouches"
    );
    // The live parent vouches on a normal host (root-owned 0755); when
    // /run/user is absent (a container without logind), the check fails
    // closed and the runtime dir is simply never re-added.
    if Path::new("/run/user").exists() {
        assert!(
            runtime_dir_parent_trusted(Path::new("/run/user")),
            "/run/user must trust when present"
        );
    }
}

/// One process's post-exec environment as `NAME=value` strings
/// (`/proc/<pid>/environ`, NUL-separated).
fn child_environ(pid: u32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/environ"))
        .unwrap()
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
        .collect()
}

#[test]
fn spawned_child_environment_passes_sentinels_and_strips_controlled_names() {
    // The spawn core with an explicit non-drop identity and a sentinel
    // environment: the sentinels pass through, SUDO_*/P11SCOPE_* do
    // not. Observed through /proc after the release proves the exec —
    // a pre-exec read would still show the inherited table.
    // SAFETY: getuid/getgid have no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let identity = ChildIdentity {
        uid,
        gid,
        sudo_drop: None,
        run_as: None,
    };
    let mut child = OwnedChild::spawn_for_test(
        OsString::from("/bin/sleep"),
        vec![OsString::from("30")],
        identity,
        vec![
            (
                OsString::from("RUN_SPAWN_SENTINEL"),
                OsString::from("pass-me"),
            ),
            (OsString::from("SUDO_HOME"), OsString::from("/root")),
            (OsString::from("SUDO_UID"), OsString::from("0")),
            (
                OsString::from("P11SCOPE_TEST_SPAWN_SENTINEL"),
                OsString::from("strip-me"),
            ),
        ],
    )
    .unwrap();
    child.release().unwrap();
    let environ = child_environ(child.pid());
    assert!(
        environ
            .iter()
            .any(|entry| entry == "RUN_SPAWN_SENTINEL=pass-me"),
        "{environ:?}"
    );
    assert!(
        !environ.iter().any(|entry| entry.starts_with("SUDO_")),
        "{environ:?}"
    );
    assert!(
        !environ
            .iter()
            .any(|entry| entry.starts_with("P11SCOPE_TEST_")),
        "{environ:?}"
    );
    child.terminate_and_reap().unwrap();
}

#[test]
#[ignore = "privileged: drops a child to a non-root account; run as root with --ignored --test-threads=1"]
fn privileged_spawned_child_home_matches_the_target_passwd_row() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run as root: the drop needs privilege"
    );
    let target =
        production_passwd_by_name(OsStr::new("nobody")).expect("the nobody account exists");
    let probes = InvokerProbes {
        passwd: &production_passwd_lookup,
        passwd_by_name: &production_passwd_by_name,
        grouplist: &production_group_lookup,
        dir_owner: &production_dir_owner,
    };
    // The sudo-drop shape: a root observer, SUDO_* naming the target.
    let uid_text = target.uid.to_string();
    let gid_text = target.gid.to_string();
    let identity = ChildIdentity::for_invoker_with(
        [0; 3],
        [0; 3],
        Some(OsStr::new(&uid_text)),
        Some(OsStr::new(&gid_text)),
        &probes,
    )
    .unwrap();
    let expected_groups = identity
        .sudo_drop
        .as_ref()
        .expect("the sudo-drop session resolves")
        .groups
        .clone();
    let mut child = OwnedChild::spawn_for_test(
        OsString::from("/bin/sleep"),
        vec![OsString::from("30")],
        identity,
        vec![
            (OsString::from("HOME"), OsString::from("/root")),
            (OsString::from("USER"), OsString::from("root")),
            (
                OsString::from("MAIL"),
                OsString::from("/var/spool/mail/root"),
            ),
            (
                OsString::from("XDG_RUNTIME_DIR"),
                OsString::from("/run/user/0"),
            ),
            (
                OsString::from("RUN_SPAWN_SENTINEL"),
                OsString::from("pass-me"),
            ),
        ],
    )
    .unwrap();
    child.release().unwrap();
    let environ = child_environ(child.pid());
    let home = format!("HOME={}", target.home.to_string_lossy());
    let user = format!("USER={}", target.name.to_string_lossy());
    assert!(environ.iter().any(|entry| entry == &home), "{environ:?}");
    assert!(environ.iter().any(|entry| entry == &user), "{environ:?}");
    assert!(
        !environ.iter().any(|entry| entry.starts_with("MAIL=")),
        "{environ:?}"
    );
    // I1: nobody has no provable /run/user/<uid>, so the inherited
    // runtime dir strips rather than leaks.
    assert!(
        !environ
            .iter()
            .any(|entry| entry.starts_with("XDG_RUNTIME_DIR=")),
        "{environ:?}"
    );
    assert!(
        environ
            .iter()
            .any(|entry| entry == "RUN_SPAWN_SENTINEL=pass-me"),
        "{environ:?}"
    );
    // And the child really runs as the target account.
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.pid())).unwrap();
    let uids = format!(
        "Uid:\t{}\t{}\t{}\t{}",
        target.uid, target.uid, target.uid, target.uid
    );
    assert!(status.lines().any(|line| line == uids), "{status}");
    // M9: the drop's groups plus the hardening (no caps, no_new_privs).
    let groups_line = status
        .lines()
        .find(|line| line.starts_with("Groups:"))
        .expect("status carries a Groups line");
    let mut actual: Vec<libc::gid_t> = groups_line
        .strip_prefix("Groups:")
        .unwrap_or_default()
        .split_whitespace()
        .map(|gid| gid.parse().expect("a decimal gid"))
        .collect();
    actual.sort_unstable();
    let mut expected = expected_groups;
    expected.sort_unstable();
    assert_eq!(actual, expected, "{status}");
    assert!(
        status
            .lines()
            .any(|line| line == "CapEff:\t0000000000000000"),
        "{status}"
    );
    assert!(
        status.lines().any(|line| line == "NoNewPrivs:\t1"),
        "{status}"
    );
    child.terminate_and_reap().unwrap();
}

#[test]
fn owned_child_executes_the_opened_inode_after_path_retarget() {
    let directory = tempfile::tempdir().unwrap();
    let command = directory.path().join("command");
    let replacement = directory.path().join("replacement");
    // Waited-child copies: this test execs `command`, and an in-process
    // copy would hold it open for writing across concurrent forks.
    // (`set_permissions` only calls chmod, which opens no fd.)
    copy_executable_via_waited_child(std::path::Path::new("/bin/true"), &command);
    copy_executable_via_waited_child(std::path::Path::new("/bin/false"), &replacement);
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut child = OwnedChild::spawn(command.clone().into_os_string(), Vec::new()).unwrap();
    std::fs::rename(replacement, command).unwrap();
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
}

#[test]
fn owned_child_direct_sleep_avoids_multicall_applet_misdispatch() {
    let mut child = spawn("/bin/sleep", &["0"]);
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
}

#[test]
fn owned_child_exec_closes_the_launch_descriptor() {
    let executable = std::fs::metadata("/bin/sleep").unwrap();
    let mut child = spawn("/bin/sleep", &["10"]);
    child.release().unwrap();
    assert!(child.still_running(), "sleep exited before fd inspection");

    for descriptor in std::fs::read_dir(format!("/proc/{}/fd", child.pid())).unwrap() {
        let descriptor = descriptor.unwrap();
        let metadata = match descriptor.path().metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => panic!(
                "inspecting owned child descriptor {}: {error}",
                descriptor.path().display()
            ),
        };
        assert_ne!(
            (metadata.dev(), metadata.ino()),
            (executable.dev(), executable.ino()),
            "the opened executable descriptor survived exec"
        );
    }
    assert!(child.still_running(), "sleep exited during fd inspection");

    child.terminate_and_reap().unwrap();
}

#[test]
fn owned_child_exec_preserves_no_new_privs() {
    let mut child = spawn("/bin/sleep", &["10"]);
    child.release().unwrap();

    let status = std::fs::read_to_string(format!("/proc/{}/status", child.pid())).unwrap();
    let no_new_privs = status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"))
        .map(str::trim);
    assert_eq!(no_new_privs, Some("1"));

    child.terminate_and_reap().unwrap();
}

#[test]
fn owned_child_does_not_inherit_unrelated_descriptors() {
    let mut fds = [-1; 2];
    // SAFETY: fds points to two writable integers; pipe initializes both.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: successful pipe returned two distinct owned descriptors.
    let inherited = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let _writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("leaked");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!(
                "if [ -e /proc/self/fd/{} ]; then printf leaked > {}; fi",
                inherited.as_raw_fd(),
                marker.display()
            ),
        ],
    );

    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    assert!(!marker.exists(), "owned child inherited an unrelated fd");
}

/// Descriptors numbered 3 and up that `pid` holds right now.
fn open_descriptors_above_stdio(pid: u32) -> Vec<(i32, std::path::PathBuf)> {
    let mut open: Vec<_> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let fd: i32 = entry.file_name().to_str().unwrap().parse().unwrap();
            (fd, std::fs::read_link(entry.path()).unwrap_or_default())
        })
        .filter(|(fd, _)| *fd > 2)
        .collect();
    open.sort();
    open
}

/// DR-RUN-FD regression. A sibling forked while another child's handoff
/// pipes are still open in the parent inherits them. Marking them
/// close-on-exec is not enough: an unreleased (here also stopped)
/// sibling never execs, so it kept the first child's exec pipe open and
/// that child's release ran into its deadline although it had exec'd.
#[test]
fn a_sibling_forked_inside_a_handoff_window_does_not_delay_that_release() {
    let sibling = std::rc::Rc::new(std::cell::RefCell::new(None));
    let slot = sibling.clone();
    AFTER_FORK_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let sibling = spawn("/bin/sh", &["-c", "exit 0"]);
            wait_for_session_leader(&sibling);
            sibling.pin().send_signal(libc::SIGSTOP).unwrap();
            *slot.borrow_mut() = Some(sibling);
        }));
    });
    let mut first = spawn("/bin/sh", &["-c", "exit 7"]);
    let sibling = sibling
        .borrow_mut()
        .take()
        .expect("the hook forks the sibling inside the first handoff window");
    let outside = duplicate_fd(sibling.pin().pidfd().unwrap());
    wait_until(
        || original_child_is_stopped(outside.as_fd()),
        "the sibling never stopped behind its barrier",
    );

    let started = Instant::now();
    let released = first.release();
    let elapsed = started.elapsed();
    assert!(
        released.is_ok(),
        "{released:?} after {elapsed:?}: an unreleased sibling held the exec pipe"
    );
    assert_eq!(
        first.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(7)
    );
    drop(sibling);
}

/// What a fork-child closer probe reports: every descriptor from 3 up
/// still open as (fd, close-on-exec), and the expected keep set.
type CloserReport = (Vec<(i32, bool)>, Vec<i32>);

/// Forks, runs the closer with `keep`, and reports every descriptor from
/// 3 up still open in the fork child as (fd, close-on-exec).
fn descriptors_left_by_closer(use_close_range: bool) -> CloserReport {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    let unrelated: Vec<File> = (0..3).map(|_| File::open("/dev/null").unwrap()).collect();
    // SAFETY: dup of a live descriptor returns a new owned, inheritable one.
    let kept = unsafe { OwnedFd::from_raw_fd(libc::dup(null.as_raw_fd())) };
    let trailing = File::open("/dev/null").unwrap();
    // Unsorted, with a stdio entry the closer must leave alone.
    let keep = [kept.as_raw_fd(), 1, writer.as_raw_fd()];
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: as above; every descriptor named here is live or probed.
        unsafe {
            let code = match close_inherited_descriptors(keep, use_close_range) {
                Ok(()) => 0,
                Err(errno) => errno,
            };
            let mut report = [0i32; 64];
            let mut used = 0;
            for fd in 3..8192 {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 && used < report.len() {
                    report[used] = fd * 2 + i32::from(flags & libc::FD_CLOEXEC != 0);
                    used += 1;
                }
            }
            libc::write(
                writer.as_raw_fd(),
                report.as_ptr().cast(),
                used * std::mem::size_of::<i32>(),
            );
            libc::_exit(code);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "closer failed: status {status:#x}"
    );
    let left = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .map(|entry| (entry / 2, entry % 2 == 1))
        .collect();
    let mut expected = vec![kept.as_raw_fd(), keep[2]];
    expected.sort();
    drop((null, unrelated, trailing));
    (left, expected)
}

#[test]
fn the_closer_keeps_exactly_its_keep_set_close_on_exec() {
    for use_close_range in [true, false] {
        let (left, expected) = descriptors_left_by_closer(use_close_range);
        assert_eq!(
            left,
            expected.iter().map(|fd| (*fd, true)).collect::<Vec<_>>(),
            "use_close_range={use_close_range}"
        );
    }
}

/// A close-on-exec duplicate of `file` at the lowest free number from
/// `at` up. Places a descriptor high without opening hundreds below it:
/// parallel tests share one soft RLIMIT_NOFILE, often 1024. Unlike
/// `dup2` onto a fixed number, F_DUPFD_CLOEXEC never replaces a
/// descriptor a concurrent test holds there.
fn duplicate_at_or_above(file: &File, at: i32) -> OwnedFd {
    // SAFETY: F_DUPFD_CLOEXEC of a live descriptor returns a new owned one.
    let duplicated = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, at) };
    assert!(
        duplicated >= at,
        "placing a descriptor at or above {at}: {} (the soft RLIMIT_NOFILE must exceed it)",
        io::Error::last_os_error()
    );
    // SAFETY: as above.
    unsafe { OwnedFd::from_raw_fd(duplicated) }
}

/// Like `descriptors_left_by_closer`, but with unrelated descriptors
/// placed above `soft` and the fork child lowering its own
/// RLIMIT_NOFILE below them first (per-process: the parent's limits are
/// untouched). `hard` pins the child's hard limit, or keeps the current
/// one. The child exits 120 when its own limit setup fails.
fn descriptors_left_by_closer_above_limit(soft: u64, hard: Option<u64>) -> CloserReport {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    let low: Vec<File> = (0..3).map(|_| File::open("/dev/null").unwrap()).collect();
    let soft_fd = i32::try_from(soft).unwrap();
    let unrelated = [
        duplicate_at_or_above(&null, soft_fd + 88),
        duplicate_at_or_above(&null, soft_fd + 388),
    ];
    // SAFETY: dup of a live descriptor returns a new owned, inheritable one.
    let kept = unsafe { OwnedFd::from_raw_fd(libc::dup(null.as_raw_fd())) };
    let highest = unrelated
        .iter()
        .map(|fd| fd.as_raw_fd() as u64)
        .max()
        .unwrap_or(0);
    assert!(
        highest > soft,
        "the setup must push descriptors above the lowered soft limit {soft}, highest is {highest}"
    );
    let mut current = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: prlimit64 get on pid 0 with a live out-param.
    let read = unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut current,
        )
    };
    assert_eq!(
        read,
        0,
        "reading RLIMIT_NOFILE: {}",
        io::Error::last_os_error()
    );
    assert!(
        current.rlim_cur > highest,
        "this test needs room for its own descriptors, soft limit is {}",
        current.rlim_cur
    );
    let hard_target = hard.unwrap_or(current.rlim_max);
    assert!(
        hard_target >= soft,
        "the child's hard limit {hard_target} must admit its soft limit {soft}"
    );
    // Unsorted, with a stdio entry the closer must leave alone.
    let keep = [kept.as_raw_fd(), 1, writer.as_raw_fd()];
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            let lowered = libc::rlimit64 {
                rlim_cur: soft,
                rlim_max: hard_target,
            };
            if libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                &lowered,
                std::ptr::null::<libc::rlimit64>(),
            ) != 0
            {
                libc::_exit(120);
            }
            // SAFETY: as above; every descriptor named here is live or probed.
            let code = match close_inherited_descriptors(keep, false) {
                Ok(()) => 0,
                Err(errno) => errno,
            };
            let mut report = [0i32; 64];
            let mut used = 0;
            for fd in 3..8192 {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 && used < report.len() {
                    report[used] = fd * 2 + i32::from(flags & libc::FD_CLOEXEC != 0);
                    used += 1;
                }
            }
            libc::write(
                writer.as_raw_fd(),
                report.as_ptr().cast(),
                used * std::mem::size_of::<i32>(),
            );
            libc::_exit(code);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "closer failed above the lowered limit: status {status:#x} (120 pins the child's own setrlimit)"
    );
    let left = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .map(|entry| (entry / 2, entry % 2 == 1))
        .collect();
    let mut expected = vec![kept.as_raw_fd(), keep[2]];
    expected.sort();
    drop((null, low, unrelated));
    (left, expected)
}

/// DR-RUN-FD regression: a fallback bounded by the soft RLIMIT_NOFILE
/// misses inheritable descriptors opened before the limit was lowered
/// (a shell's `exec 900>f` surviving `ulimit -Sn 512`) and leaks them
/// into the workload. The enumeration must close above the soft limit.
#[test]
fn the_fallback_closes_descriptors_above_the_soft_limit() {
    let (left, expected) = descriptors_left_by_closer_above_limit(512, None);
    assert_eq!(
        left,
        expected.iter().map(|fd| (*fd, true)).collect::<Vec<_>>(),
        "the enumeration must close above the soft limit"
    );
}

/// Only the enumeration reaches above the hard limit (lowered below open
/// descriptors by a privileged ancestor): the bounded sweep honestly
/// stops there.
#[test]
fn the_fallback_closes_descriptors_above_the_hard_limit() {
    let (left, expected) = descriptors_left_by_closer_above_limit(256, Some(256));
    assert_eq!(
        left,
        expected.iter().map(|fd| (*fd, true)).collect::<Vec<_>>(),
        "only enumeration reaches above the hard limit"
    );
}

/// The bounded sweep (the no-/proc last resort) reaches past the soft
/// limit to the hard one. A single high descriptor past a lowered soft
/// limit closes; the out-of-range report pipe is untouched.
#[test]
fn the_bounded_sweep_reaches_past_the_soft_limit() {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    let high = duplicate_at_or_above(&null, 600);
    let target = high.as_raw_fd();
    let mut current = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: prlimit64 get on pid 0 with a live out-param.
    let read = unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut current,
        )
    };
    assert_eq!(
        read,
        0,
        "reading RLIMIT_NOFILE: {}",
        io::Error::last_os_error()
    );
    // The child's hard limit must still admit the target: the sweep
    // reaches it only through the hard limit.
    let hard = current.rlim_max.min(4096);
    assert!(
        hard > target as u64,
        "the hard limit {hard} must exceed the high descriptor {target}"
    );
    let writer_fd = writer.as_raw_fd();
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            let lowered = libc::rlimit64 {
                rlim_cur: 512,
                rlim_max: hard,
            };
            if libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                &lowered,
                std::ptr::null::<libc::rlimit64>(),
            ) != 0
            {
                libc::_exit(120);
            }
            // SAFETY: sweeping one live number; the report pipe is out
            // of range.
            let code = match close_sweep_range(target as u32, target as u32) {
                Ok(()) => 0,
                Err(errno) => errno,
            };
            let target_open = i32::from(libc::fcntl(target, libc::F_GETFD) >= 0);
            let writer_open = i32::from(libc::fcntl(writer_fd, libc::F_GETFD) >= 0);
            let report = [target_open, writer_open];
            libc::write(
                writer_fd,
                report.as_ptr().cast(),
                report.len() * std::mem::size_of::<i32>(),
            );
            libc::_exit(code);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "sweep failed: status {status:#x} (120 pins the child's own setrlimit)"
    );
    let report: Vec<i32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .collect();
    assert_eq!(
        report.as_slice(),
        &[0, 1],
        "the sweep must close the high target and leave the pipe"
    );
    drop((null, high));
}

/// One dense-table attempt: pins the child's limits at the parent's
/// first free number, so every number below them is occupied, proves the
/// density with a probe open (EMFILE), and runs the closer. Returns
/// `None` when parallel churn opened a hole before the fork (the probe
/// succeeds), so the caller retries; the closer result otherwise.
fn dense_table_attempt() -> Option<CloserReport> {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    // SAFETY: dup of a live descriptor returns a new owned, inheritable one.
    let kept = unsafe { OwnedFd::from_raw_fd(libc::dup(null.as_raw_fd())) };
    // First free number: everything below is occupied, so pinning the
    // limits there leaves the child no free number at all.
    let mut edge = 3u32;
    // SAFETY: fcntl probes of numbers below the soft limit.
    while unsafe { libc::fcntl(edge as i32, libc::F_GETFD) } >= 0 {
        edge += 1;
    }
    // Doomed descriptors at and above the edge: the bounded sweep stops
    // below them, so only the victim-fed enumeration passes.
    let edge_fd = edge as i32;
    let high = [
        duplicate_at_or_above(&null, edge_fd),
        duplicate_at_or_above(&null, edge_fd + 40),
        duplicate_at_or_above(&null, edge_fd + 200),
    ];
    // Unsorted, with a stdio entry the closer must leave alone.
    let keep = [kept.as_raw_fd(), 1, writer.as_raw_fd()];
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            let lowered = libc::rlimit64 {
                rlim_cur: u64::from(edge),
                rlim_max: u64::from(edge),
            };
            if libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                &lowered,
                std::ptr::null::<libc::rlimit64>(),
            ) != 0
            {
                libc::_exit(120);
            }
            // Density probe: a raw open must fail with EMFILE (a hole
            // opened by parallel churn after the scan retries instead).
            const SELF_FD: &[u8; 14] = b"/proc/self/fd\0";
            let probe = libc::open(
                SELF_FD.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            let dense = i32::from(probe < 0 && last_errno() == libc::EMFILE);
            if probe >= 0 {
                libc::close(probe);
            }
            let mut report = [0i32; 65];
            report[0] = dense;
            let mut used = 1;
            let mut code = 0;
            if dense == 1 {
                // SAFETY: as above; the sweep alone cannot reach the
                // descriptors above the pinned edge, so only the
                // victim-fed enumeration passes.
                code = match close_inherited_descriptors(keep, false) {
                    Ok(()) => 0,
                    Err(errno) => errno,
                };
                for fd in 3..8192 {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 && used < report.len() {
                        report[used] = fd * 2 + i32::from(flags & libc::FD_CLOEXEC != 0);
                        used += 1;
                    }
                }
            }
            libc::write(
                writer.as_raw_fd(),
                report.as_ptr().cast(),
                used * std::mem::size_of::<i32>(),
            );
            libc::_exit(code);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "closer failed in a dense table: status {status:#x} (120 pins the child's own setrlimit)"
    );
    let report: Vec<i32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .collect();
    let (dense, entries) = report.split_first().unwrap();
    if *dense != 1 {
        return None;
    }
    let left = entries
        .iter()
        .map(|entry| (entry / 2, entry % 2 == 1))
        .collect();
    let mut expected = vec![kept.as_raw_fd(), keep[2]];
    expected.sort();
    drop((null, high));
    Some((left, expected))
}

/// A dense table under a lowered limit leaves no free number for the
/// enumeration handle itself: the closer frees one sacrificial non-keep
/// descriptor and still closes exactly. The pinned edge also sits below
/// open descriptors, so the bounded sweep alone cannot pass.
#[test]
fn the_fallback_frees_a_number_in_a_dense_table() {
    let mut held = None;
    for _ in 0..8 {
        if let Some(result) = dense_table_attempt() {
            held = Some(result);
            break;
        }
    }
    let Some((left, expected)) = held else {
        panic!("the dense-table setup never held for 8 attempts");
    };
    assert_eq!(
        left,
        expected.iter().map(|fd| (*fd, true)).collect::<Vec<_>>(),
        "the victim-fed enumeration must close exactly"
    );
}

/// Outcome of one refused-close_range fork: the filter-install errno,
/// the closer errno, the descriptors left, the expected keeps, and
/// sample unrelated numbers (proving the negative arm closed nothing).
struct RefusedCloseOutcome {
    install: i32,
    closer: i32,
    left: Vec<(i32, bool)>,
    expected: Vec<i32>,
    sample: Vec<i32>,
}

/// Forks, installs a one-rule seccomp filter failing `close_range` with
/// `refuse_errno` in the child, and runs the closer over low
/// descriptors. The child exits 0 on every reported path; install
/// failures are data, so the caller can skip when the kernel cannot
/// install filters (ENOSYS/EPERM) and fail otherwise.
fn closer_with_refused_close_range(refuse_errno: i32) -> RefusedCloseOutcome {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    let unrelated: Vec<File> = (0..3).map(|_| File::open("/dev/null").unwrap()).collect();
    // SAFETY: dup of a live descriptor returns a new owned, inheritable one.
    let kept = unsafe { OwnedFd::from_raw_fd(libc::dup(null.as_raw_fd())) };
    let trailing = File::open("/dev/null").unwrap();
    // Unsorted, with a stdio entry the closer must leave alone.
    let keep = [kept.as_raw_fd(), 1, writer.as_raw_fd()];
    let sample = vec![
        null.as_raw_fd(),
        unrelated[0].as_raw_fd(),
        trailing.as_raw_fd(),
    ];
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            // Classic BPF: A is the syscall number (seccomp_data.nr at
            // offset 0); refuse close_range, allow everything else.
            let mut filter = [
                libc::sock_filter {
                    code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                libc::sock_filter {
                    code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_close_range as u32,
                },
                libc::sock_filter {
                    code: (libc::BPF_RET | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ERRNO | refuse_errno as u32,
                },
                libc::sock_filter {
                    code: (libc::BPF_RET | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ALLOW,
                },
            ];
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            // Short-circuit: when either call fails, errno still names
            // that call (no syscall runs between it and the read).
            let prctl_ok =
                libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
            let seccomp_ok = prctl_ok
                && libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    0,
                    &program,
                ) == 0;
            let install_errno = if prctl_ok && seccomp_ok {
                0
            } else {
                last_errno()
            };
            // The report fits the whole scan range (2 header slots plus
            // every number 3..8192), so a crowded inherited table cannot
            // truncate the listing and frame a live descriptor as closed.
            const SCAN_FIRST: i32 = 3;
            const SCAN_END: i32 = 8192;
            let mut report = [0i32; 2 + (SCAN_END - SCAN_FIRST) as usize];
            report[0] = install_errno;
            let mut used = 2;
            if install_errno == 0 {
                // SAFETY: as above; every descriptor named here is live
                // or probed.
                report[1] = match close_inherited_descriptors(keep, true) {
                    Ok(()) => 0,
                    Err(errno) => errno,
                };
                for fd in SCAN_FIRST..SCAN_END {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 && used < report.len() {
                        report[used] = fd * 2 + i32::from(flags & libc::FD_CLOEXEC != 0);
                        used += 1;
                    }
                }
            } else {
                report[1] = -1;
            }
            libc::write(
                writer.as_raw_fd(),
                report.as_ptr().cast(),
                used * std::mem::size_of::<i32>(),
            );
            libc::_exit(0);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "refused-close_range child failed: status {status:#x}"
    );
    let report: Vec<i32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .collect();
    assert!(
        report.len() >= 2,
        "the child reports install and closer errnos first"
    );
    let left = report[2..]
        .iter()
        .map(|entry| (entry / 2, entry % 2 == 1))
        .collect();
    let mut expected = vec![kept.as_raw_fd(), keep[2]];
    expected.sort();
    drop((null, unrelated, trailing));
    RefusedCloseOutcome {
        install: report[0],
        closer: report[1],
        left,
        expected,
        sample,
    }
}

/// Returns false (after noting why) when the seccomp filter cannot be
/// installed here, so the refused-close_range tests skip instead of
/// failing where the kernel forbids them. The note goes to the real
/// stderr, not through `eprintln!`, which libtest captures and shows
/// only for failing tests: a skipped test passes, so a captured note
/// would hide that its coverage never ran.
fn close_range_refusal_available(install_errno: i32) -> bool {
    if install_errno == 0 {
        return true;
    }
    if install_errno == libc::ENOSYS || install_errno == libc::EPERM {
        let note = format!(
            "SKIPPED run::tests close_range refusal: this kernel cannot install the seccomp filter: {}\n",
            io::Error::from_raw_os_error(install_errno)
        );
        // Best effort: a failed note must not fail the skip itself.
        let _ = std::io::Write::write_all(&mut std::io::stderr(), note.as_bytes());
        return false;
    }
    panic!(
        "installing the close_range refusal filter failed: {}",
        io::Error::from_raw_os_error(install_errno)
    );
}

/// ENOSYS (pre-5.9) and EPERM (a seccomp denial) both engage the
/// fallback: the keep set still survives exactly, close-on-exec.
#[test]
fn the_fallback_engages_when_close_range_is_refused() {
    for refuse_errno in [libc::EPERM, libc::ENOSYS] {
        let outcome = closer_with_refused_close_range(refuse_errno);
        if !close_range_refusal_available(outcome.install) {
            return;
        }
        assert_eq!(outcome.closer, 0, "refuse errno {refuse_errno}");
        assert_eq!(
            outcome.left,
            outcome
                .expected
                .iter()
                .map(|fd| (*fd, true))
                .collect::<Vec<_>>(),
            "refuse errno {refuse_errno}"
        );
    }
}

/// Any other close_range failure is a real error, not a fallback: the
/// closer reports it and closes nothing.
#[test]
fn a_close_range_failure_other_than_enosys_or_eperm_is_an_error() {
    let outcome = closer_with_refused_close_range(libc::EINVAL);
    if !close_range_refusal_available(outcome.install) {
        return;
    }
    assert_eq!(outcome.closer, libc::EINVAL);
    for fd in outcome.sample {
        assert!(
            outcome.left.iter().any(|(open, _)| *open == fd),
            "fd {fd} was closed without the fallback: {:?}",
            outcome.left
        );
    }
}

/// The same negative arm under a crowded inherited table: hosted
/// runners hand the test dozens of descriptors, so the child report
/// must fit the whole scan range and still show every sample number.
#[test]
fn a_close_range_error_closes_nothing_under_a_crowded_table() {
    let _crowd: Vec<File> = (0..128).map(|_| File::open("/dev/null").unwrap()).collect();
    let outcome = closer_with_refused_close_range(libc::EINVAL);
    if !close_range_refusal_available(outcome.install) {
        return;
    }
    assert_eq!(outcome.closer, libc::EINVAL);
    for fd in outcome.sample {
        assert!(
            outcome.left.iter().any(|(open, _)| *open == fd),
            "fd {fd} was closed without the fallback: {:?}",
            outcome.left
        );
    }
}

/// The pre-exec child keeps exactly its two handoff pipe ends and the
/// launch file; every other inherited descriptor is closed before it
/// waits, and the command itself still starts with stdio only.
#[test]
fn an_unreleased_child_holds_only_its_handoff_descriptors() {
    let directory = tempfile::tempdir().unwrap();
    let listing = directory.path().join("fds");
    let (reader, writer) = super::pipe_pair().unwrap();
    let script = format!(
        "n=3; while [ $n -lt 1024 ]; do \
               if [ -e /proc/$$/fd/$n ]; then printf '%s ' $n >> {0}; fi; \
               n=$((n+1)); done; printf end >> {0}",
        listing.display()
    );
    let mut child = spawn("/bin/sh", &["-c", &script]);
    wait_for_session_leader(&child);

    let held = open_descriptors_above_stdio(child.pid());
    assert_eq!(held.len(), 3, "pre-exec child holds {held:?}");
    let unrelated = std::fs::read_link(format!("/proc/self/fd/{}", reader.as_raw_fd())).unwrap();
    assert!(
        held.iter().all(|(_, target)| *target != unrelated),
        "pre-exec child holds the unrelated pipe: {held:?}"
    );
    assert_eq!(
        held.iter()
            .filter(|(_, target)| target.to_string_lossy().starts_with("pipe:["))
            .count(),
        2,
        "pre-exec child keeps exactly its two handoff pipe ends: {held:?}"
    );
    // The unreleased child does not hold the unrelated pipe's write end.
    // A concurrent test's fork may hold it for the instant before its
    // own close, so wait a generous bound; the old close-on-exec-only
    // child held it until its release, which never comes here.
    drop(writer);
    let mut pollfd = libc::pollfd {
        fd: reader.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pollfd is one live entry for this call.
    assert_eq!(unsafe { libc::poll(&mut pollfd, 1, 5_000) }, 1);
    assert_ne!(pollfd.revents & libc::POLLHUP, 0, "write end still held");

    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    assert_eq!(std::fs::read_to_string(&listing).unwrap(), "end");
}

#[test]
fn exec_errno_exit_status_and_signal_status_are_exact() {
    assert_eq!(
        OwnedChild::spawn("/definitely/missing/p11scope-task7".into(), Vec::new())
            .err()
            .expect("missing executable must be refused before fork")
            .raw_os_error(),
        Some(libc::ENOENT)
    );

    let mut normal = spawn("/bin/sh", &["-c", "exit 23"]);
    normal.release().unwrap();
    assert_eq!(
        normal.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(23)
    );

    let mut signalled = spawn("/bin/sh", &["-c", "kill -TERM $$"]);
    signalled.release().unwrap();
    assert_eq!(
        signalled.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
}

#[test]
fn release_clocks_the_barrier_instant_for_prearm_proofs() {
    // The barrier-release bound for the pre-arm exactness proof: `None`
    // behind the barrier, a comparable monotonic instant after.
    let mut child = spawn("/bin/true", &[]);
    assert_eq!(child.release_ns(), None);
    child.release().unwrap();
    let release = child
        .release_ns()
        .expect("a proven release clocks its instant");
    let later = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        release <= later,
        "release {release} precedes a later read {later}"
    );
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
}

#[test]
fn owned_child_launch_errors_preserve_the_elf_reason() {
    let directory = tempfile::tempdir().unwrap();
    let x32 = [
        0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 62, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 52, 0, 32, 0, 0, 0, 40, 0, 0, 0, 0, 0,
    ];
    // Scripts spawn (pinned separately); only what is neither ELF
    // nor script refuses here, with the ELF reason intact.
    for (name, bytes) in [
        ("x32", x32.as_slice()),
        ("malformed-elf", b"\x7fELF".as_slice()),
        ("blob", b"not an executable\n".as_slice()),
    ] {
        let command = directory.path().join(name);
        std::fs::write(&command, bytes).unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
        let reason = ElfSnapshot::read(&File::open(&command).unwrap()).unwrap_err();
        if name == "x32" {
            assert!(reason.contains("x32"), "{reason}");
        }

        let error = OwnedChild::spawn(command.into_os_string(), Vec::new())
            .err()
            .expect("unsupported executable must be refused before fork");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains(&reason), "{name}: {error}");
        assert!(
            error
                .to_string()
                .contains("must be an ELF executable or a #! script"),
            "{name}: {error}"
        );
    }
}

/// A `#!` console-script entry point (the `pkcs11-check` shape:
/// executable, no extension) spawns like any program: the kernel
/// handles the shebang and the observer never rewrites the launch
/// through an interpreter.
#[test]
fn owned_child_spawns_a_console_script_like_any_program() {
    let directory = tempfile::tempdir().unwrap();
    let command = directory.path().join("probe-tool");
    std::fs::write(&command, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = OwnedChild::spawn(command.into_os_string(), Vec::new())
        .expect("a console script must spawn like any program");
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
}

/// The fail-fast name check accepts a console script: it refuses
/// only what cannot run (a snap wrapper keeps its own refusal).
#[test]
fn runnable_check_accepts_a_console_script() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("probe-tool");
    std::fs::write(&script, "#!/bin/sh\necho hello\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    check_owned_target_runnable(script.as_os_str(), &[], None)
        .expect("a console script must pass the name check");
}

/// A script swapped between the observer's check and exec is
/// refused at the barrier: the child re-verifies the path still
/// names the pinned file and runs nothing unchecked.
#[test]
fn swapped_script_is_refused_at_exec_instead_of_running_unchecked() {
    let directory = tempfile::tempdir().unwrap();
    let command = directory.path().join("probe-tool");
    std::fs::write(&command, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = OwnedChild::spawn(command.clone().into_os_string(), Vec::new())
        .expect("a console script must spawn like any program");
    // Swap the path behind the pinned descriptor while the barrier
    // holds the child: the release must refuse, never exec either file.
    let replacement = directory.path().join("replacement");
    std::fs::write(&replacement, "#!/bin/sh\nexit 3\n").unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(&replacement, &command).unwrap();
    let failure = child.release().unwrap_err();
    let ExecHandoffError::Io { phase, source } = &failure else {
        panic!("a swapped script must fail identity, not exec: {failure}");
    };
    assert_eq!(*phase, "script identity");
    assert!(
        source
            .to_string()
            .contains("the script changed between the observer's check and exec"),
        "{failure}"
    );
}

/// The barrier identity check matches the unchanged path and
/// mismatches a replacement or an in-place rewrite. A path the child
/// cannot stat reports its real errno (as execve would), never a
/// claimed script change.
#[test]
fn launch_path_check_detects_replacement_rewrite_and_removal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
    let file = File::open(&path).unwrap();
    let opened = FileIdentity::of(&file.metadata().unwrap());
    let current = CString::new(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str())).unwrap();
    assert_eq!(launch_path_check(&current, opened), None);
    // An in-place rewrite with a new size mismatches.
    std::fs::write(&path, "#!/bin/sh\nexit 0\n# padding line\n").unwrap();
    assert_eq!(
        launch_path_check(&current, opened),
        Some(SCRIPT_IDENTITY_MISMATCH)
    );
    // A replacement (new inode) mismatches.
    let swap = dir.path().join("swap");
    std::fs::write(&swap, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::rename(&swap, &path).unwrap();
    assert_eq!(
        launch_path_check(&current, opened),
        Some(SCRIPT_IDENTITY_MISMATCH)
    );
    // A removal reports the stat errno, not a script change.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(launch_path_check(&current, opened), Some(libc::ENOENT));
}

#[test]
fn release_error_defers_settlement_for_owned_cleanup() {
    let directory = tempfile::tempdir().unwrap();
    let command = directory.path().join("command");
    // Waited-child copy: this test execs `command`, and an in-process
    // copy would hold it open for writing across concurrent forks.
    copy_executable_via_waited_child(std::path::Path::new("/bin/true"), &command);
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = OwnedChild::spawn(command.clone().into_os_string(), Vec::new()).unwrap();
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o000)).unwrap();

    let failure = child.release().unwrap_err();
    let ExecHandoffError::Exec(failure) = failure else {
        panic!("actual exec failure was misclassified: {failure}");
    };
    assert_eq!(failure.errno, libc::EACCES);
    assert_eq!(failure.exit_code, 127);
    assert!(
        !child.is_reaped(),
        "run-owned release errors must wait for coordinator cleanup before settlement"
    );
}

#[test]
fn duration_handoff_stays_pending_until_finalization_commits_it() {
    let mut child = spawn("/bin/sleep", &["10"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut pending = None;
    let outcome = stage_handoff(&mut Some(child), &mut pending).unwrap();
    assert_eq!(outcome, ChildOutcome::TimedOutRunning);
    assert!(pending.is_some());
    assert!(!pending.as_ref().unwrap().handed_off);

    commit_handoff(&mut pending).unwrap();
    assert!(pending.is_none());
    unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };
}

/// Settles one observer-side end over a live released child with no
/// operator stop: the child must be handed back running, never killed.
/// Shared by the Error and LimitReached ends, which take one branch.
fn assert_observer_end_hands_off_live_child(end: CaptureEnd) {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = Some(999);
    let mut requested_kill = true;
    let mut still_running = false;
    settle_owned_child(
        &mut retained,
        end,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, None, "{end:?} must not report a status");
    assert!(still_running, "{end:?} must hand back the live child");
    assert!(!requested_kill, "{end:?} must not mark a requested kill");
    drop(retained);
    drop(pending);
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "{end:?} killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

#[test]
fn capture_error_hands_off_the_live_child_instead_of_killing_it() {
    assert_observer_end_hands_off_live_child(CaptureEnd::Error);
}

#[test]
fn limit_reached_hands_off_the_live_child_instead_of_killing_it() {
    assert_observer_end_hands_off_live_child(CaptureEnd::LimitReached);
}

/// A staged child that is still live at commit is handed back running:
/// nothing stays staged and the run reports no status.
#[test]
fn staged_handoff_commit_hands_back_the_live_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    let mut exit_code = Some(999);
    let mut still_running = false;
    let note = commit_staged_observer_handoff(
        &mut pending,
        CaptureEnd::LimitReached,
        &mut exit_code,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, None);
    assert!(still_running);
    assert!(retained.is_none());
    assert!(pending.is_none());
    assert_eq!(
        note,
        Some(format_observer_end_handoff_note(
            CaptureEnd::LimitReached,
            pid
        ))
    );
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "the staged commit killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// A staged child that exits before the commit keeps its natural exit:
/// the commit reaps it and clears the staging, so the outer commit
/// sees no spent owner to refuse.
#[test]
fn staged_handoff_commit_race_reaps_the_exit_and_clears_pending() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().still_running(),
        "the staged child never reached its exit state",
    );
    let mut exit_code = None;
    let mut still_running = true;
    let note = commit_staged_observer_handoff(
        &mut pending,
        CaptureEnd::LimitReached,
        &mut exit_code,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(note, None);
    assert_eq!(exit_code, Some(128 + libc::SIGKILL));
    assert!(!still_running);
    assert!(retained.is_none());
    assert!(
        pending.is_none(),
        "a reaped child left staged fails the outer handoff commit"
    );
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD),
        "the raced exit was not reaped"
    );
}

/// A staged duration handoff whose child is still live at the outer
/// commit is handed back running: the stored note stays for the
/// terminal print and the run reports no status.
#[test]
fn staged_duration_commit_hands_back_the_live_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    let mut handoff_note = Some(format_handoff_note(pid));
    // Dirty sentinels, like the observer twin: the live arm must
    // write the disposition itself, so these asserts prove the
    // write instead of passing on settlement-time values.
    let mut exit_code = Some(999);
    let mut still_running = false;
    commit_staged_duration_handoff(
        &mut pending,
        &mut handoff_note,
        &mut exit_code,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, None);
    assert!(still_running);
    assert!(retained.is_none());
    assert!(pending.is_none());
    assert_eq!(handoff_note, Some(format_handoff_note(pid)));
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "the duration commit killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// A staged duration handoff whose child exits after the report
/// sealed keeps the sealed handed-back disposition: the outer commit
/// reaps the zombie but records nothing over the sealed claim, so
/// the report and the exit agree. The raced exit is named with its
/// status for the terminal print instead of the live-handoff note.
#[test]
fn staged_duration_commit_after_the_seal_keeps_the_handed_back_claim() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    let mut handoff_note = Some(format_handoff_note(pid));
    let mut exit_code = None;
    let mut still_running = true;
    // The seal: exactly what the terminal evidence_for reads from
    // this staging (`child_still_running`, `handoff_child_pid`).
    let sealed_still_running = still_running;
    let sealed_handoff_pid = still_running.then_some(pid);
    assert!(sealed_still_running);
    assert_eq!(sealed_handoff_pid, Some(pid));
    // The hook: the observed program exits after the seal, before
    // the outer commit.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().still_running(),
        "the staged child never reached its exit state",
    );
    commit_staged_duration_handoff(
        &mut pending,
        &mut handoff_note,
        &mut exit_code,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(
        exit_code, None,
        "a post-seal exit must not be recorded over the sealed handed-back claim"
    );
    assert_eq!(
        still_running, sealed_still_running,
        "the report and the exit disagree on the handed-back child"
    );
    assert_eq!(still_running.then_some(pid), sealed_handoff_pid);
    assert!(retained.is_none());
    assert!(pending.is_none());
    let expected_note = format!(
        "p11scope: duration expired without --kill-on-timeout; child pid {pid} \
             exited during hand-back with status {} (the report already written lists it as handed back)",
        128 + libc::SIGKILL
    );
    assert_eq!(
        handoff_note.as_deref(),
        Some(expected_note.as_str()),
        "a post-seal exit must be named with its status, not as a live handoff"
    );
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD),
        "the raced exit was not reaped"
    );
}

/// A staged duration handoff whose child already exited is reaped
/// before the seal: the refresh records its natural status and
/// clears the staging, so the sealed report and the exit agree.
#[test]
fn staged_handoff_refresh_before_the_seal_reaps_an_exited_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().still_running(),
        "the staged child never reached its exit state",
    );
    let mut handoff_note = Some(format_handoff_note(pid));
    let mut exit_code = None;
    let mut still_running = true;
    reap_exited_staged_handoff_before_seal(
        &mut pending,
        &mut handoff_note,
        &mut exit_code,
        &mut still_running,
    );
    assert_eq!(exit_code, Some(128 + libc::SIGKILL));
    assert!(!still_running);
    assert!(retained.is_none());
    assert!(pending.is_none());
    assert_eq!(
        handoff_note, None,
        "a reaped child must not keep a live-handoff note"
    );
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD),
        "the pre-seal exit was not reaped"
    );
}

/// A staged duration handoff whose child is still live at the seal
/// is untouched by the refresh: it stays staged with its stored
/// note for the outer commit. Dirty sentinels prove the refresh
/// writes nothing on the live path.
#[test]
fn staged_handoff_refresh_before_the_seal_leaves_a_live_child_staged() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    let mut handoff_note = Some(format_handoff_note(pid));
    let mut exit_code = Some(999);
    let mut still_running = false;
    reap_exited_staged_handoff_before_seal(
        &mut pending,
        &mut handoff_note,
        &mut exit_code,
        &mut still_running,
    );
    assert_eq!(exit_code, Some(999));
    assert!(!still_running);
    assert!(retained.is_none());
    assert!(pending.is_some(), "a live child must stay staged");
    assert_eq!(handoff_note, Some(format_handoff_note(pid)));
    // Still our unreaped child, so kill(pid, 0) proves the refresh
    // left it alone.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "the pre-seal refresh killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// Observer-side settlements return the terminal handoff note for
/// their own end, so the terminal path prints the true reason: an
/// exhausted event budget must never read as an expired `--duration`.
#[test]
fn observer_end_settlements_return_their_own_handoff_note() {
    for end in [CaptureEnd::Error, CaptureEnd::LimitReached] {
        let mut child = spawn("/bin/sleep", &["30"]);
        let pid = child.pid();
        child.release().unwrap();
        let signals = SignalState::new();
        let mut retained = Some(child);
        let mut pending = None;
        let mut exit_code = Some(999);
        let mut requested_kill = true;
        let mut still_running = false;
        let note = settle_owned_child(
            &mut retained,
            end,
            true,
            false,
            &signals,
            &mut pending,
            &mut exit_code,
            &mut requested_kill,
            &mut still_running,
        )
        .unwrap();
        assert_eq!(exit_code, None, "{end:?} must not report a status");
        assert!(still_running, "{end:?} must hand back the live child");
        assert_eq!(
            note,
            Some(format_observer_end_handoff_note(end, pid)),
            "{end:?} must return its own terminal note"
        );
        if end == CaptureEnd::LimitReached {
            assert!(
                !note
                    .as_deref()
                    .unwrap_or_default()
                    .contains("duration expired"),
                "{end:?} printed the duration note: {note:?}"
            );
        }
        drop(retained);
        drop(pending);
        assert_eq!(
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
            0,
            "{end:?} killed the observed program"
        );
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
            pid as libc::pid_t
        );
    }
}

/// A `--duration` expiry without `--kill-on-timeout` stages the
/// handoff and returns the duration note for the terminal path.
#[test]
fn duration_expiry_settlement_returns_the_duration_handoff_note() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = Some(999);
    let mut requested_kill = true;
    let mut still_running = false;
    let note = settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, None);
    assert!(still_running);
    assert_eq!(note, Some(format_handoff_note(pid)));
    let mut staged = pending.take().expect("a staged running handoff");
    staged.terminate_and_reap().unwrap();
}

/// Both terminal seals (profile `run_terminal` and the trace terminal)
/// reap an already-exited staged handoff immediately before their
/// `evidence_for`, so the sealed disposition and the process exit agree.
/// A merge that drops either hook leaves a sealed handed-back claim
/// for a child that already exited.
#[test]
fn both_terminal_seals_reap_an_exited_handoff_before_evidence() {
    let hook = "reap_exited_staged_handoff_before_seal(";
    for (mode, item) in [
        ("profile", "fn capture_profile"),
        ("trace", "fn capture_trace"),
    ] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", item);
        assert_eq!(
            body.matches(hook).count(),
            1,
            "{mode}: one pre-seal reap call site"
        );
        let at = body
            .find(hook)
            .unwrap_or_else(|| panic!("{mode} terminal lost the pre-seal reap"));
        let seal = body[at..]
            .find("evidence_for(")
            .unwrap_or_else(|| panic!("{mode} terminal seal after the reap moved"));
        let between = &body[at..at + seal];
        assert!(
            !between.contains("fn ") && between.matches(';').count() <= 2,
            "{mode}: the pre-seal reap must sit immediately before evidence_for"
        );
    }
    let _ = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn reap_exited_staged_handoff_before_seal",
    );
    absent_elsewhere(
        hook,
        &["fn capture_profile", "fn capture_trace"],
        "one definition and exactly the two terminal seal call sites",
    );
}

/// Mechanical pin: every streamed `-o` write goes through the
/// write-or-recover routine, and every trace `-o` lifetime runs
/// inside the scope function. A new direct write site or a sink
/// outside the scope fails here.
#[test]
fn every_report_write_routes_through_recovery() {
    // The one streamed routine has exactly its four call sites, two
    // per pinned item; each window ends at the next site, so a
    // removed call cannot hide behind its neighbor's.
    for item in ["fn capture_profile", "fn seal_owned_handoff_profile"] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", item);
        let mut offsets: Vec<usize> = body
            .match_indices("write_streamed_report_with_recovery(")
            .map(|(offset, _)| offset)
            .filter(|offset| !body[..*offset].ends_with("fn "))
            .collect();
        assert_eq!(
            offsets.len(),
            2,
            "terminal profile+metrics and handoff profile+metrics"
        );
        offsets.push(body.len());
        for pair in offsets.windows(2) {
            let region = &body[pair[0]..pair[1]];
            let window: Vec<&str> = region.lines().take(8).collect();
            assert!(
                window
                    .iter()
                    .any(|line| line.contains("out_file") && line.contains("&streamed")),
                "a streamed site lost its routine call arguments: {}",
                window.join("\n")
            );
        }
    }
    absent_elsewhere(
        "write_streamed_report_with_recovery(",
        &["fn capture_profile", "fn seal_owned_handoff_profile"],
        "the streamed routine keeps its definition and its four call sites",
    );
    // The routine itself writes through the temp handle and recovers.
    let body = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn write_streamed_report_with_recovery",
    );
    for hook in ["write_json_report(", "recover_failed_streamed_write("] {
        assert!(
            body.contains(hook),
            "the routine lost its {hook} step: {body}"
        );
    }
    // No direct report writes bypass the routine: the only
    // `write_json_report(` callers are its definition and the
    // routine body.
    let _ = crate::test_support::split_sources::item_body("src/run.rs", "fn write_json_report");
    assert_eq!(
        body.matches("write_json_report(").count(),
        1,
        "a new direct write site must go through the routine"
    );
    absent_elsewhere(
        "write_json_report(",
        &["fn write_streamed_report_with_recovery"],
        "a new direct write site must go through the routine",
    );
    // Trace line sites: the sink constructor is private to the
    // output module, so run.rs production constructs none; both
    // `-o` lifetimes (capture-trace, handoff-trace) run inside
    // the scope function, which is the only finish owner.
    crate::test_support::split_sources::assert_absent_in_run(
        "TraceFileWriter::new(",
        "a trace sink bypasses the scope function",
    );
    for item in ["fn capture_trace", "fn seal_owned_handoff_trace"] {
        let scope = crate::test_support::split_sources::item_body("src/run.rs", item);
        assert_eq!(
            scope.matches("with_trace_file_sink(").count(),
            1,
            "capture-trace and handoff-trace scopes"
        );
        let lines: Vec<&str> = scope.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if line.contains("buffered_sink(") && !line.contains("fn buffered_sink") {
                let window = lines[index.saturating_sub(3)..lines.len().min(index + 4)].join("\n");
                assert!(
                    window.contains("with_trace_file_sink("),
                    "a trace file sink bypasses the scope function: {line}"
                );
            }
        }
        assert_eq!(
            scope.matches("buffered_sink(").count(),
            1,
            "capture-trace and handoff-trace sinks"
        );
    }
    absent_elsewhere(
        "with_trace_file_sink(",
        &["fn capture_trace", "fn seal_owned_handoff_trace"],
        "capture-trace and handoff-trace scopes",
    );
    absent_elsewhere(
        "buffered_sink(",
        &["fn capture_trace", "fn seal_owned_handoff_trace"],
        "capture-trace and handoff-trace sinks",
    );
    // Buffered report sites call the shared saver directly.
    for (file, site) in [
        ("inventory/dashboard_run.rs", "finish_output"),
        ("inventory/cbom/mod.rs", "write_sink"),
        ("inventory/diff/mod.rs", "write_report"),
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("fail_write_with_recovery"),
            "{file} {site} must save through the shared routine"
        );
    }
}

/// The shared routine recovers when temp setup fails: a
/// `/dev/full` temp fails at `set_len`, before any content write,
/// so the complete render lands in the recovery dir byte-exact
/// and the error suppresses the stdout rescue. All four streamed
/// sites call this routine.
#[test]
fn streamed_routine_recovers_when_temp_setup_fails() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("observed.json");
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    out_file.set_temp_file_for_test(std::fs::File::open("/dev/full").unwrap());
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let error = match write_streamed_report_with_recovery(out_file, &json) {
        Err(error) => error,
        Ok(_) => panic!("the /dev/full temp must fail the write"),
    };
    let text = format!("{error:#}");
    assert!(text.contains("capture saved to"), "{text}");
    assert!(
        commit_saved_to_recovery(&error),
        "a saved capture suppresses the stdout rescue: {text}"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the capture");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        serde_json::to_vec_pretty(&json).unwrap(),
        "the saved render equals the written document byte-exact"
    );
}

/// The shared routine stays plain when temp setup fails and
/// recovery is refused: the double failure names both causes with
/// `capture lost` and the rescue gate stays open.
#[test]
fn streamed_routine_setup_failure_with_refused_recovery_stays_plain() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("observed.json");
    let plant = tempfile::tempdir().unwrap();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    out_file.set_temp_file_for_test(std::fs::File::open("/dev/full").unwrap());
    let _override = crate::output::hold_recovered_override(&link);
    let error = match write_streamed_report_with_recovery(out_file, &json) {
        Err(error) => error,
        Ok(_) => panic!("the /dev/full temp must fail the write"),
    };
    let text = format!("{error:#}");
    assert!(text.contains("capture lost"), "{text}");
    assert!(
        !commit_saved_to_recovery(&error),
        "no suppression without a save: {text}"
    );
}

/// Healthy twin for the shared routine: a writable temp writes
/// through and keeps its sink for the commit, publishing the
/// exact document.
#[test]
fn streamed_routine_publishes_a_healthy_report() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("observed.json");
    let out_file = AtomicFile::create(&out_path).unwrap();
    let out_file = write_streamed_report_with_recovery(out_file, &json)
        .expect("a healthy temp writes through the routine");
    commit_streamed_report(out_file).expect("a healthy report publishes");
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(parsed["schema"], "p11scope/observed-profile/v3");
}

/// The streamed fault-point table: for N in {0, 1, middle, len-1}
/// the routine lands exactly N bytes, fails, and recovers the
/// complete emitted render byte-exact with the typed note and
/// suppression. All four streamed sites share this routine.
#[test]
fn streamed_routine_recovers_exact_bytes_at_every_fault_point() {
    let doc = serde_json::json!({
        "schema": "p11scope/observed-profile/v3",
        "n": 1,
        "pad": "0123456789abcdef".repeat(8),
    });
    let rendered = serde_json::to_vec_pretty(&doc).unwrap();
    assert!(
        rendered.len() > 8,
        "the fixture must separate all four fault points"
    );
    let middle = rendered.len() / 2;
    for n in [0usize, 1, middle, rendered.len() - 1] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let out_path = dir.path().join("observed.json");
        let recovered_parent = tempfile::tempdir().unwrap();
        let recovered_base = recovered_parent.path().join("p11scope-recovered");
        let out_file = AtomicFile::create(&out_path).unwrap();
        let _override = crate::output::hold_recovered_override(&recovered_base);
        let _arm = fault_seam::arm(n);
        let error = match write_streamed_report_with_recovery(out_file, &doc) {
            Err(error) => error,
            Ok(_) => panic!("N={n}: the armed seam must fail the write"),
        };
        let text = format!("{error:#}");
        assert!(text.contains("capture saved to"), "N={n}: {text}");
        assert!(
            commit_saved_to_recovery(&error),
            "N={n}: a saved capture suppresses the stdout rescue: {text}"
        );
        assert_eq!(
            fault_seam::emitted(),
            rendered,
            "N={n}: the seam captured the complete emitted render"
        );
        let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(saved.len(), 1, "N={n}: one fallback file holds the capture");
        assert_eq!(
            std::fs::read(&saved[0]).unwrap(),
            rendered,
            "N={n}: the saved render equals the emitted bytes byte-exact"
        );
        assert_eq!(
            fault_seam::landed(),
            n.min(rendered.len()),
            "N={n}: exactly N bytes landed before the fault"
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "N={n}: the failed temp is unlinked, no litter"
        );
    }
}

/// The trace fault-point table: for N in {0, 1, mid, len-1}
/// the seam fails the Nth handed line write (and, separately,
/// the flush), and the recovery file equals EXACTLY the byte
/// sequence handed to the sink up to the failure — the durable
/// on-disk prefix plus every accepted-but-not-durable line
/// including the in-flight one — byte for byte, with the typed
/// note. The oracle is the seam's own handed log, never stdout
/// (stdout keeps growing after the file failure). A successful
/// flush after the first line seeds a durable prefix for N>=1,
/// so N=0 covers the nothing-durable corner and the rest cover
/// prefix+tail+in-flight.
#[test]
fn trace_sink_recovers_handed_bytes_at_every_fault_point() {
    use std::io::Write as _;
    const LINES: usize = 9;
    let lines: Vec<Vec<u8>> = (0..LINES)
        .map(|i| format!("trace line {i:02} with payload padding\n").into_bytes())
        .collect();
    let middle = LINES / 2;
    for n in [0usize, 1, middle, LINES - 1] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let out_path = dir.path().join("trace.jsonl");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&out_path)
            .unwrap();
        let recovered_parent = tempfile::tempdir().unwrap();
        let recovered_base = recovered_parent.path().join("p11scope-recovered");
        let _override = crate::output::hold_recovered_override(&recovered_base);
        let mut writer =
            TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
        let _arm = fault_seam::arm_trace(fault_seam::TraceFault::WriteN(n));
        for (i, line) in lines.iter().enumerate().take(n + 1) {
            if i == n {
                let error = writer
                    .write_all(line)
                    .expect_err("write-N: the armed seam must fail this write");
                let message = error.to_string();
                assert!(message.contains("capture saved to"), "N={n}: {message}");
                assert!(message.contains("trace.jsonl"), "N={n}: {message}");
            } else {
                writer.write_all(line).expect("earlier lines buffer");
                if i == 0 {
                    writer.flush().expect("the seed flush lands a prefix");
                }
            }
        }
        let handed = fault_seam::trace_handed();
        let expected: Vec<u8> = lines.iter().take(n + 1).flatten().copied().collect();
        assert_eq!(
            handed, expected,
            "N={n}: the seam logged every handed byte including the in-flight line"
        );
        let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(saved.len(), 1, "N={n}: one fallback file holds the save");
        assert_eq!(
            std::fs::read(&saved[0]).unwrap(),
            handed,
            "N={n}: durable prefix + tail + in-flight, byte-exact"
        );
        // The stream ends failed: finish anyway, so the drop
        // guard sees an explicit end, not an abandoned stream.
        let _ = writer.finish();
    }
    // The flush row: every line accepted, the flush itself fails.
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&out_path)
        .unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    let _arm = fault_seam::arm_trace(fault_seam::TraceFault::FlushN(0));
    for line in &lines {
        writer.write_all(line).expect("flush-row lines buffer");
    }
    let error = writer
        .flush()
        .expect_err("the armed seam must fail the flush");
    let message = error.to_string();
    assert!(message.contains("capture saved to"), "flush: {message}");
    let handed = fault_seam::trace_handed();
    let expected: Vec<u8> = lines.iter().flatten().copied().collect();
    assert_eq!(handed, expected, "flush: the seam logged every line");
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "flush: one fallback file holds the save");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        handed,
        "flush: every accepted line lands, byte-exact"
    );
    let _ = writer.finish();
}

/// A real (non-seam) write failure also saves the rejected
/// in-flight input: a single write larger than the buffer
/// bypasses it, so the syscall fails with the whole input in
/// flight. A read-only handle fails deterministically and
/// unprivileged.
#[test]
fn trace_file_writer_saves_in_flight_input_on_a_real_write_failure() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    std::fs::write(&out_path, b"line1\n").unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let file = std::fs::File::open(&out_path).unwrap();
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    let big = vec![b'x'; 9000];
    let error = writer
        .write_all(&big)
        .expect_err("the read-only file fails the bypass write");
    let message = error.to_string();
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the save");
    let mut expected = b"line1\n".to_vec();
    expected.extend_from_slice(&big);
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        expected,
        "on-disk prefix plus the rejected in-flight input"
    );
    let _ = writer.finish();
}

/// A failing trace file saves its partial prefix with the typed
/// note: on-disk bytes plus the unflushed tail land in the
/// recovery dir, and the returned error of the same kind carries
/// the standard line. A read-only handle fails writes while
/// staying readable, deterministically and unprivileged.
#[test]
fn trace_file_writer_saves_the_partial_prefix_with_the_typed_note() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    std::fs::write(&out_path, b"line1\n").unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let file = std::fs::File::open(&out_path).unwrap();
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    writer.write_all(b"line2\n").expect("the tail buffers");
    let error = writer
        .flush()
        .expect_err("the read-only file fails the flush");
    let probe = std::io::Error::from_raw_os_error(libc::EBADF);
    assert_eq!(error.kind(), probe.kind(), "the kind survives the note");
    let message = error.to_string();
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    assert!(
        message.contains("Bad file descriptor"),
        "the saved cause is the raw I/O text (the stage label stays with the caller): {message}"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the prefix");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        b"line1\nline2\n",
        "on-disk prefix plus unflushed tail"
    );
    let _ = writer.finish();
}

/// Only the first trace file failure saves: later failures return
/// their own cause unchanged, with no second save and no second
/// note.
#[test]
fn trace_file_writer_saves_once_then_returns_plain_causes() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    std::fs::write(&out_path, b"line1\n").unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let file = std::fs::File::open(&out_path).unwrap();
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    writer.write_all(b"line2\n").expect("the tail buffers");
    let first = writer.flush().expect_err("the read-only file fails");
    assert!(
        first.to_string().contains("capture saved to"),
        "the first failure carries the note"
    );
    let second = writer.flush().expect_err("the file stays broken");
    assert!(
        !second.to_string().contains("capture saved to"),
        "no second note: {second}"
    );
    let saved = std::fs::read_dir(&recovered_base).unwrap().count();
    assert_eq!(saved, 1, "one fallback file holds the prefix");
    let _ = writer.finish();
}

/// When the live trace file cannot even be re-read, the save is
/// attempted and honestly reports the loss: `capture lost` with
/// both causes, and the standard empty-base residue of a double
/// failure. (`O_PATH` reads and writes both fail, deterministically
/// and unprivileged.)
#[test]
fn trace_file_writer_without_a_readable_prefix_reports_capture_lost() {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    std::fs::write(&out_path, b"line1\n").unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(&out_path)
        .unwrap();
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    writer.write_all(b"line2\n").expect("the tail buffers");
    let error = writer.flush().expect_err("the O_PATH file fails");
    let message = error.to_string();
    assert!(message.contains("capture lost"), "{message}");
    assert!(
        !message.contains("capture saved to"),
        "no save claimed without readable bytes: {message}"
    );
    assert_eq!(
        std::fs::read_dir(&recovered_base).unwrap().count(),
        0,
        "the failed save leaves the base empty"
    );
    let _ = writer.finish();
}

/// The owned-run terminal block prints the note the settlement stored
/// when it committed the handoff — never a reason text formatted at
/// the terminal site, which cannot know which end handed the child
/// back.
#[test]
fn terminal_handoff_prints_the_settlement_stored_note() {
    let owned =
        crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner_with_host");
    let terminal = owned
        .split_once("// Still exit 0 — a deliberate handoff is observer success.")
        .expect("terminal handoff block moved")
        .1
        .split_once("Ok(OwnedRunOutcome {")
        .expect("terminal handoff block end moved")
        .0;
    assert!(
        terminal.contains("emit_stored_handoff_note(&mut owned)"),
        "the terminal handoff note must come from the settlement"
    );
    assert!(
        !terminal.contains("format_handoff_note("),
        "the terminal path must not format its own handoff note"
    );
}

/// An error-end settlement hands a live child back and stores its
/// note; the print helper yields that note exactly once (the failed-
/// loop seal and the quiesce-error settle both rely on it).
#[test]
fn an_error_end_handoff_names_its_live_child_once() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    let mut note = settle_owned_child(
        &mut retained,
        CaptureEnd::Error,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert!(still_running, "the live child is handed back");
    assert!(pending.is_none(), "an error-end handoff commits at once");
    assert_eq!(
        take_committed_handoff_note(&pending, &mut note),
        Some(format_observer_end_handoff_note(CaptureEnd::Error, pid))
    );
    assert_eq!(
        take_committed_handoff_note(&pending, &mut note),
        None,
        "a committed handoff prints at most once"
    );
    // SAFETY: signaling and reaping the exact handed-back child only.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// A duration handoff is only staged at settlement: no note prints
/// until it is handed back (its outer commit, or an error-return
/// abort that hands it back), and an abort that reaps it instead
/// drops the note, so stderr never claims a handback that did not
/// happen.
#[test]
fn a_staged_duration_handoff_prints_nothing_until_committed() {
    let mut child = spawn("/bin/sleep", &["30"]);
    child.release().unwrap();
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    let mut note = settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert!(pending.is_some(), "a duration handoff stays staged");
    assert!(note.is_some(), "the staged note is stored");
    assert_eq!(take_committed_handoff_note(&pending, &mut note), None);
    assert!(note.is_some(), "the note waits for the commit");
    pending.take().unwrap().terminate_and_reap().unwrap();
}

/// Aborting a staged duration handoff reports what it did: a live
/// staged child is handed back (`true`), a staged child that exited
/// before the abort is reaped and reported as not handed back
/// (`false`), and an empty slot reports `false`.
#[test]
fn aborting_a_staged_handoff_reports_whether_it_handed_back() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut Some(child), &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert!(
        abort_pending_handoff(&mut pending).unwrap(),
        "a live child is handed back"
    );
    assert!(pending.is_none());
    // SAFETY: signaling and reaping the exact handed-back child only.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
    assert!(
        !abort_pending_handoff(&mut pending).unwrap(),
        "nothing staged"
    );

    // A staged child that exits before the abort is reaped, never
    // reported as handed back live.
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    assert_eq!(
        stage_handoff(&mut Some(child), &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    // SAFETY: signaling the exact staged child only; the abort reaps it.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().still_running(),
        "the staged child never died",
    );
    assert!(
        !abort_pending_handoff(&mut pending).unwrap(),
        "an exited staged child is reaped, not handed back"
    );
    assert!(pending.is_none(), "the reaped child leaves the slot");
    // SAFETY: probing the exact pid; the abort already reaped it.
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) },
        -1,
        "the abort left the exited staged child unreaped"
    );
}

/// The exit-1 flag follows the settlement it reads: only a capture
/// error that handed a live child back sets it. Settlement returns a
/// note exactly for a live handback, so the setter's inputs are
/// driven here for a live and an exited child on both observer-side
/// ends, and the setter and the abort's note clearing are pinned to
/// their exact predicates.
#[test]
fn the_error_handoff_flag_and_abort_note_follow_the_settlement() {
    for end in [CaptureEnd::Error, CaptureEnd::LimitReached] {
        for live in [true, false] {
            let case = format!("{end:?}/live={live}");
            let mut child = spawn("/bin/sleep", &["30"]);
            let pid = child.pid();
            child.release().unwrap();
            wait_until(
                || child.exec_confirmed || !child.still_running(),
                "exec never confirmed",
            );
            if !live {
                // SAFETY: signaling the exact owned child only.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
                wait_until(|| !child.still_running(), "the child never died");
            }
            let signals = SignalState::new();
            let mut retained = Some(child);
            let mut pending = None;
            let mut exit_code = None;
            let mut requested_kill = false;
            let mut still_running = false;
            let note = settle_owned_child(
                &mut retained,
                end,
                true,
                false,
                &signals,
                &mut pending,
                &mut exit_code,
                &mut requested_kill,
                &mut still_running,
            )
            .unwrap();
            let error_handoff = end == CaptureEnd::Error && note.is_some();
            assert_eq!(note.is_some(), live, "{case}: a note means a live handback");
            assert_eq!(still_running, live, "{case}");
            assert_eq!(
                error_handoff,
                end == CaptureEnd::Error && live,
                "{case}: only a capture error that handed back exits 1"
            );
            if live {
                // SAFETY: signaling and reaping the exact handed-back child.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
                let mut status = 0;
                assert_eq!(
                    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                    pid as libc::pid_t,
                    "{case}"
                );
            } else {
                assert_eq!(exit_code, Some(128 + libc::SIGKILL), "{case}");
            }
        }
    }
    let finish = crate::test_support::split_sources::item_body("src/run.rs", "Owned::finish");
    assert_eq!(
        finish
            .matches("self.error_handoff = end == CaptureEnd::Error && note.is_some();")
            .count(),
        1,
        "the setter must read exactly the settlement predicate driven above"
    );
    absent_elsewhere(
        "self.error_handoff = end",
        &["Owned::finish"],
        "the setter must read exactly the settlement predicate driven above",
    );
    let abort =
        crate::test_support::split_sources::item_body("src/run.rs", "fn abort_pending_and_name");
    let clear = abort
        .find(
            "if had_pending && !matches!(aborted, Ok(true)) {\n        owned.handoff_note = None;",
        )
        .expect("a staged child the abort did not hand back drops its note");
    let emit = abort
        .find("emit_stored_handoff_note(owned);")
        .expect("the abort names what survived");
    assert!(clear < emit, "the note is dropped before it can print");
}

/// A handed-back child after a capture error is an observer failure:
/// exit 1, whatever the child's own (absent) status says.
#[test]
fn an_error_handoff_exits_one() {
    let outcome = OwnedRunOutcome {
        child_exit_code: None,
        requested_timeout_kill: false,
        child_still_running: true,
        child_pid: 4242,
        error_handoff: true,
        evidence: render::tests::evidence(),
    };
    assert_eq!(outcome.exit_code(), 1);
}

/// A started command the run neither reaped nor handed off is named;
/// once reaped it is not.
#[test]
fn an_unsettled_started_child_is_named() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    wait_until(
        || child.exec_confirmed || !child.still_running(),
        "exec never confirmed",
    );
    let note = unsettled_child_note(&child).expect("a live started child is named");
    assert!(note.contains(&format!("pid {pid}")), "{note}");
    child.terminate_and_reap().unwrap();
    assert_eq!(unsettled_child_note(&child), None);
}

/// Every error return after the capture loop names a child it hands
/// back: the abort of a staged duration handoff and an already
/// committed observer-end handoff both print through one helper on
/// both error closures; a handed-back child after a capture error
/// exits 1; and a released child the run neither reaped nor handed
/// off is named when the run's state is dropped on an error return.
#[test]
fn error_returns_name_every_handed_back_child() {
    use crate::test_support::split_sources as ss;
    let owned = ss::item_body("src/run.rs", "fn run_owned_inner_with_host");
    let after_loop = owned
        .split_once("let evidence = run_loop(")
        .expect("run_owned's capture loop")
        .1
        .split_once("// A signalled death is reported as one.")
        .unwrap()
        .0;
    assert_eq!(
        after_loop
            .matches("abort_pending_and_name(&mut owned)")
            .count(),
        2,
        "both error closures abort through the naming helper"
    );
    let _ = ss::item_body("src/run.rs", "fn abort_pending_handoff");
    let exit = ss::item_body("src/run.rs", "OwnedRunOutcome::exit_code");
    assert!(
        exit.contains("self.error_handoff"),
        "a handed-back child after a capture error exits 1"
    );
    let drop_owned = ss::item_body("src/run.rs", "Owned::drop");
    assert!(
        drop_owned.contains("unsettled_child_note"),
        "dropping the run state names an unsettled child"
    );
}

/// Every settlement that can commit a handoff names the survivor on
/// stderr exactly once: the stored note is taken by one helper, which
/// the error paths, both quiesce-error settle closures, an error-end
/// loop settlement and the terminal block all call. No site reads the
/// note directly, so none can drop or repeat it.
#[test]
fn every_handoff_settlement_prints_the_stored_note_once() {
    let take = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn take_committed_handoff_note",
    );
    assert_eq!(
        take.matches("handoff_note.take()").count(),
        1,
        "one helper takes the stored note"
    );
    absent_elsewhere(
        "handoff_note.take()",
        &["fn take_committed_handoff_note"],
        "one helper takes the stored note",
    );
    crate::test_support::split_sources::assert_absent_in_run(
        "handoff_note.as_deref()",
        "no site reads the stored note directly",
    );
    for item in ["fn capture_profile", "fn capture_trace"] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", item);
        let mut quiesce_sites = 0;
        for call in body.split("finish_quiesce_error(").skip(1) {
            if call.starts_with("\n") {
                quiesce_sites += 1;
                let head: String = call.chars().take(700).collect();
                assert!(
                    head.contains("emit_stored_handoff_note(owned)"),
                    "a quiesce-error settle closure must name its survivor: {head}"
                );
            }
        }
        assert_eq!(quiesce_sites, 1, "profile and trace quiesce-error sites");
    }
    let settle_loop =
        crate::test_support::split_sources::item_body("src/run.rs", "fn finish_capture_loop");
    assert!(
        settle_loop.contains("if end == CaptureEnd::Error"),
        "an error end settled by the loop names its survivor at settlement"
    );
    assert!(settle_loop.contains("emit_stored_handoff_note(owned)"));
}

/// The SIGKILL probe can never leave its sleeper behind: a guard armed
/// as soon as the orphan's pid is known kills and reaps it on every
/// exit path, panics included, and the fixture expires on its own if
/// the whole test binary is killed.
#[test]
fn sigkill_probe_cleans_up_its_orphan_on_every_exit_path() {
    let probe = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn sigkill_of_the_observer_resumes_a_stopped_owned_child",
    );
    let read = probe.find("let orphan = u32::from_ne_bytes(pid);").unwrap();
    let guard = probe
        .find("let mut orphan_guard = ChildKillGuard::new(orphan as libc::pid_t);")
        .expect("the probe arms a kill guard for its orphan");
    assert!(guard > read, "the guard is armed once the pid is known");
    assert!(
        probe[read..guard].lines().count() <= 3,
        "nothing may panic between learning the pid and arming the guard"
    );
    assert!(
        probe.contains("build_bounded_sleeper(fixture_dir.path(), 120)"),
        "the probe fixture expires on its own"
    );
}

/// A stop the operator requested still settles through the signal path
/// on an observer-side end: the forwarded signal reaches the child.
#[test]
fn capture_error_with_operator_stop_still_forwards_the_signal() {
    let mut child = spawn("/bin/sleep", &["30"]);
    child.release().unwrap();
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = true;
    settle_owned_child(
        &mut retained,
        CaptureEnd::Error,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(128 + libc::SIGTERM));
    assert!(!still_running);
    assert!(!requested_kill);
}

/// A child that already exited keeps its own status on an observer-side
/// end: the settlement reaps, it never signals.
#[test]
fn capture_error_reaps_an_already_exited_child() {
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    wait_until(
        || !child.still_running(),
        "the true child never exited on its own",
    );
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = true;
    settle_owned_child(
        &mut retained,
        CaptureEnd::Error,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(0));
    assert!(!still_running);
    assert!(!requested_kill);
}

/// An observer-side end over a child still behind its pre-exec
/// barrier kills it where it stands: the command never ran, so there
/// is nothing to hand back and nothing is ever staged.
#[test]
fn capture_error_kills_an_unreleased_child_where_it_stands() {
    let child = spawn("/bin/sleep", &["30"]);
    wait_for_session_leader(&child);
    // NOTE: deliberately unreleased.
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = true;
    let note = settle_owned_child(
        &mut retained,
        CaptureEnd::Error,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(note, None);
    assert_eq!(exit_code, Some(128 + libc::SIGKILL));
    assert!(!still_running);
    assert!(!requested_kill);
    assert!(pending.is_none());
    let child = retained.as_ref().expect("the settled child");
    assert!(child.is_reaped(), "a pre-exec kill must be reaped");
}

/// Dropping a released child detaches it without killing: the panic path
/// leaves the observed program running for init to adopt.
#[test]
fn dropping_a_released_child_leaves_it_running() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    drop(child);
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "dropping the owner killed the released command"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// Dropping a released child the pause holds stopped resumes it
/// before detaching: the survivor is never left in T.
#[test]
fn dropping_a_stopped_released_child_resumes_it() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the released child never stopped",
    );
    drop(child);
    wait_until(
        || child_stat_state(pid) != Some('T'),
        "dropping the owner left the released command stopped",
    );
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "dropping the owner killed the released command"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// A pre-exec child never ran the command: dropping it still kills it
/// where it stands, so nothing can release it late.
#[test]
fn dropping_an_unreleased_child_still_kills_it_where_it_stands() {
    let child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    wait_for_session_leader(&child);
    drop(child);
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

/// A terminal failure hands a live staged child back instead of killing
/// it: the observed program outlives the failed capture.
#[test]
fn terminal_failure_hands_off_a_live_staged_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut Some(child), &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );

    let error = combine_handoff_failure(
        anyhow!("terminal failed"),
        abort_pending_handoff(&mut pending).map(|_| ()),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("terminal failed"), "{rendered}");
    assert!(pending.is_none(), "pending handoff was not settled");

    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "aborting the handoff killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );

    let synthetic = combine_handoff_failure(
        anyhow!("commit failed"),
        Err(anyhow!("aborting pending handoff failed")),
    );
    let synthetic_rendered = format!("{synthetic:#}");
    assert!(
        synthetic_rendered.contains("commit failed"),
        "{synthetic_rendered}"
    );
    assert!(
        synthetic_rendered.contains("aborting pending handoff failed"),
        "{synthetic_rendered}"
    );
}

/// A staged child that exited on its own is reaped, never signalled.
#[test]
fn terminal_failure_reaps_an_exited_staged_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut Some(child), &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().pin.still_the_same(),
        "the staged child never died from the direct kill",
    );

    let error = combine_handoff_failure(
        anyhow!("terminal failed"),
        abort_pending_handoff(&mut pending).map(|_| ()),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("terminal failed"), "{rendered}");
    assert!(pending.is_none(), "pending handoff was not settled");

    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

/// The probe reports its own parent-death signal, then sleeps so the
/// parent can settle it. Written inline like the backend.c precedent.
const PARENT_DEATH_PROBE_C: &str = r#"
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>
#ifndef PR_GET_PDEATHSIG
#define PR_GET_PDEATHSIG 2
#endif
int main(int argc, char **argv) {
    int signal_number = -1;
    if (argc != 2) return 4;
    if (prctl(PR_GET_PDEATHSIG, &signal_number) != 0) return 2;
    FILE *stream = fopen(argv[1], "w");
    if (stream == 0) return 3;
    if (fprintf(stream, "%d\n", signal_number) < 0) return 3;
    if (fclose(stream) != 0) return 3;
    sleep(30);
    return 0;
}
"#;

/// Compiles the parent-death probe and spawns it with or without the
/// test-only SIGKILL arm, returning the signal it reports for itself.
fn probe_parent_death_signal(production: bool) -> i32 {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("pdeathsig_probe.c");
    let binary = directory.path().join("pdeathsig_probe");
    let report = directory.path().join("pdeathsig.report");
    std::fs::write(&source, PARENT_DEATH_PROBE_C).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O2", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&binary)
            .arg(&source)
            .status()
            .unwrap()
            .success(),
        "the parent-death probe did not compile"
    );
    let mut child = if production {
        spawn_with_production_parent_death(
            binary.into_os_string(),
            vec![report.clone().into_os_string()],
        )
        .unwrap()
    } else {
        OwnedChild::spawn(
            binary.into_os_string(),
            vec![report.clone().into_os_string()],
        )
        .unwrap()
    };
    child.release().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let reported = loop {
        if let Ok(text) = std::fs::read_to_string(&report)
            && !text.trim().is_empty()
        {
            break text.trim().to_string();
        }
        assert!(
            Instant::now() < deadline,
            "the probe never reported its parent-death signal"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    child.terminate_and_reap().unwrap();
    reported.parse().unwrap()
}

/// The production spawn arms SIGCONT: a pause-held child resumes when
/// the observer dies, and a running child never notices.
#[test]
fn production_parent_death_signal_is_sigcont() {
    assert_eq!(probe_parent_death_signal(true), libc::SIGCONT);
}

/// Control: the test-only arm stays SIGKILL, so abrupt test deaths
/// still clean up their fixtures.
#[test]
fn test_parent_death_signal_stays_sigkill() {
    assert_eq!(probe_parent_death_signal(false), libc::SIGKILL);
}

#[test]
fn root_fence_seed_requires_exact_owner_and_reap_and_retains_until_abort() {
    let domain = crate::events::EventsDomain::test_standin(88);
    let mut child = Some(spawn("/bin/true", &[]));
    let weak = std::sync::Arc::downgrade(&child.as_ref().unwrap().pin);
    let mut seed = Some(crate::attach::RootSeed::test_acknowledgement(
        child.as_ref().unwrap(),
        domain,
    ));
    assert!(
        OriginalRootExit::take(&mut child, &mut seed)
            .unwrap()
            .is_none()
    );
    let mut other = Some(spawn("/bin/true", &[]));
    assert!(OriginalRootExit::take(&mut other, &mut seed).is_err());
    child.as_mut().unwrap().release().unwrap();
    assert!(
        child
            .as_ref()
            .unwrap()
            .pin()
            .wait_ready(Some(Duration::from_secs(1)))
            .unwrap()
    );
    assert!(
        OriginalRootExit::take(&mut child, &mut seed)
            .unwrap()
            .is_none(),
        "readiness before the exact reap must not mint the witness"
    );
    child.as_mut().unwrap().terminate_and_reap().unwrap();
    let mut code = None;
    let mut running = true;
    let error = record_settlement_result(
        child.as_ref().unwrap(),
        Err(anyhow!("group-signaling failed")),
        &mut code,
        &mut running,
    )
    .unwrap_err();
    assert!(error.to_string().contains("group-signaling failed"));
    assert!(code.is_some());
    assert!(!running);
    let exit = OriginalRootExit::take(&mut child, &mut seed)
        .unwrap()
        .unwrap();
    assert!(child.is_none() && seed.is_none());
    assert!(weak.upgrade().is_some());
    drop(exit);
    assert!(weak.upgrade().is_none());
}

#[test]
fn root_fence_live_handoff_and_unseeded_reap_have_no_witness() {
    let mut child = Some(spawn("/bin/sleep", &["10"]));
    let mut seed = Some(crate::attach::RootSeed::test_acknowledgement(
        child.as_ref().unwrap(),
        crate::events::EventsDomain::test_standin(90),
    ));
    child.as_mut().unwrap().release().unwrap();
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut child, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert!(
        OriginalRootExit::take(&mut child, &mut seed)
            .unwrap()
            .is_none()
    );
    assert!(pending.as_ref().unwrap().still_running());
    let mut child = Some(spawn("/bin/true", &[]));
    child.as_mut().unwrap().terminate_and_reap().unwrap();
    assert!(
        OriginalRootExit::take(&mut child, &mut None)
            .unwrap()
            .is_none()
    );
    assert!(child.as_ref().unwrap().is_reaped());
}

#[test]
fn root_fence_proc_fallback_refuses_and_completed_token_retains_owner() {
    let domain = crate::events::EventsDomain::test_standin(91);
    let mut child = Some(spawn("/bin/true", &[]));
    child.as_mut().unwrap().terminate_and_reap().unwrap();
    let original = child.as_ref().unwrap().pin.clone();
    child.as_mut().unwrap().pin =
        std::sync::Arc::new(PidPin::test_proc_only(child.as_ref().unwrap().pid()));
    let mut seed = Some(crate::attach::RootSeed::test_acknowledgement(
        child.as_ref().unwrap(),
        domain.clone(),
    ));
    assert!(OriginalRootExit::take(&mut child, &mut seed).is_err());
    child.as_mut().unwrap().pin = original;
    let weak = std::sync::Arc::downgrade(&child.as_ref().unwrap().pin);
    let mut seed = Some(crate::attach::RootSeed::test_acknowledgement(
        child.as_ref().unwrap(),
        domain.clone(),
    ));
    let exit = OriginalRootExit::take(&mut child, &mut seed)
        .unwrap()
        .unwrap();
    let mut tail = crate::events::OwnedRootTail::new(exit, Instant::now() + Duration::from_secs(1));
    let mut drain =
        crate::events::EventDrain::over_domain(crate::events::root_fence_tests::source([]), domain);
    drain.begin_root_tail(&mut tail).unwrap();
    drain.poll_root_tail(&mut tail, 1, |_| Ok(())).unwrap();
    let completed = tail.complete().unwrap();
    drop(drain);
    assert!(weak.upgrade().is_some());
    drop(completed);
    assert!(weak.upgrade().is_none());
}

#[test]
fn root_fence_settlement_retains_original_owner_after_exact_reap() {
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    let fd = child.pin().pidfd().unwrap().as_raw_fd();
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut running = false;
    let mut retained = Some(child);
    settle_owned_child(
        &mut retained,
        CaptureEnd::TargetExit,
        true,
        true,
        &SignalState::new(),
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut running,
    )
    .unwrap();
    assert!(exit_code.is_some());
    // Only lifetime observation of this test's own original descriptor.
    assert_ne!(
        unsafe { libc::fcntl(fd, libc::F_GETFD) },
        -1,
        "settlement dropped the original owner before its EVENTS fence"
    );
}

/// An unreadable exit observation at finish invalidates the selection
/// coverage instead of failing the run: only a proven exit after a
/// target end closes coverage naturally, and an `Interrupted` poll
/// from a second signal must not veto the report teardown owes.
#[test]
fn finish_observation_failure_invalidates_coverage_without_vetoing_finish() {
    assert!(finish_observation_natural_exit(
        CaptureEnd::TargetExit,
        Ok(true)
    ));
    for end in [
        CaptureEnd::Signal,
        CaptureEnd::DurationExpired,
        CaptureEnd::LimitReached,
        CaptureEnd::Error,
    ] {
        assert!(
            !finish_observation_natural_exit(end, Ok(true)),
            "only a target end closes coverage naturally: {end:?}"
        );
    }
    assert!(!finish_observation_natural_exit(
        CaptureEnd::TargetExit,
        Ok(false)
    ));
    for observation in [
        "cannot check whether original pid 7 exited: Interrupted system call (os error 4)",
        "original pidfd poll failed: revents=0x18",
    ] {
        assert!(
            !finish_observation_natural_exit(CaptureEnd::TargetExit, Err(observation.to_string())),
            "an unreadable pin proves no exit: {observation}"
        );
    }
}

#[test]
fn owned_disposition_records_every_capture_end_state() {
    let cases = [
        (
            "/bin/true",
            CaptureEnd::TargetExit,
            true,
            false,
            None,
            Some(0),
        ),
        (
            "/bin/sleep",
            CaptureEnd::Signal,
            true,
            false,
            Some(libc::SIGTERM),
            Some(128 + libc::SIGTERM),
        ),
        (
            "/bin/sleep",
            CaptureEnd::LimitReached,
            true,
            false,
            None,
            None,
        ),
        ("/bin/sleep", CaptureEnd::Error, true, false, None, None),
        (
            "/bin/sleep",
            CaptureEnd::DurationExpired,
            true,
            false,
            None,
            None,
        ),
        // A failed pause cleanup is an observer failure: without
        // --kill-on-timeout an expired duration hands the live child
        // back like any observer-side end, never kills it.
        (
            "/bin/sleep",
            CaptureEnd::DurationExpired,
            false,
            false,
            None,
            None,
        ),
        // With --kill-on-timeout the requested kill still lands,
        // whether or not the pause cleanup succeeded.
        (
            "/bin/sleep",
            CaptureEnd::DurationExpired,
            false,
            true,
            None,
            Some(128 + libc::SIGTERM),
        ),
        (
            "/bin/sleep",
            CaptureEnd::DurationExpired,
            true,
            true,
            None,
            Some(128 + libc::SIGTERM),
        ),
    ];

    for (program, end, cleanup_ok, kill_on_timeout, signal, expected_exit) in cases {
        let mut args = Vec::new();
        if program == "/bin/sleep" {
            args.push("10".to_string());
        }
        let mut child = spawn(
            program,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let pid = child.pid();
        child.release().unwrap();
        if end == CaptureEnd::TargetExit {
            wait_until(
                || !child.still_running(),
                "target fixture never reached its exit state",
            );
        }
        let signals = SignalState::new();
        if let Some(signal) = signal {
            signals.observe(signal);
        }
        let mut pending = None;
        let mut exit_code = None;
        let mut requested_kill = false;
        let mut still_running = false;
        let mut retained = Some(child);
        settle_owned_child(
            &mut retained,
            end,
            cleanup_ok,
            kill_on_timeout,
            &signals,
            &mut pending,
            &mut exit_code,
            &mut requested_kill,
            &mut still_running,
        )
        .unwrap();
        assert_eq!(exit_code, expected_exit, "{program} {end:?}");
        assert_eq!(still_running, expected_exit.is_none(), "{program} {end:?}");
        assert_eq!(
            pending.is_some(),
            end == CaptureEnd::DurationExpired && cleanup_ok && !kill_on_timeout
        );
        if let Some(mut pending) = pending {
            assert!(pending.still_running());
            assert_eq!(pending.pid(), pid);
            pending.terminate_and_reap().unwrap();
        } else if still_running {
            // A committed handoff is no longer owned: settle the
            // survivor by PID so no case leaks a live sleeper.
            assert_eq!(
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
                0,
                "{program} {end:?}"
            );
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                pid as libc::pid_t,
                "{program} {end:?}"
            );
        }
    }
}

/// A requested timeout kill of a live child is a normal end: the
/// settlement marks it so the run exits 0, while the child's own
/// signal status stays exact for the death note. A child that
/// already exited keeps its own status unmarked.
#[test]
fn requested_timeout_kill_marks_a_live_child_reaped_by_signal() {
    let signals = SignalState::new();
    // Live sleeper, timeout expiry with the kill requested: marked.
    let mut child = spawn("/bin/sleep", &["10"]);
    child.release().unwrap();
    assert!(child.still_running());
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        true,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(128 + libc::SIGTERM));
    assert!(!still_running);
    assert!(
        requested_kill,
        "a requested kill of a live child must be marked"
    );
    // Exited child, same end: its own status, unmarked.
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    wait_until(
        || !child.still_running(),
        "target fixture never reached its exit state",
    );
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        true,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(0));
    assert!(!still_running);
    assert!(
        !requested_kill,
        "a child that exited on its own keeps its status unmarked"
    );
}

/// A child that answers the timeout SIGTERM by voluntarily exiting
/// with a high status keeps its own status unmarked: only a death
/// by the observer's signal is a requested kill, never a voluntary
/// exit, however high its code.
#[test]
fn requested_timeout_kill_must_not_claim_a_voluntary_high_exit() {
    let signals = SignalState::new();
    let mut child = spawn("/bin/sh", &["-c", "trap 'exit 200' TERM; sleep 10"]);
    child.release().unwrap();
    // Let the shell install its TERM trap and start sleeping, so the
    // timeout SIGTERM below answers with a voluntary exit, not a race
    // against startup.
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.still_running());
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        true,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(200));
    assert!(!still_running);
    assert!(
        !requested_kill,
        "a voluntary exit keeps its status unmarked even above 128"
    );
}

/// A child killed from outside the observer keeps its real signal
/// status unmarked: an external SIGKILL stays exit 137 and an
/// external SIGTERM stays exit 143, neither claimed as a requested
/// timeout kill. The initial probe reaps both before the observer
/// sends any signal of its own.
#[test]
fn requested_timeout_kill_must_not_claim_an_externally_killed_child() {
    for (signal, want) in [
        (libc::SIGKILL, 128 + libc::SIGKILL),
        (libc::SIGTERM, 128 + libc::SIGTERM),
    ] {
        let signals = SignalState::new();
        let mut child = spawn("/bin/sleep", &["10"]);
        let pid = child.pid();
        child.release().unwrap();
        assert!(child.still_running());
        // SAFETY: signals the exact owned child only, from outside
        // the observer's own settlement path; the pid cannot be
        // reused while the child is unreaped.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, signal) }, 0);
        wait_until(
            || !child.still_running(),
            "externally killed fixture never reported dead",
        );
        let mut retained = Some(child);
        let mut pending = None;
        let mut exit_code = None;
        let mut requested_kill = false;
        let mut still_running = false;
        settle_owned_child(
            &mut retained,
            CaptureEnd::DurationExpired,
            true,
            true,
            &signals,
            &mut pending,
            &mut exit_code,
            &mut requested_kill,
            &mut still_running,
        )
        .unwrap();
        assert_eq!(exit_code, Some(want));
        assert!(!still_running);
        assert!(
            !requested_kill,
            "an external signal death keeps its status unmarked"
        );
    }
}

/// The run's process exit code: a requested timeout kill and a
/// handed-back child are observer success; otherwise the child's
/// own status, as a shell would report it.
#[test]
fn run_exit_code_maps_requested_kills_and_handoffs_to_success() {
    let outcome = |child_exit_code: Option<i32>, requested_timeout_kill: bool| OwnedRunOutcome {
        child_exit_code,
        requested_timeout_kill,
        child_still_running: child_exit_code.is_none(),
        child_pid: 4242,
        error_handoff: false,
        evidence: render::tests::evidence(),
    };
    assert_eq!(
        outcome(Some(128 + libc::SIGTERM), true).exit_code(),
        0,
        "a requested timeout kill is a normal end"
    );
    assert_eq!(
        outcome(None, false).exit_code(),
        0,
        "a handed-back child stays success"
    );
    assert_eq!(outcome(Some(0), false).exit_code(), 0);
    assert_eq!(outcome(Some(1), false).exit_code(), 1);
    assert_eq!(
        outcome(Some(128 + libc::SIGTERM), false).exit_code(),
        128 + libc::SIGTERM,
        "an unrequested signal death keeps the child's status"
    );
}

#[test]
fn run_tree_kind_word_names_common_denials() {
    use std::io::ErrorKind;
    for (kind, word) in [
        (ErrorKind::PermissionDenied, "permission denied"),
        (ErrorKind::NotFound, "not found"),
        (ErrorKind::ReadOnlyFilesystem, "read-only filesystem"),
        (ErrorKind::AlreadyExists, "already exists"),
    ] {
        assert_eq!(super::io_kind_word(kind), word, "{kind:?}");
    }
    assert_eq!(super::io_kind_word(ErrorKind::TimedOut), "I/O error");
}

#[test]
fn run_tree_gap_reason_words_io_failures() {
    let denied = anyhow::anyhow!(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "mkdir"
    ));
    assert_eq!(
        super::run_tree_gap_reason("the run cgroup could not be created", &denied),
        "the run cgroup could not be created (permission denied); \
             only the started command is observed"
    );
    let verify = anyhow::anyhow!("process 4242 did not land in its cgroup");
    assert_eq!(
        super::run_tree_gap_reason(
            "the started command could not be placed in the run cgroup",
            &verify
        ),
        "the started command could not be placed in the run cgroup; \
             only the started command is observed"
    );
}

#[test]
fn run_tree_unretained_child_degrades_only_cgroup_scope() {
    let cgroup = crate::attach::Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    assert_eq!(
        super::run_tree_unretained_gap(&cgroup, false),
        Some(crate::render::RUN_TREE_DEGRADED)
    );
    assert_eq!(super::run_tree_unretained_gap(&cgroup, true), None);
    assert_eq!(
        super::run_tree_unretained_gap(&crate::attach::Scope::Pid(4242), false),
        None
    );
    assert_eq!(
        super::run_tree_unretained_gap(&crate::attach::Scope::System, true),
        None
    );
}

#[test]
fn run_tree_scope_or_exact_degrades_off_a_non_cgroup_dir() {
    // A placed group that is not a cgroup v2 scope (here tmpfs)
    // falls back to the exact child PID with the scope-build gap;
    // the group is retired for cleanup-only (it may still hold the
    // placed child) and its dir goes once the holder drops.
    let base = tempfile::tempdir().unwrap();
    let group = crate::scope::RunCgroup::create(base.path()).unwrap();
    let path = group.path().to_path_buf();
    let (scope, active, retired, gap) = super::run_tree_scope_or_exact(4242, group);
    assert!(
        matches!(scope, crate::attach::Scope::Pid(pid) if pid == 4242),
        "degraded scope names the child exactly"
    );
    assert!(active.is_none(), "no active group on the exact path");
    let retired = retired.expect("the placed group is retired for cleanup");
    assert_eq!(retired.path(), path, "the retired group is the placed one");
    let reason = gap.expect("the scope-build gap is named");
    assert_eq!(
        reason,
        crate::render::RUN_TREE_DEGRADED,
        "the scope-build gap is finite vocabulary; the step prints on stderr"
    );
    assert!(
        path.exists(),
        "the retired dir survives until its holder drops"
    );
    drop(retired);
    assert!(!path.exists(), "dropping the retired group removes the dir");
}

#[test]
fn run_tree_survivors_gap_names_handed_back_members() {
    assert_eq!(
        super::run_tree_survivors_gap(Ok(0)),
        (Some(0), None),
        "an empty tree at run end is a measured zero, not a gap"
    );
    // The gap reasons are finite vocabulary (schema v3): the count
    // rides beside the reason in `run_tree_handed_back`, never in it.
    for survivors in [1, 3] {
        assert_eq!(
            super::run_tree_survivors_gap(Ok(survivors)),
            (
                Some(survivors),
                Some(crate::render::RUN_TREE_SURVIVORS.to_string())
            )
        );
    }
    let (count, gap) = super::run_tree_survivors_gap(Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "cgroup.procs",
    )));
    assert_eq!(count, None, "an unread membership is unknown, never zero");
    assert_eq!(
        gap.as_deref(),
        Some(crate::render::RUN_TREE_MEMBERSHIP_UNKNOWN)
    );
}

/// I1: a quiesce failure after `--duration` without
/// `--kill-on-timeout` settles with the loop's real end, so the live
/// child is handed back (never reaped, and never SIGKILLed by a skipped
/// settlement's `Drop`). A failed loop settles through the same
/// observer-side handoff. The real `settle_owned_child` runs behind the
/// combiner with a real sleeper child.
#[test]
fn quiesce_error_after_duration_expiry_hands_back_the_living_child() {
    for loop_failed in [false, true] {
        let mut child = spawn("/bin/sleep", &["10"]);
        let pid = child.pid();
        child.release().unwrap();
        let signals = SignalState::new();
        let mut retained = Some(child);
        let mut pending = None;
        let mut exit_code = None;
        let mut requested_kill = false;
        let mut still_running = false;
        let mut detached = false;
        let published = std::cell::Cell::new(false);
        let loop_result: Result<CaptureEnd, ObserverFatal> = if loop_failed {
            Err(ObserverFatal::for_test("loop failure".to_string()))
        } else {
            Ok(CaptureEnd::DurationExpired)
        };
        let error = finish_quiesce_error(
            anyhow::anyhow!("quiesce failure"),
            loop_result,
            &mut (),
            |_| {},
            |_, end| {
                settle_owned_child(
                    &mut retained,
                    end,
                    true,
                    false,
                    &signals,
                    &mut pending,
                    &mut exit_code,
                    &mut requested_kill,
                    &mut still_running,
                )
                .map(|_| ())
            },
            |_| {
                published.set(true);
                Ok(())
            },
            |_| {
                detached = true;
                Ok(())
            },
        );
        assert!(detached, "loop_failed={loop_failed}");
        // Every settled end publishes from partial state, a failed
        // loop included: the report names what is unknown.
        assert!(published.get(), "loop_failed={loop_failed}");
        let message = format!("{error:#}");
        if loop_failed {
            assert!(
                message.contains("loop failure") && message.contains("quiesce failure"),
                "either error dropped: {message}"
            );
            // An Error settlement hands the live child back, never
            // kills it; the handoff commits, so nothing stays pending.
            assert_eq!(exit_code, None);
            assert!(still_running);
            assert!(pending.is_none());
            assert!(retained.is_none());
            assert_eq!(
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
                0,
                "the failed loop killed the observed program"
            );
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                pid as libc::pid_t
            );
        } else {
            assert_eq!(message, "quiesce failure");
            assert_eq!(exit_code, None);
            assert!(still_running);
            let mut pending = pending.expect("the live child must be handed back");
            assert_eq!(pending.pid(), pid);
            assert!(pending.still_running());
            pending.terminate_and_reap().unwrap();
        }
    }
}

/// A quiesce failure behind a failed loop still seals what was
/// captured, whatever ended the capture (a signal, the child's own
/// exit, a failed live tick): calls happened, so the view shows
/// them and names the failed loop as a gap filed before the seal.
/// Both errors stay in the chain.
#[test]
fn quiesce_error_behind_a_failed_loop_still_publishes() {
    let gap = std::cell::Cell::new(false);
    let published = std::cell::Cell::new(false);
    let error = finish_quiesce_error(
        anyhow::anyhow!("terminal quiescence failed"),
        Err(ObserverFatal::for_test("loop failure".to_string())),
        &mut (),
        |_| gap.set(true),
        |_, _| Ok(()),
        |_| {
            assert!(gap.get(), "the loop gap must be filed before the seal");
            published.set(true);
            Ok(())
        },
        |_| Ok(()),
    );
    assert!(
        published.get(),
        "a failed loop must still publish: {error:#}"
    );
    let message = format!("{error:#}");
    assert!(
        message.contains("loop failure") && message.contains("terminal quiescence"),
        "either error dropped: {message}"
    );
}

/// Healthy handoff twin: the step succeeds, so its full report
/// publishes and the outcome is success. Control for the failure
/// twin below: the seam publishes on both arms.
#[test]
fn owned_handoff_healthy_twin_publishes() {
    let full = std::cell::Cell::new(false);
    let outcome = drive_owned_handoff_with(
        &mut (),
        |_| Ok(()),
        |_| panic!("a healthy handoff files no gap"),
        |_| panic!("a healthy handoff settles in the capture loop, not here"),
        |_| {
            full.set(true);
            Ok(())
        },
        |_| panic!("a healthy handoff never seals a partial report"),
        |_| panic!("a healthy handoff detaches after the loop, not here"),
    );
    outcome.expect("a healthy handoff succeeds");
    assert!(full.get(), "the healthy twin must publish its report");
}

/// Failure handoff twin: the step fails after probes attached, so a
/// partial report naming the failed step still seals from whatever
/// was captured, and the original error returns the run nonzero.
/// Settlement still runs first and producers still detach.
#[test]
fn owned_handoff_failure_twin_publishes_partial_and_returns_err() {
    let gap = std::cell::Cell::new(false);
    let settled = std::cell::Cell::new(false);
    let published = std::cell::Cell::new(false);
    let detached = std::cell::Cell::new(false);
    let outcome = drive_owned_handoff_with(
        &mut (),
        |_| Err(anyhow::anyhow!("run: exec handoff cancelled")),
        |_| gap.set(true),
        |_| {
            assert!(gap.get(), "the handoff gap must be filed before settlement");
            settled.set(true);
            Ok(())
        },
        |_| panic!("a failed handoff never publishes a full report"),
        |_| {
            assert!(settled.get(), "settlement gates the partial seal");
            published.set(true);
            Ok(())
        },
        |_| {
            detached.set(true);
            Ok(())
        },
    );
    let error = outcome.expect_err("a failed handoff must still fail the run");
    assert!(gap.get(), "the failed step must file its named gap");
    assert!(settled.get(), "the child must still settle");
    assert!(
        published.get(),
        "a failed handoff must still publish its partial report: {error:#}"
    );
    assert!(detached.get(), "producers must still detach");
    assert!(
        format!("{error:#}").contains("exec handoff cancelled"),
        "the original error must stay the outer error: {error:#}"
    );
}

/// The handoff seals file their gaps straight into
/// `evidence.skipped[]`, past the discovery sanitizer — so every
/// handoff reason must be a member of the published schema's closed
/// reason enum, or every handoff `-o` JSON is schema-invalid output.
#[test]
fn owned_handoff_gap_reasons_are_schema_reasons() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/schema/observed-profile-v3.schema.json"
    );
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let allowed: Vec<&str> = schema
        .pointer("/properties/evidence/properties/skipped/items/properties/reason/enum")
        .expect("the schema names its skip reasons")
        .as_array()
        .expect("skip reasons are an enum")
        .iter()
        .map(|reason| reason.as_str().expect("a skip reason is a string"))
        .collect();
    for reason in [
        HANDOFF_REASON_STEP_PROFILE,
        HANDOFF_REASON_STEP_TRACE,
        HANDOFF_REASON_IDENTITY,
        HANDOFF_REASON_TAIL_RETIRE,
        HANDOFF_REASON_TAIL_CANCELLED,
        HANDOFF_REASON_TAIL_DEADLINE,
        HANDOFF_REASON_TAIL_DRAIN,
        HANDOFF_REASON_EVENTS_DRAIN,
        HANDOFF_REASON_EVENTS_OPEN,
        HANDOFF_REASON_COUNTER,
        HANDOFF_REASON_RING_LOSS,
        HANDOFF_REASON_KERNEL,
    ] {
        assert!(
            allowed.contains(&reason),
            "{reason:?} is not a schema skip reason"
        );
    }
}

/// Each handoff seal files its own step sentence: the profile seal
/// says the report holds the capture, the trace seal says the trace
/// holds it. Swapping the two constants between the seals reddens
/// this test; the schema-membership pin above cannot see that swap.
#[test]
fn owned_handoff_step_reason_matches_its_seal() {
    let profile = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn seal_owned_handoff_profile",
    );
    let trace =
        crate::test_support::split_sources::item_body("src/run.rs", "fn seal_owned_handoff_trace");
    assert!(
        profile.contains("HANDOFF_REASON_STEP_PROFILE"),
        "the profile seal must file the report sentence"
    );
    assert!(
        !profile.contains("HANDOFF_REASON_STEP_TRACE"),
        "the profile seal must not file the trace sentence"
    );
    assert!(
        trace.contains("HANDOFF_REASON_STEP_TRACE"),
        "the trace seal must file the trace sentence"
    );
    assert!(
        !trace.contains("HANDOFF_REASON_STEP_PROFILE"),
        "the trace seal must not file the report sentence"
    );
}

/// The trace handoff seal drains the reaped child's tail the way the
/// profile seal does: tail events at handoff stream through the trace
/// reducer ahead of the EVENTS drain, a completed tail retires, and
/// every other outcome files its named gap — never silently lost.
/// Deleting any outcome arm, or draining the tail after EVENTS,
/// reddens this test.
#[test]
fn owned_handoff_trace_seal_drains_the_original_root_tail() {
    let seal =
        crate::test_support::split_sources::item_body("src/run.rs", "fn seal_owned_handoff_trace");
    assert!(
        seal.contains("drain_original_root_events("),
        "the trace handoff seal must drain the reaped child's tail"
    );
    assert!(
        seal.contains("apply_original_root_retirement("),
        "a completed tail must retire its processes"
    );
    let tail = seal
        .find("drain_original_root_events(")
        .expect("the tail drain call");
    let events = seal.find("drain_trace_events(").expect("the EVENTS drain");
    assert!(
        tail < events,
        "the tail must drain ahead of the EVENTS ring, as the terminal path does"
    );
    assert!(
        seal.contains("OriginalRootDrain::Cancelled"),
        "the seal must handle a cancelled tail drain"
    );
    assert!(
        seal.contains("HANDOFF_REASON_TAIL_CANCELLED"),
        "a cancelled tail must file its named gap"
    );
    assert!(
        seal.contains("HANDOFF_REASON_TAIL_DRAIN"),
        "a failed tail drain must file its named gap"
    );
    assert!(
        seal.contains("HANDOFF_REASON_TAIL_RETIRE"),
        "a failed tail retirement must file its named gap"
    );
}

/// Both handoff seals handle the root-tail deadline abandon in its own
/// arm: the deadline reason (never relabeled as a cancellation) and the
/// `deadline` stderr token, while the cancelled arm keeps its own
/// reason. Deleting either deadline arm, or filing the cancelled
/// reason in it, fails here.
#[test]
fn owned_handoff_seals_file_the_tail_deadline_in_its_own_arm() {
    let window = |item: &str| -> &'static str {
        crate::test_support::split_sources::item_body("src/run.rs", item)
    };
    let arm = |seal: &'static str, variant: &str| -> &'static str {
        let head = format!("Ok(OriginalRootDrain::{variant} {{");
        let (_, rest) = seal
            .split_once(head.as_str())
            .unwrap_or_else(|| panic!("the seal lost its {variant} arm"));
        let next = ["Ok(OriginalRootDrain::", "Err("]
            .iter()
            .filter_map(|marker| rest.find(marker))
            .min()
            .expect("a following arm");
        &rest[..next]
    };
    for (mode, seal) in [
        ("profile", window("fn seal_owned_handoff_profile")),
        ("trace", window("fn seal_owned_handoff_trace")),
    ] {
        assert_eq!(
            seal.matches("OriginalRootDrain::DeadlineAbandoned").count(),
            1,
            "{mode}: one deadline arm"
        );
        let deadline = arm(seal, "DeadlineAbandoned");
        assert!(
            deadline.contains("reason: HANDOFF_REASON_TAIL_DEADLINE")
                && !deadline.contains("HANDOFF_REASON_TAIL_CANCELLED"),
            "{mode}: the deadline arm files the deadline reason"
        );
        assert!(
            deadline.contains("root_tail_incomplete: deadline;")
                && deadline.contains("name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL"),
            "{mode}: the deadline arm names itself under the tail subject"
        );
        let cancelled = arm(seal, "Cancelled");
        assert!(
            cancelled.contains("reason: HANDOFF_REASON_TAIL_CANCELLED")
                && !cancelled.contains("HANDOFF_REASON_TAIL_DEADLINE"),
            "{mode}: the cancelled arm keeps the cancelled reason"
        );
    }
}

/// The handoff failure happens before any loop starts, so its gap
/// names the failed handoff step — never the capture loop.
#[test]
fn owned_handoff_gap_names_the_step_not_the_loop() {
    let seal = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn finish_owned_handoff_error",
    );
    assert!(
        seal.contains("note_handoff_failure("),
        "the handoff gap must name the failed step"
    );
    assert!(
        !seal.contains("note_capture_loop_failure()"),
        "no loop ever ran at handoff"
    );
}

/// The engine loss for a handoff failure carries the seal's own
/// sentence: a profile handoff says the report holds the capture,
/// a trace handoff says the trace holds it. Swapping the match
/// arms reddens this test.
#[test]
fn owned_handoff_failure_passes_its_kind_sentence() {
    let seal = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn finish_owned_handoff_error",
    );
    assert!(
        seal.contains("Kind::Profile => HANDOFF_REASON_STEP_PROFILE"),
        "a profile handoff must record the report sentence"
    );
    assert!(
        seal.contains("Kind::Trace => HANDOFF_REASON_STEP_TRACE"),
        "a trace handoff must record the trace sentence"
    );
}

/// Settlement-failure twin: when settlement itself fails, no partial
/// report publishes here (the child's disposition is unknown, and the
/// settlement-gate lane owns that report), producers still detach,
/// and the original handoff error returns the run nonzero.
#[test]
fn owned_handoff_settlement_failure_skips_publication() {
    let gap = std::cell::Cell::new(false);
    let settled = std::cell::Cell::new(false);
    let published = std::cell::Cell::new(false);
    let detached = std::cell::Cell::new(false);
    let outcome = drive_owned_handoff_with(
        &mut (),
        |_| Err(anyhow::anyhow!("run: exec handoff cancelled")),
        |_| gap.set(true),
        |_| {
            settled.set(true);
            Err(anyhow::anyhow!(
                "run: settling the original child: test-forced"
            ))
        },
        |_| panic!("a failed handoff never publishes a full report"),
        |_| {
            published.set(true);
            Ok(())
        },
        |_| {
            detached.set(true);
            Ok(())
        },
    );
    let error = outcome.expect_err("a failed handoff must still fail the run");
    assert!(gap.get(), "the failed step must file its named gap");
    assert!(settled.get(), "settlement must still run");
    assert!(
        !published.get(),
        "a failed settlement must skip publication here"
    );
    assert!(detached.get(), "producers must still detach");
    let message = format!("{error:#}");
    assert!(
        message.contains("exec handoff cancelled"),
        "the original error must stay the outer error: {message}"
    );
    assert!(
        message.contains("settling the original child"),
        "the settlement failure must be retained: {message}"
    );
}

/// The four owned-handoff failure sites (pause-arm lifecycle,
/// pause-arm retire, exec barrier release, post-release
/// revalidation) seal through the handoff helper, never a bare
/// settlement without publication. Each arm is pinned individually:
/// reverting any one arm to the bare settlement reddens this test.
#[test]
fn owned_handoff_failures_seal_a_partial_report() {
    let handoff =
        crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner_with_host");
    assert!(
        handoff.contains("finish_owned_handoff_error("),
        "handoff failures must seal a partial report"
    );
    assert_eq!(
        handoff.matches("finish_owned_handoff_error(").count(),
        4,
        "pause-arm lifecycle, pause-arm retire, release and revalidation sites must all seal"
    );
    assert!(
        !handoff.contains("finish_capture_error("),
        "no handoff arm may settle without sealing its partial report"
    );
    for (step, want) in [
        ("HANDOFF_STEP_PAUSE_ARM", 2),
        ("HANDOFF_STEP_EXEC", 1),
        ("HANDOFF_STEP_POST_RELEASE", 1),
    ] {
        assert_eq!(
            handoff.matches(step).count(),
            want,
            "{step} must name its handoff arm"
        );
    }
}

/// A poisoned terminal discovery batch degrades to the recorded gap
/// with the committed plan at any stop (a signal, the child's own
/// exit, the duration): calls happened, so the report is sealed
/// with the named gap instead of ending the view with no document.
#[test]
fn terminal_discovery_failure_degrades_to_a_gap() {
    let gap = std::cell::Cell::new(false);
    let changed = seal_terminal_discovery_or_gap(
        || gap.set(true),
        || Err(anyhow::anyhow!("slot 0 refers to unknown candidate module")),
    );
    assert!(gap.get(), "the failure must file its named gap");
    assert!(changed.unwrap(), "the seal syncs to the committed plan");
}

/// Twin: a TYPED observer-fatal in terminal discovery files the
/// named gap (named and counted in the report), then propagates to
/// the deferring caller — terminal draining and publication still
/// run, and the fatal returns after publication. It is never
/// degraded to a silent gap-only outcome.
#[test]
fn terminal_discovery_fatal_gaps_then_reraises_for_deferral() {
    let gap = std::cell::Cell::new(false);
    let result: Result<bool> = seal_terminal_discovery_or_gap(
        || gap.set(true),
        || {
            Err(anyhow::Error::from(ObserverFatal::for_test(
                "terminal probe".to_string(),
            )))
        },
    );
    let error = result.expect_err("a typed fatal propagates");
    assert!(
        error.is::<ObserverFatal>(),
        "the outer error stays typed: {error:#}"
    );
    assert!(
        gap.get(),
        "the fatal is named and counted in the report before it propagates"
    );
}

/// Fatal-naming twin (fix6): the shared terminal-fatal consumer
/// files the named gap row plus the fatal's identity and hands the
/// typed fatal back. All three production seal sites route through
/// it, so none can skip the naming.
#[test]
fn terminal_discovery_fatal_after_gap_names_and_counts_once() {
    let mut engine = crate::discovery::engine::Engine::empty_for_test();
    let fatal = terminal_discovery_fatal_after_gap(
        &mut engine,
        true,
        ObserverFatal::for_test("naming probe".to_string()),
    );
    assert!(
        format!("{fatal:#}").contains("naming probe"),
        "the handed-back fatal keeps its identity: {fatal:#}"
    );
    let skips = engine.object_skips_for_test();
    assert_eq!(skips.len(), 2, "gap row plus fatal row: {skips:?}");
    assert!(
        skips.iter().any(|skip| skip.reason
            == "the terminal discovery batch could not be published; terminal work is unfinished"),
        "the named gap row is filed: {skips:?}"
    );
    assert!(
        skips
            .iter()
            .any(|skip| skip.reason.contains("naming probe")),
        "the fatal's identity rides the report: {skips:?}"
    );
}

/// Terminal pipeline twin (fix6, strengthened fix7): an injected
/// terminal fatal after N captured calls still drains and publishes
/// the report with those N calls, then returns the fatal (nonzero
/// exit unchanged). Root drain, event drain, and publication all
/// run after the failed discovery phase.
///
/// Fix7 strengthens the discovery phase: the failing quantum
/// returns the COMMITTED plan (slot 0, gone from the new plan)
/// alongside the fatal, and the publish closure proves the wrapper
/// synchronized that plan first — the slot-0 aggregates are purged
/// before the report seals. Deleting the sync (or syncing a stale
/// plan) leaves the aggregates behind and fails here.
#[test]
fn terminal_fatal_drains_publishes_then_returns_fatal() {
    struct Ctx {
        calls: u64,
        order: Vec<&'static str>,
        published_calls: Option<u64>,
        synced_at_publish: Option<bool>,
        committed: crate::plan::AttachPlan,
    }
    let plan_v1 = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    // The committed plan: earlier quanta dropped slot 0.
    let plan_v2 = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan_v1);
    let probe = p11scope_ebpf_common::Event {
        cgroup_id: 41,
        ..Default::default()
    };
    state.observe_process(semantics::ProcessKey::from_pid(100), &probe);
    assert!(
        state.cgroups().contains_key(&41),
        "setup: the aggregate exists before the terminal"
    );
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut malformed_records: u64 = 0;
    let mut scheduling = SchedulingAccumulator::default();
    let mut consumers = CaptureConsumers {
        state: &mut state,
        tracker: &mut tracker,
        tracer: None,
        malformed_records: &mut malformed_records,
        scheduling: &mut scheduling,
        stop_quiescence: render::StopQuiescence::default(),
    };
    let mut ctx = Ctx {
        calls: 7,
        order: Vec::new(),
        published_calls: None,
        synced_at_publish: None,
        committed: plan_v2,
    };
    let mut diagnostics: Vec<u8> = Vec::new();
    let result: Result<&'static str> = drain_capture_terminal_with(
        &mut ctx,
        &mut consumers,
        None,
        &mut diagnostics,
        |ctx, _consumers, _quiesced| {
            ctx.order.push("discovery");
            Ok(TerminalDiscoveryOutcome {
                plan_changed: true,
                plan: &ctx.committed,
                fatal: Some(ObserverFatal::for_test(
                    "injected terminal fatal".to_string(),
                )),
            })
        },
        |ctx, _consumers| {
            ctx.order.push("root");
            (Ok(OriginalRootDrain::Absent), None)
        },
        |_| panic!("no root gap on a clean root drain"),
        |ctx, _consumers| {
            ctx.order.push("drain");
            Ok(())
        },
        |_| panic!("no drain gap on a clean event drain"),
        |ctx, consumers| {
            ctx.order.push("publish");
            ctx.published_calls = Some(ctx.calls);
            ctx.synced_at_publish = Some(consumers.state.cgroups().is_empty());
            Ok("report")
        },
    );
    let error = match result {
        Ok(_) => panic!("the fatal returns after publication"),
        Err(error) => error,
    };
    assert!(
        error.is::<ObserverFatal>(),
        "the fatal exit status is preserved: {error:#}"
    );
    assert_eq!(
        ctx.order,
        ["discovery", "root", "drain", "publish"],
        "every terminal phase ran despite the fatal"
    );
    assert_eq!(
        ctx.published_calls,
        Some(7),
        "the report publishes with the N captured calls"
    );
    assert_eq!(
        ctx.synced_at_publish,
        Some(true),
        "the committed plan synchronized before publication"
    );
}

/// Healthy twin: the same committed-plan change without a fatal
/// syncs, publishes, and returns Ok. Guards the one-sequence
/// refactor against changing healthy behavior.
#[test]
fn terminal_healthy_plan_change_syncs_and_publishes() {
    let plan_v1 = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    let plan_v2 = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan_v1);
    let probe = p11scope_ebpf_common::Event {
        cgroup_id: 41,
        ..Default::default()
    };
    state.observe_process(semantics::ProcessKey::from_pid(100), &probe);
    assert!(state.cgroups().contains_key(&41));
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut malformed_records: u64 = 0;
    let mut scheduling = SchedulingAccumulator::default();
    let mut consumers = CaptureConsumers {
        state: &mut state,
        tracker: &mut tracker,
        tracer: None,
        malformed_records: &mut malformed_records,
        scheduling: &mut scheduling,
        stop_quiescence: render::StopQuiescence::default(),
    };
    struct Ctx {
        order: Vec<&'static str>,
        committed: crate::plan::AttachPlan,
    }
    let mut ctx = Ctx {
        order: Vec::new(),
        committed: plan_v2,
    };
    let mut diagnostics: Vec<u8> = Vec::new();
    let result: Result<&'static str> = drain_capture_terminal_with(
        &mut ctx,
        &mut consumers,
        None,
        &mut diagnostics,
        |ctx, _consumers, _quiesced| {
            ctx.order.push("discovery");
            Ok(TerminalDiscoveryOutcome {
                plan_changed: true,
                plan: &ctx.committed,
                fatal: None,
            })
        },
        |ctx, _consumers| {
            ctx.order.push("root");
            (Ok(OriginalRootDrain::Absent), None)
        },
        |_| panic!("no root gap on a clean root drain"),
        |ctx, _consumers| {
            ctx.order.push("drain");
            Ok(())
        },
        |_| panic!("no drain gap on a clean event drain"),
        |ctx, consumers| {
            ctx.order.push("publish");
            assert!(
                consumers.state.cgroups().is_empty(),
                "the committed plan synchronized before publication"
            );
            Ok("report")
        },
    );
    assert_eq!(result.unwrap(), "report");
    assert_eq!(ctx.order, ["discovery", "root", "drain", "publish"]);
}

/// An exec failure names the errno in words, so a script the
/// target account cannot reach reads `Permission denied`.
#[test]
fn exec_failure_names_the_errno_text() {
    let failure = ExecFailure {
        errno: libc::EACCES,
        exit_code: 127,
    };
    assert_eq!(
        failure.to_string(),
        "exec failed with errno 13 (Permission denied) and exit status 127"
    );
}

#[test]
fn signal_observed_before_handoff_rejects_the_handoff_boundary() {
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    assert!(!signals.claim_handoff());
}

#[test]
fn path_absolute_shebang_retarget_and_exec_chain_prearm_classification_is_conservative() {
    let path = PreparedExecutable::resolve("sh".as_ref()).unwrap().unwrap();
    assert!(path.path().is_absolute());
    let _: &Path = path.interpreter();
    assert!(path.interpreter_file().metadata().is_ok());
    assert!(path.unchanged().unwrap());
    assert!(
        PreparedExecutable::resolve("/bin/sh".as_ref())
            .unwrap()
            .is_some()
    );

    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("script");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&script, permissions).unwrap();
    assert!(
        PreparedExecutable::resolve(script.as_os_str())
            .unwrap()
            .is_none()
    );

    let target = directory.path().join("target");
    std::fs::copy("/bin/true", &target).unwrap();
    let pinned = PreparedExecutable::resolve(target.as_os_str())
        .unwrap()
        .unwrap();
    let replacement = directory.path().join("replacement");
    std::fs::copy("/bin/false", &replacement).unwrap();
    std::fs::rename(&replacement, &target).unwrap();
    assert!(
        !pinned.unchanged().unwrap(),
        "a retargeted path must not pre-arm"
    );

    let sleeper_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(sleeper_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut direct = spawn(sleeper, &[]);
    direct.release().unwrap();
    assert!(direct.revalidate_after_exec().unwrap());
    direct.terminate_and_reap().unwrap();

    let mut chain = spawn("/bin/sh", &["-c", "exec /bin/sleep 1"]);
    chain.release().unwrap();
    let sleep_path = std::fs::canonicalize("/bin/sleep").unwrap();
    wait_until(
        || {
            std::fs::read_link(format!("/proc/{}/exe", chain.pid()))
                .is_ok_and(|path| path == sleep_path)
        },
        "the shell never completed its second exec",
    );
    assert!(!chain.revalidate_after_exec().unwrap());
    chain.terminate_and_reap().unwrap();
}

/// Launch reads are capped: a binary past the launch snapshot cap
/// declines preparation (ordinary live discovery runs instead)
/// rather than reading the whole file into memory.
#[test]
fn oversized_launch_binary_declines_preparation() {
    let directory = tempfile::tempdir().unwrap();
    let huge = directory.path().join("huge");
    std::fs::copy("/bin/true", &huge).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&huge)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    assert!(
        PreparedExecutable::resolve(huge.as_os_str())
            .unwrap()
            .is_none(),
        "a 300 MiB launch file must fall back to ordinary discovery"
    );
}

/// Important-1: a spawned size decline records its cause for the
/// engine's truthful PARTIAL reason (not the generic non-ELF text).
/// Small targets record no size decline.
#[test]
fn oversized_launch_records_its_size_decline_for_the_engine() {
    let directory = tempfile::tempdir().unwrap();
    let huge = directory.path().join("huge");
    std::fs::copy("/bin/true", &huge).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&huge)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    let mut child = spawn(huge.to_str().unwrap(), &[]);
    assert!(
        child.prepared_executable().is_none(),
        "a 300 MiB target declines preparation"
    );
    assert!(
        child.launch_exceeds_snapshot_cap(),
        "the size decline must be recorded for the engine's PARTIAL reason"
    );
    child.release().unwrap();
    child.terminate_and_reap().unwrap();
    let mut small = spawn("/bin/true", &[]);
    assert!(
        !small.launch_exceeds_snapshot_cap(),
        "a small target records no size decline"
    );
    small.release().unwrap();
    small.terminate_and_reap().unwrap();
}

/// The launch classifier verifies huge files from bounded sniffs,
/// never a whole read: valid magic classifies (the kernel decides
/// the rest at exec), garbage refuses fast.
#[test]
fn oversized_launch_file_classifies_from_bounded_sniffs() {
    use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
    let directory = tempfile::tempdir().unwrap();
    let huge = directory.path().join("huge");
    std::fs::copy("/bin/true", &huge).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&huge)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    let file = std::fs::File::open(&huge).unwrap();
    assert_eq!(
        classify_launch_file(&file).unwrap().0,
        LaunchKind::Elf,
        "a huge valid binary still launches"
    );
    // Valid ELF magic with garbage tables: the bounded sniff
    // classifies ELF (exec decides), where a whole read refuses.
    let garbage = directory.path().join("garbage");
    std::fs::copy("/bin/true", &garbage).unwrap();
    {
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&garbage)
            .unwrap();
        writer.set_len(300 * 1024 * 1024).unwrap();
        // e_phoff past the end: no full parse could validate this.
        writer.write_at(&u64::MAX.to_le_bytes(), 32).unwrap();
        let mut permissions = std::fs::metadata(&garbage).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&garbage, permissions).unwrap();
    }
    let file = std::fs::File::open(&garbage).unwrap();
    assert_eq!(
        classify_launch_file(&file).unwrap().0,
        LaunchKind::Elf,
        "magic-bearing huge files defer to exec"
    );
    // No magic at all still refuses fast.
    let text = directory.path().join("text");
    std::fs::write(&text, b"not an executable at all\n").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&text)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    let mut permissions = std::fs::metadata(&text).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&text, permissions).unwrap();
    let file = std::fs::File::open(&text).unwrap();
    assert!(classify_launch_file(&file).is_err());
}

/// Native launch admission refuses foreign-architecture ELFs typed,
/// in both the ordinary snapshot path and the past-cap sniff path:
/// the snapshot layer classifies foreign LP64 objects structurally
/// on every host (scan admission), but this build launches only
/// native programs. The foreign machine is the other supported
/// host's native machine (both directions across builds).
#[test]
fn foreign_arch_launch_refuses_typed_both_paths() {
    use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
    let foreign_machines: &[u16] = if cfg!(target_arch = "aarch64") {
        &[62, 3]
    } else {
        &[183]
    };
    let directory = tempfile::tempdir().unwrap();
    for &foreign in foreign_machines {
        // Ordinary path: a snapshot-valid native binary retagged
        // with the foreign machine word still snapshots as LP64,
        // so only the launch gate can refuse it.
        let ordinary = directory.path().join(format!("foreign-{foreign}"));
        std::fs::copy("/bin/true", &ordinary).unwrap();
        {
            let writer = std::fs::OpenOptions::new()
                .write(true)
                .open(&ordinary)
                .unwrap();
            writer.write_at(&foreign.to_le_bytes(), 18).unwrap();
        }
        let mut permissions = std::fs::metadata(&ordinary).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&ordinary, permissions).unwrap();
        let file = std::fs::File::open(&ordinary).unwrap();
        let error = classify_launch_file(&file).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        if !(cfg!(target_arch = "aarch64") && foreign == 3) {
            // EM_386-in-64-bit-class refuses at structural snapshot
            // classification on aarch64 (generic message); every
            // LP64-shaped foreign machine reaches the launch gate
            // and carries the foreign-architecture refusal.
            assert!(
                error.to_string().contains("foreign-architecture"),
                "ordinary foreign refusal must be typed foreign: {error}"
            );
        }

        // Past-cap sniff path: a sparse huge retagged binary.
        let huge = directory.path().join(format!("foreign-huge-{foreign}"));
        std::fs::copy("/bin/true", &huge).unwrap();
        {
            let writer = std::fs::OpenOptions::new().write(true).open(&huge).unwrap();
            writer.set_len(300 * 1024 * 1024).unwrap();
            writer.write_at(&foreign.to_le_bytes(), 18).unwrap();
        }
        let mut permissions = std::fs::metadata(&huge).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&huge, permissions).unwrap();
        let file = std::fs::File::open(&huge).unwrap();
        let error = classify_launch_file(&file).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("foreign-architecture"),
            "oversized foreign refusal must be typed foreign: {error}"
        );
    }
    // Native positive control stays admitted on both paths.
    let native = std::fs::File::open("/bin/true").unwrap();
    assert_eq!(classify_launch_file(&native).unwrap().0, LaunchKind::Elf);
}

/// fix3: a pandoc-shaped ELF (11.5 MB `.dynsym` / 43.7 MB `.dynstr`,
/// 55 MB sparse) classifies as ELF for launch: span size never
/// refuses an owned command.
#[test]
fn pandoc_shaped_elf_classifies_as_elf_for_launch() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pandoc-shaped");
    const DYNSYM_BYTES: u64 = 11_497_776;
    const DYNSTR_BYTES: u64 = 43_660_724;
    const DYNSYM_OFF: u64 = 4096;
    const DYNSTR_OFF: u64 = DYNSYM_OFF + DYNSYM_BYTES;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&u16::to_le_bytes(if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    }));
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&4u16.to_le_bytes());
    header[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&DYNSYM_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&DYNSYM_BYTES.to_le_bytes());
    shdr1[40..44].copy_from_slice(&2u32.to_le_bytes());
    shdr1[48..56].copy_from_slice(&8u64.to_le_bytes());
    shdr1[56..64].copy_from_slice(&24u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr2[24..32].copy_from_slice(&DYNSTR_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&DYNSTR_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr3 = [0u8; 64];
    shdr3[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr3[24..32].copy_from_slice(&320u64.to_le_bytes());
    shdr3[32..40].copy_from_slice(&11u64.to_le_bytes());
    shdr3[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(&path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&shdr3).unwrap();
    out.write_all(b"\0.shstrtab\0").unwrap();
    out.flush().unwrap();
    drop(out);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(DYNSTR_OFF + DYNSTR_BYTES)
        .unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        classify_launch_file(&file).unwrap().0,
        LaunchKind::Elf,
        "pandoc-sized spans must not refuse launch classification"
    );
}

/// Hermetic long-running child: this host's `/bin/sleep` is a uutils
/// multicall shim that dispatches on AT_EXECFN, which fd-pinned exec
/// (`execveat` + `AT_EMPTY_PATH`) leaves as an fd-based name — so it
/// exits 1 with "unknown program" under the harness while GNU sleep
/// elsewhere survives. Duration/settle tests need a child that simply
/// lives until signalled, independent of host coreutils.
fn build_sleeper(dir: &std::path::Path) -> std::path::PathBuf {
    build_sleeper_source(
        dir,
        "#include <unistd.h>\nint main(void) { for (;;) sleep(60); return 0; }\n",
    )
}

/// The same sleeper with a self-imposed lifetime: `alarm` ends it
/// after `seconds` even if every test-side cleanup was skipped (the
/// test binary itself SIGKILLed), so a probe that deliberately runs
/// without the test-death backstop leaves minutes, not days, of residue.
fn build_bounded_sleeper(dir: &std::path::Path, seconds: u32) -> std::path::PathBuf {
    build_sleeper_source(
        dir,
        &format!(
            "#include <unistd.h>\nint main(void) {{ alarm({seconds}); for (;;) sleep(60); return 0; }}\n"
        ),
    )
}

fn build_sleeper_source(dir: &std::path::Path, text: &str) -> std::path::PathBuf {
    let source = dir.join("sleeper.c");
    let binary = dir.join("sleeper");
    std::fs::write(&source, text).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O0", "-o"])
            .arg(&binary)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    binary
}

#[test]
fn duration_and_forwarded_signals_have_one_owned_cleanup_route() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut running = spawn(sleeper, &[]);
    running.release().unwrap();
    assert_eq!(
        running
            .wait_for(Some(Duration::from_millis(10)), false)
            .unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert!(running.still_running());
    running
        .terminate_with_grace(Duration::from_millis(10))
        .unwrap();
    assert!(running.is_reaped());

    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("interrupt-ready");
    let mut interrupted = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!(
                "trap '' INT; : > {}; while :; do sleep 1; done",
                ready.display()
            ),
        ],
    );
    interrupted.release().unwrap();
    wait_until(
        || ready.exists(),
        "the SIGINT fixture never installed its trap",
    );
    assert_eq!(
        interrupted.forward_signal(libc::SIGINT).unwrap(),
        ForwardAction::Forwarded
    );
    assert_eq!(
        interrupted.forward_signal(libc::SIGINT).unwrap(),
        ForwardAction::Escalated
    );
    assert_eq!(
        interrupted.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGKILL)
    );

    let mut terminated = spawn("/bin/sleep", &["10"]);
    terminated.release().unwrap();
    assert_eq!(
        terminated.forward_signal(libc::SIGTERM).unwrap(),
        ForwardAction::Forwarded
    );
    assert_eq!(
        terminated.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );

    let term_ready = directory.path().join("term-ready");
    let mut term_ignoring = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!(
                "trap '' TERM; : > {}; while :; do sleep 1; done",
                term_ready.display()
            ),
        ],
    );
    term_ignoring.release().unwrap();
    wait_until(
        || term_ready.exists(),
        "the TERM fixture never installed its trap",
    );
    assert_eq!(
        term_ignoring
            .terminate_with_grace(Duration::from_millis(10))
            .unwrap(),
        128 + libc::SIGKILL
    );
}

#[test]
fn reap_only_after_escalated_signal_reaps_pidfd_ready_child() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!("trap '' INT; : > {}; while :; do :; done", ready.display()),
        ],
    );
    child.release().unwrap();
    wait_until(|| ready.exists(), "the SIGINT fixture never became ready");

    assert_eq!(
        child.forward_signal(libc::SIGINT).unwrap(),
        ForwardAction::Forwarded
    );
    assert_eq!(
        child.forward_signal(libc::SIGINT).unwrap(),
        ForwardAction::Escalated
    );
    wait_until(
        || child.pin.wait_ready(Some(Duration::ZERO)).unwrap(),
        "the escalated child pidfd never became ready",
    );

    assert_eq!(child.reap_after_escalation().unwrap(), 128 + libc::SIGKILL);
    assert!(child.is_reaped());
}

#[test]
fn signal_settlement_forwards_the_second_sigint_as_escalation() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    let first_signal = directory.path().join("first-signal");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!(
                "trap ': > {}' INT; : > {}; while :; do sleep 1; done",
                first_signal.display(),
                ready.display(),
            ),
        ],
    );
    child.release().unwrap();
    wait_until(|| ready.exists(), "the SIGINT fixture never became ready");

    let signals = Arc::new(SignalState::new());
    signals.observe(libc::SIGINT);
    let observed = Arc::clone(&signals);
    let sender = std::thread::spawn(move || {
        wait_until(
            || first_signal.exists(),
            "settlement never forwarded the first SIGINT",
        );
        observed.observe(libc::SIGINT);
    });
    assert_eq!(
        settle_after_signal(&mut child, &signals).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGKILL)
    );
    sender.join().unwrap();
    assert_eq!(child.interrupt_count, 2);
}

#[test]
fn signal_settlement_observes_second_sigint_during_fallback_term_grace() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    // `sleep` instead of a busy loop: no CPU burn, identical signal
    // behavior for this test (INT/TERM ignored; SIGKILL via group
    // escalation still lands; the group kill covers the extra process).
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!("trap '' INT TERM; : > {}; sleep 300", ready.display(),),
        ],
    );
    // Generous setup-only budgets: handoff and ready-file latency prove
    // nothing about second-SIGINT settlement, so they must not be able
    // to fail the test. The settlement bounds below are untouched.
    child
        .release_until(Instant::now() + Duration::from_secs(60), || None)
        .unwrap();
    wait_until_with_timeout(
        || ready.exists(),
        Duration::from_secs(30),
        "the SIGINT fixture never became ready",
    );

    let signals = Arc::new(SignalState::new());
    signals.observe(libc::SIGINT);
    let observed = Arc::clone(&signals);
    let mut fallback_terms = 0;
    assert_eq!(
        settle_after_signal_with_grace_and(
            &mut child,
            &signals,
            Duration::from_millis(100),
            || {
                fallback_terms += 1;
                assert_eq!(
                    observed.sigint_deliveries(),
                    1,
                    "the second SIGINT was recorded before fallback SIGTERM",
                );
                observed.observe(libc::SIGINT);
            },
        )
        .unwrap(),
        ChildOutcome::Exited(128 + libc::SIGKILL)
    );
    assert_eq!(
        fallback_terms, 1,
        "settlement did not enter fallback SIGTERM grace"
    );
    assert_eq!(signals.sigint_deliveries(), 2);
    assert_eq!(child.interrupt_count, 2);
    assert!(child.is_reaped());
}

#[test]
fn always_wrap_reports_interruption_not_refusal_when_signalled() {
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    let text = format!(
        "{:#}",
        always_wrap(&signals, anyhow!("pause: pause coordination cancelled"))
    );
    assert!(
        text.contains("interrupted by SIGTERM"),
        "a signalled run must not claim refusal: {text}"
    );
    assert!(
        !text.contains("refused rather than capturing unpaused"),
        "refusal text on a signal exit is false: {text}"
    );
}

#[test]
fn always_wrap_keeps_refusal_text_without_signal() {
    let signals = SignalState::new();
    let text = format!(
        "{:#}",
        always_wrap(&signals, anyhow!("pause: something failed"))
    );
    assert!(
        text.contains("refused rather than capturing unpaused"),
        "genuine refusal text must be unchanged: {text}"
    );
}

#[test]
fn signal_settlement_forwards_the_retained_sigterm_identity() {
    let mut child = spawn("/bin/sleep", &["10"]);
    child.release().unwrap();
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    assert_eq!(
        settle_after_signal(&mut child, &signals).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
}

#[test]
fn graceful_termination_resumes_a_stopped_child_before_sigterm() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut child = spawn(sleeper, &[]);
    child.release().unwrap();
    unsafe { libc::kill(child.pid() as libc::pid_t, libc::SIGSTOP) };
    wait_until(
        || child_is_stopped(child.pid()),
        "the fixture child never entered the stopped state",
    );

    // A stopped child cannot observe SIGTERM: without a resume-first
    // it burns the whole grace window and dies by SIGKILL (137).
    assert_eq!(child.terminate_and_reap().unwrap(), 128 + libc::SIGTERM);
}

/// DR-LEAKED-STOPPED-HOLD regression: a test binary that dies without
/// unwinding runs no `Drop`. Model that by forgetting the owned children
/// of a test thread that then ends: both a stopped released command and
/// a stopped pre-exec child (whose release pipe stays open, so EOF cannot
/// end it) must still die by the test-only parent-death SIGKILL.
#[test]
fn stopped_children_die_with_the_test_thread_that_forked_them() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap().to_owned();
    let pids = std::thread::spawn(move || {
        let mut released = spawn(&sleeper, &[]);
        released.release().unwrap();
        let unreleased = spawn("/bin/sh", &["-c", "exit 0"]);
        wait_for_session_leader(&unreleased);
        for child in [&released, &unreleased] {
            child.pin().send_signal(libc::SIGSTOP).unwrap();
            wait_until(
                || child_is_stopped(child.pid()),
                "the owned child never entered the stopped state",
            );
        }
        let pids = [released.pid(), unreleased.pid()];
        // As if the test binary were killed here: no Drop, no reap, and
        // the pre-exec child's release pipe stays open.
        std::mem::forget(released);
        std::mem::forget(unreleased);
        pids
    })
    .join()
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut outcomes = Vec::new();
    for pid in pids {
        let mut status = 0;
        loop {
            // SAFETY: the pid is this process's own unreaped child.
            let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
            if waited == pid as libc::pid_t {
                outcomes.push(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL);
                break;
            }
            if Instant::now() >= deadline {
                for pid in pids {
                    // SAFETY: SIGKILL to this process's own unreaped child.
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                    // SAFETY: as above; reaps the child just killed.
                    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
                }
                panic!("a stopped child outlived the test thread that forked it: {pids:?}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(outcomes, [true, true], "both children must die by SIGKILL");
}

fn child_is_stopped(pid: u32) -> bool {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.split(' ').nth(2).is_some_and(|state| state == "T")
}

#[test]
fn signal_settlement_resumes_a_stopped_child_before_forwarding_sigterm() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut child = spawn(sleeper, &[]);
    child.release().unwrap();
    // The pause path holds the owned child in T (SIGSTOP) while the
    // observer is signalled; settle must resume it first, because a
    // stopped child cannot observe the forwarded SIGTERM and would
    // otherwise burn both grace windows before SIGKILL.
    unsafe { libc::kill(child.pid() as libc::pid_t, libc::SIGSTOP) };
    wait_until(
        || child_is_stopped(child.pid()),
        "the fixture child never entered the stopped state",
    );

    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    assert_eq!(
        settle_after_signal_with_grace(&mut child, &signals, Duration::from_millis(300)).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
}

/// F-25's other shape: the child held in T also refuses to exit on
/// SIGTERM. Settlement must resume it first, so the forwarded SIGTERM is
/// actually delivered (its handler runs) instead of pending behind the
/// stop, and then escalate to SIGKILL on its fixed budget: two grace
/// windows plus the final kill grace, never a wait on the child itself.
#[test]
fn operator_stop_delivers_sigterm_to_a_held_child_then_escalates_within_the_bound() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    let term_seen = directory.path().join("term-seen");
    // The paths travel as positional parameters, never as script text.
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            "exec 2>/dev/null; trap ': > \"$2\"' TERM; : > \"$1\"; while :; do sleep 1; done",
            "sh",
            ready.to_str().unwrap(),
            term_seen.to_str().unwrap(),
        ],
    );
    child.release().unwrap();
    wait_until(
        || ready.exists(),
        "the TERM fixture never installed its handler",
    );
    let rescue_pidfd = duplicate_fd(child.pin().pidfd().unwrap());
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(rescue_pidfd.as_fd()),
        "the fixture child never entered the stopped state",
    );

    let signals = Arc::new(SignalState::new());
    signals.observe(libc::SIGTERM);
    let grace = Duration::from_secs(1);
    let bound = grace.saturating_mul(2).saturating_add(FINAL_KILL_GRACE);
    let settling = Arc::clone(&signals);
    let (settled_tx, settled_rx) = std::sync::mpsc::channel();
    let started = Instant::now();
    let settle = std::thread::spawn(move || {
        let outcome = settle_after_signal_with_grace(&mut child, &settling, grace)
            .map_err(|error| format!("{error:#}"));
        settled_tx.send((outcome, child.is_reaped())).unwrap();
    });
    let settled = settled_rx.recv_timeout(bound);
    let elapsed = started.elapsed();
    if settled.is_err() {
        // Unwedge the harness before failing: kill the exact child.
        let _ = rescue_original_pidfd(
            rescue_pidfd.as_raw_fd(),
            &std::sync::atomic::AtomicBool::new(false),
        );
    }
    settle.join().unwrap();
    let (outcome, reaped) = settled.unwrap_or_else(|_| {
        panic!("settling a held child that survives SIGTERM overran its {bound:?} budget")
    });

    assert_eq!(outcome, Ok(ChildOutcome::Exited(128 + libc::SIGKILL)));
    assert!(reaped);
    assert!(
        term_seen.exists(),
        "the forwarded SIGTERM never reached the held child: it was not resumed first"
    );
    assert!(elapsed < bound, "settlement took {elapsed:?}");
}

/// The scripted half of a pause-held owned child: the authorization map,
/// the discovery queue, the coordinator's monotonic clock, and a count of
/// resumes. The clock advances by one tick per read, so no coordinator
/// deadline (the 500 ms cleanup bound included) depends on scheduling.
/// Everything else the shutdown test below drives is real — the
/// coordinator, the owned child, its pidfd SIGCONT, its `/proc` task
/// states, and the settlement path.
///
/// The F-T4-2 tick tests add several scripted pieces, so they can confirm
/// a full cycle, observe what a tick hands the capture loop, and price an
/// idle tick:
/// - a batch outcome (`required_complete`);
/// - whether a batch with records changes the attach plan
///   (`batch_changes_plan`, reported through `plan_changed` per tick);
/// - a successor stop on the first resume;
/// - counts of the scripted I/O.
///
/// All of these default to the shutdown test's behaviour.
#[derive(Default)]
struct HeldPause {
    authorization: Option<u64>,
    queue: std::collections::VecDeque<crate::discovery::pause::DiscoveryItem>,
    now_ns: u64,
    resumes: usize,
    required_complete: bool,
    batch_changes_plan: bool,
    plan_changed: bool,
    successor_on_resume: bool,
    hooks: Vec<u64>,
    resumed_at: Vec<u64>,
    authorization_reads: usize,
    dequeues: usize,
    arm_error: Option<String>,
    /// Post-release revalidation hands the queued record back as a
    /// deferred pause-owned item (the first hold right after release).
    deferred_revalidation: bool,
}

/// The helper's stop, as the kernel performs it: a loader hook in the
/// owned child consumes the ARMED authorization (REQUESTED), queues its
/// record stamped on the coordinator's clock (never older than the arm it
/// consumed), and its SIGSTOP holds the child. Returns the hook timestamp
/// that starts the stop's causal deadline.
fn helper_stop(child: &OwnedChild, held: &mut HeldPause) -> u64 {
    held.authorization = Some(p11scope_ebpf_common::PAUSE_REQUESTED);
    // SAFETY: DiscoveryRecord is plain old data; all-zero is valid.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.pid_tgid = u64::from(child.pid()) << 32;
    record.hook_ts_ns = held.now_ns;
    held.queue
        .push_back(crate::discovery::pause::DiscoveryItem::Record(record));
    held.hooks.push(record.hook_ts_ns);
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the helper's SIGSTOP never held the child",
    );
    record.hook_ts_ns
}

struct HeldPauseIo<'a> {
    child: &'a OwnedChild,
    held: &'a mut HeldPause,
    signals: &'a SignalState,
}

impl crate::discovery::pause::PauseIo for HeldPauseIo<'_> {
    fn now_ns(&mut self) -> std::result::Result<u64, String> {
        self.held.now_ns += 1;
        Ok(self.held.now_ns)
    }

    fn wait_one_ms(&mut self) -> std::result::Result<(), String> {
        self.held.now_ns += 1_000_000;
        Ok(())
    }

    fn task_states(
        &mut self,
        pid: u32,
    ) -> std::result::Result<std::collections::BTreeMap<u32, u8>, String> {
        crate::discovery::pause::read_task_states(pid)
    }

    fn task_samples(
        &mut self,
        pid: u32,
    ) -> std::result::Result<
        std::collections::BTreeMap<u32, crate::discovery::pause::TaskSample>,
        String,
    > {
        crate::discovery::pause::read_task_samples(pid)
    }

    fn last_hook_attach_boot_ns(&mut self) -> Option<u64> {
        crate::discovery::pause::last_hook_attach_boot_ns()
    }

    fn boot_now_ns(&mut self) -> Option<u64> {
        crate::discovery::pause::boot_ns()
    }

    fn dequeue(
        &mut self,
    ) -> std::result::Result<Option<crate::discovery::pause::DiscoveryItem>, String> {
        self.held.dequeues += 1;
        Ok(self.held.queue.pop_front())
    }

    fn arm(&mut self) -> std::result::Result<(), String> {
        if let Some(error) = self.held.arm_error.clone() {
            return Err(error);
        }
        self.held.authorization = Some(p11scope_ebpf_common::PAUSE_ARMED);
        Ok(())
    }

    fn authorization(&mut self) -> std::result::Result<Option<u64>, String> {
        self.held.authorization_reads += 1;
        Ok(self.held.authorization)
    }

    fn remove_authorization(&mut self) -> std::result::Result<Option<u64>, String> {
        Ok(self.held.authorization.take())
    }

    fn apply_batch(
        &mut self,
        records: Vec<p11scope_ebpf_common::DiscoveryRecord>,
        _: Option<u64>,
        _: bool,
        _: bool,
        _: &mut Option<crate::discovery::engine::TerminalBatch>,
    ) -> std::result::Result<
        crate::discovery::pause::PauseBatchOutcome,
        crate::discovery::pause::PauseBatchError,
    > {
        self.held.plan_changed |= self.held.batch_changes_plan && !records.is_empty();
        let mut outcome = crate::discovery::pause::PauseBatchOutcome::default();
        outcome.required_complete = self.held.required_complete;
        Ok(outcome)
    }

    fn account_unvalidated_records(&mut self, _: u64) {}

    fn reconcile_terminal_authority(
        &mut self,
        _: &mut Option<crate::discovery::engine::TerminalBatch>,
    ) -> std::result::Result<(), String> {
        Ok(())
    }

    fn cleanup_terminal_batch_without_replay(
        &mut self,
        _: &mut Option<crate::discovery::engine::TerminalBatch>,
    ) -> std::result::Result<(), String> {
        Ok(())
    }

    fn revalidate_after_release(
        &mut self,
        _: bool,
    ) -> std::result::Result<crate::discovery::pause::PauseRevalidationOutcome, String> {
        if self.held.deferred_revalidation
            && let Some(crate::discovery::pause::DiscoveryItem::Record(record)) =
                self.held.queue.pop_front()
        {
            let at = self.held.now_ns;
            return Ok(crate::discovery::pause::PauseRevalidationOutcome::Deferred(
                crate::discovery::pause::TimedItem::record_for_test(record, at),
            ));
        }
        Err("post-release revalidation is not part of shutdown".into())
    }

    fn marker_seen(&mut self) -> std::result::Result<bool, String> {
        Ok(false)
    }

    fn resume(&mut self) -> std::result::Result<(), String> {
        self.held.resumes += 1;
        self.held.resumed_at.push(self.held.now_ns);
        self.child.pin().send_signal(libc::SIGCONT)?;
        // A cascade: the child's next loader hook consumes the successor
        // the cycle installed before this resume, right after it.
        if std::mem::take(&mut self.held.successor_on_resume)
            && self.held.authorization == Some(p11scope_ebpf_common::PAUSE_ARMED)
        {
            helper_stop(self.child, self.held);
        }
        Ok(())
    }

    fn detach_pause_links(&mut self) -> std::result::Result<(), String> {
        Ok(())
    }

    fn same_generation(&mut self, pid: u32, generation: u64) -> std::result::Result<bool, String> {
        Ok(pid == self.child.pid()
            && generation == self.child.generation().get()
            && self.child.pin().still_the_same())
    }

    fn original_exited(&mut self) -> std::result::Result<bool, String> {
        self.child.pin().original_exited()
    }

    fn cancelled(&mut self) -> std::result::Result<bool, String> {
        Ok(self.signals.interrupted())
    }
}

impl TickPauseIo for HeldPauseIo<'_> {
    fn plan_changed(&self) -> bool {
        self.held.plan_changed
    }
}

/// F-25 end to end, without BPF: the kernel consumed the pause arm and the
/// helper's SIGSTOP holds the owned child when the capture ends — by an
/// operator SIGTERM, by `--duration`, or by a capture error — before any
/// capture tick serviced the stop. The two steps `Owned::finish` runs
/// (coordinator cleanup, then settlement) must resume the held child,
/// report the stop that never confirmed (`auto`: partial; `always`: a
/// required refusal), and settle the child well inside one TERM grace
/// window: terminated, or handed back running — never left in T.
#[test]
fn shutdown_resumes_reports_and_settles_a_child_held_by_an_unserviced_pause() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    for policy in [cli::PausePolicy::Auto, cli::PausePolicy::Always] {
        for end in [
            CaptureEnd::Signal,
            CaptureEnd::DurationExpired,
            CaptureEnd::Error,
        ] {
            let case = format!("{policy:?}/{end:?}");
            let mut child = spawn(sleeper.to_str().unwrap(), &[]);
            let pid = child.pid();
            let signals = SignalState::new();
            let mut held = HeldPause::default();
            let mut coordinator = {
                let mut io = HeldPauseIo {
                    child: &child,
                    held: &mut held,
                    signals: &signals,
                };
                let mut coordinator = PauseCoordinator::preflight(policy, &child, &mut io).unwrap();
                assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
                coordinator
            };
            child.release().unwrap();

            // The loader hook fires: the kernel's exchange consumes the
            // arm, the helper's record is queued, and its SIGSTOP holds
            // the child.
            held.authorization = Some(p11scope_ebpf_common::PAUSE_REQUESTED);
            // SAFETY: DiscoveryRecord is plain old data; all-zero is valid.
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.pid_tgid = u64::from(child.pid()) << 32;
            // Stamped on the scripted clock at the arm's tick, as the
            // kernel stamps it after the exchange: never older than the arm.
            record.hook_ts_ns = held.now_ns;
            held.queue
                .push_back(crate::discovery::pause::DiscoveryItem::Record(record));
            child.pin().send_signal(libc::SIGSTOP).unwrap();
            wait_until(
                || original_child_is_stopped(child.pin().pidfd().unwrap()),
                "the helper's SIGSTOP never held the child",
            );

            if end == CaptureEnd::Signal {
                signals.observe(libc::SIGTERM);
            }
            let started = Instant::now();
            let cleanup = {
                let mut io = HeldPauseIo {
                    child: &child,
                    held: &mut held,
                    signals: &signals,
                };
                coordinator.cleanup(&mut io)
            };
            assert!(
                !original_child_is_stopped(child.pin().pidfd().unwrap()),
                "{case}: the child is still held stopped after cleanup"
            );
            assert_eq!(
                held.resumes, 1,
                "{case}: cleanup resumes the held child once"
            );
            assert_eq!(held.authorization, None, "{case}");
            if policy == cli::PausePolicy::Auto {
                assert!(cleanup.is_ok(), "{case}: {cleanup:?}");
                assert_eq!(
                    coordinator.counters(),
                    crate::discovery::pause::PauseCounters {
                        attempts: 1,
                        confirmed: 0,
                        partial: 1,
                        unavailable: 0,
                    },
                    "{case}: the stop that never confirmed must be reported as partial"
                );
                assert_eq!(coordinator.status(), PauseStatus::Partial, "{case}");
            } else {
                let error = cleanup
                    .as_ref()
                    .expect_err("always refuses a stop that never confirmed");
                assert!(error.required() && !error.lifecycle(), "{case}: {error}");
                assert_eq!(coordinator.counters().confirmed, 0, "{case}");
            }

            let mut retained = Some(child);
            let mut pending = None;
            let mut exit_code = None;
            let mut requested_kill = false;
            let mut still_running = false;
            settle_owned_child(
                &mut retained,
                end,
                cleanup.is_ok(),
                false,
                &signals,
                &mut pending,
                &mut exit_code,
                &mut requested_kill,
                &mut still_running,
            )
            .unwrap();
            let elapsed = started.elapsed();

            assert!(
                elapsed < TERM_GRACE,
                "{case}: shutdown waited out a TERM grace window ({elapsed:?})"
            );
            if end == CaptureEnd::DurationExpired && cleanup.is_ok() {
                // `--duration` without `--kill-on-timeout` hands it back.
                assert_eq!(exit_code, None, "{case}");
                assert!(still_running, "{case}");
                let staged = pending.as_mut().expect("a staged running handoff");
                assert!(
                    !original_child_is_stopped(staged.pin().pidfd().unwrap()),
                    "{case}: a handed-back child is never left stopped"
                );
                staged.terminate_and_reap().unwrap();
            } else if end == CaptureEnd::Error || end == CaptureEnd::DurationExpired {
                // A capture error, or an expired duration whose pause
                // cleanup failed, hands the live child back running,
                // never stopped and never killed.
                assert_eq!(exit_code, None, "{case}");
                assert!(still_running, "{case}");
                assert!(pending.is_none(), "{case}: the error handoff commits");
                assert!(retained.is_none(), "{case}: the error handoff commits");
                assert_eq!(
                    unsafe { libc::kill(pid as libc::pid_t, 0) },
                    0,
                    "{case}: the error settlement killed the observed program"
                );
                assert_eq!(
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
                    0,
                    "{case}"
                );
                let mut status = 0;
                assert_eq!(
                    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                    pid as libc::pid_t,
                    "{case}"
                );
            } else {
                assert_eq!(
                    exit_code,
                    Some(128 + libc::SIGTERM),
                    "{case}: the resumed child must die by the SIGTERM it was sent"
                );
                assert!(!still_running, "{case}");
                assert!(retained.as_ref().unwrap().is_reaped(), "{case}");
                assert!(pending.is_none(), "{case}");
            }
        }
    }
}

/// One capture tick's pause step, composed as both capture loops compose
/// it for an owned explicit pause. The discovery gate asks `pause_stop_due`
/// between frames only.
/// - A pending stop runs the production between-frames step,
///   `pending_stop_pass`: all of `service_pending_stop` but its session
///   adapter.
/// - A frame pass services an armed pause through the same `service_pause`
///   entry that `drain_discovery_tick` calls. That wrapper, and its ordinary
///   fallback for a disabled policy, need BPF and do not arise here.
///
/// Returns the admitted pass and what the loop receives: the tick's
/// `(plan_changed, paused)`, or `Err` when the capture ends.
fn held_pause_tick(
    since_frame: Duration,
    drain: Duration,
    coordinator: &mut PauseCoordinator,
    io: &mut HeldPauseIo<'_>,
) -> (Option<DiscoveryPass>, Result<(bool, bool)>) {
    let pass = discovery_due(
        since_frame,
        drain,
        || pause_stop_due(coordinator, io),
        || false,
    );
    let handed = match pass {
        None => Ok((false, false)),
        Some(DiscoveryPass::PendingStop) => pending_stop_pass(coordinator, io),
        Some(DiscoveryPass::Frame) => {
            let serviced = service_pause(coordinator, io)
                .unwrap_or_else(|error| panic!("a frame pass failed: {error}"));
            assert!(serviced, "a frame pass must service an armed pause");
            Ok((io.plan_changed(), true))
        }
        // The held-child harness never stages discovery backlog: the
        // gate above always reports none, so this arm is unreachable.
        Some(DiscoveryPass::Backlog) => {
            unreachable!("held harness admits no backlog pass")
        }
    };
    (pass, handed)
}

/// One driven tick: the pass it admitted, then the `(plan_changed, paused)`
/// it handed the loop (both false when it ended the capture).
type HeldTick = (Option<DiscoveryPass>, bool, bool);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldStop {
    /// One helper stop, landing just after a frame.
    One,
    /// The same, and the successor its cycle installs is consumed right
    /// after that cycle's resume, so `observe_resumed` only acknowledges it.
    Cascade,
    /// The cascade with the first stop serviced by a frame, so only the
    /// successor waits between frames.
    CascadeAfterFrame,
    /// One stop whose required attachment fails: a genuinely failed cycle.
    Failed,
    /// One stop, with an operator stop already pending on the tick.
    Signalled,
}

#[derive(Debug, PartialEq, Eq)]
struct HeldStopOutcome {
    case: HeldStop,
    policy: cli::PausePolicy,
    /// The first two ticks.
    first_ticks: [HeldTick; 2],
    /// A tick's pause failure ended the capture.
    ended_by_pause_failure: bool,
    /// Whether the child was still stopped after the last tick.
    held_after_ticks: bool,
    counters_after_ticks: crate::discovery::pause::PauseCounters,
    /// After the capture's cleanup: the counters the report renders, and
    /// whether cleanup refused the run.
    counters_after_cleanup: crate::discovery::pause::PauseCounters,
    cleanup_refused: bool,
    resumes: usize,
    /// The scripted I/O of the idle ticks after the first two.
    idle_authorization_reads: usize,
    idle_dequeues: usize,
}

/// F-T4-2 end to end, without BPF. A real owned child is held stopped by
/// the helper's SIGSTOP, with REQUESTED and its record queued. The real
/// coordinator is driven through one capture tick's pause step at the
/// profile default drain interval, with `since_frame = 0` (the frame has
/// just run). The scripted clock advances one idle wait per tick, and the
/// ticks span the whole 500 ms causal budget.
///
/// The first tick must service the stop: confirmed, and the child resumed
/// (the kernel's waitid says so) before hook + 500 ms on the coordinator's
/// clock. In a cascade, the next tick must service the successor as well.
/// Afterwards an idle tick costs one authorization read while the
/// successor stays armed, and nothing once the pause is disarmed. The
/// semantics around it hold. A genuinely failed cycle still resumes the
/// child and goes partial under `auto`, and collects unpaused with an
/// unavailable gap under `always`. A pending operator stop wins: the tick
/// services nothing, and
/// cleanup resumes the child and reports the stop (`auto` partial, `always`
/// refused). Under the frame-only gate every stop stayed held through all
/// the ticks and cleanup reported it unconfirmed.
///
/// Each tick also records the `(plan_changed, paused)` it hands the loop.
/// A pause batch normally changes the attach plan (a new provider). One
/// `always` stop's batch attaches nothing new, because `always` stops on
/// every load, already-attached ones included. That tick pauses without a
/// plan change, so the pair's two halves can be told apart.
#[test]
fn a_pending_pause_stop_is_serviced_between_frames_within_its_causal_deadline() {
    use crate::cli::PausePolicy::{Always, Auto};
    use crate::discovery::pause::PauseCounters;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let budget = crate::discovery::pause::CYCLE_NS;
    let idle_wait = u64::try_from(READY_IDLE_POLL.as_nanos()).unwrap();
    let ticks = usize::try_from(budget / idle_wait).unwrap();
    let drain = PROFILE_CADENCE;
    let cases = [
        (HeldStop::One, Auto),
        (HeldStop::Cascade, Auto),
        (HeldStop::CascadeAfterFrame, Auto),
        (HeldStop::Failed, Auto),
        (HeldStop::Signalled, Auto),
        (HeldStop::One, Always),
        (HeldStop::Failed, Always),
        (HeldStop::Signalled, Always),
    ];
    let mut observed = Vec::new();
    let mut deadlines = Vec::new();
    for (case, policy) in cases {
        let mut child = spawn(sleeper.to_str().unwrap(), &[]);
        let signals = SignalState::new();
        let mut held = HeldPause {
            required_complete: case != HeldStop::Failed,
            batch_changes_plan: (case, policy) != (HeldStop::One, Always),
            successor_on_resume: matches!(case, HeldStop::Cascade | HeldStop::CascadeAfterFrame),
            ..HeldPause::default()
        };
        let mut coordinator = {
            let mut io = HeldPauseIo {
                child: &child,
                held: &mut held,
                signals: &signals,
            };
            let mut coordinator = PauseCoordinator::preflight(policy, &child, &mut io).unwrap();
            assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
            coordinator
        };
        child.release().unwrap();
        helper_stop(&child, &mut held);
        if case == HeldStop::Signalled {
            signals.observe(libc::SIGTERM);
        }

        let idle: HeldTick = (None, false, false);
        let mut first_ticks = [idle; 2];
        let mut idle_from = None;
        let mut ended_by_pause_failure = false;
        for tick in 0..ticks {
            if tick == 2 {
                idle_from = Some((held.authorization_reads, held.dequeues));
            }
            let since_frame = if tick == 0 && case == HeldStop::CascadeAfterFrame {
                drain
            } else {
                Duration::ZERO
            };
            // A fresh adapter per tick, as the loop builds one per pass.
            held.plan_changed = false;
            let mut io = HeldPauseIo {
                child: &child,
                held: &mut held,
                signals: &signals,
            };
            let (pass, handed) = held_pause_tick(since_frame, drain, &mut coordinator, &mut io);
            held.now_ns += idle_wait;
            let (plan_changed, paused) = handed.as_ref().map_or((false, false), |pair| *pair);
            if let Some(record) = first_ticks.get_mut(tick) {
                *record = (pass, plan_changed, paused);
            }
            if handed.is_err() {
                ended_by_pause_failure = true;
                break;
            }
        }
        let held_after_ticks = original_child_is_stopped(child.pin().pidfd().unwrap());
        let counters_after_ticks = coordinator.counters();
        let (idle_authorization_reads, idle_dequeues) = idle_from
            .map_or((0, 0), |(reads, dequeues)| {
                (held.authorization_reads - reads, held.dequeues - dequeues)
            });

        // The capture ends: `Owned::finish` runs the coordinator's cleanup.
        let cleanup = {
            let mut io = HeldPauseIo {
                child: &child,
                held: &mut held,
                signals: &signals,
            };
            coordinator.cleanup(&mut io)
        };
        if let Err(error) = &cleanup {
            assert!(
                error.required() && !error.lifecycle(),
                "{case:?}/{policy:?}: {error}"
            );
        }
        assert!(
            !original_child_is_stopped(child.pin().pidfd().unwrap()),
            "{case:?}/{policy:?}: the child is still held stopped after cleanup"
        );
        observed.push(HeldStopOutcome {
            case,
            policy,
            first_ticks,
            ended_by_pause_failure,
            held_after_ticks,
            counters_after_ticks,
            counters_after_cleanup: coordinator.counters(),
            cleanup_refused: cleanup.is_err(),
            resumes: held.resumes,
            idle_authorization_reads,
            idle_dequeues,
        });
        if matches!(
            case,
            HeldStop::One | HeldStop::Cascade | HeldStop::CascadeAfterFrame
        ) {
            deadlines.push((case, policy, held.hooks.clone(), held.resumed_at.clone()));
        }
        // Dropping the child kills and reaps it.
    }

    let idle: HeldTick = (None, false, false);
    let stop: HeldTick = (Some(DiscoveryPass::PendingStop), true, true);
    let confirmed = |stops| PauseCounters {
        attempts: stops,
        confirmed: stops,
        partial: 0,
        unavailable: 0,
    };
    let unconfirmed = |partial| PauseCounters {
        attempts: 1,
        confirmed: 0,
        partial,
        unavailable: 0,
    };
    let unavailable = || PauseCounters {
        attempts: 1,
        confirmed: 0,
        partial: 0,
        unavailable: 1,
    };
    let serviced = |case, policy, first_ticks, stops, idle_authorization_reads| HeldStopOutcome {
        case,
        policy,
        first_ticks,
        ended_by_pause_failure: false,
        held_after_ticks: false,
        counters_after_ticks: confirmed(stops),
        counters_after_cleanup: confirmed(stops),
        cleanup_refused: false,
        resumes: usize::try_from(stops).unwrap(),
        idle_authorization_reads,
        idle_dequeues: 0,
    };
    // Every confirmed stop keeps the owned epoch armed (GT-4), so after a
    // cascade too each idle tick reads the armed authorization once.
    let expected = [
        serviced(HeldStop::One, Auto, [stop, idle], 1, ticks - 2),
        serviced(HeldStop::Cascade, Auto, [stop, stop], 2, ticks - 2),
        serviced(
            HeldStop::CascadeAfterFrame,
            Auto,
            [(Some(DiscoveryPass::Frame), true, true), stop],
            2,
            ticks - 2,
        ),
        // The failed cycle resumes the child, counts one partial attempt
        // and retires re-arming; the capture continues.
        HeldStopOutcome {
            case: HeldStop::Failed,
            policy: Auto,
            first_ticks: [stop, idle],
            ended_by_pause_failure: false,
            held_after_ticks: false,
            counters_after_ticks: unconfirmed(1),
            counters_after_cleanup: unconfirmed(1),
            cleanup_refused: false,
            resumes: 1,
            idle_authorization_reads: 0,
            idle_dequeues: 0,
        },
        HeldStopOutcome {
            case: HeldStop::Signalled,
            policy: Auto,
            first_ticks: [idle, idle],
            ended_by_pause_failure: false,
            held_after_ticks: true,
            counters_after_ticks: PauseCounters::default(),
            counters_after_cleanup: unconfirmed(1),
            cleanup_refused: false,
            resumes: 1,
            idle_authorization_reads: 0,
            idle_dequeues: 0,
        },
        // Its batch attached nothing new: the tick pauses without a plan
        // change.
        serviced(
            HeldStop::One,
            Always,
            [(Some(DiscoveryPass::PendingStop), false, true), idle],
            1,
            ticks - 2,
        ),
        // The failed cycle resumes the child, counts one unavailable
        // attempt and collects unpaused; the capture continues.
        HeldStopOutcome {
            case: HeldStop::Failed,
            policy: Always,
            first_ticks: [(Some(DiscoveryPass::PendingStop), true, false), idle],
            ended_by_pause_failure: false,
            held_after_ticks: false,
            counters_after_ticks: unavailable(),
            counters_after_cleanup: unavailable(),
            cleanup_refused: false,
            resumes: 1,
            idle_authorization_reads: 0,
            idle_dequeues: 0,
        },
        HeldStopOutcome {
            case: HeldStop::Signalled,
            policy: Always,
            first_ticks: [idle, idle],
            ended_by_pause_failure: false,
            held_after_ticks: true,
            counters_after_ticks: PauseCounters::default(),
            counters_after_cleanup: unconfirmed(0),
            cleanup_refused: true,
            resumes: 1,
            idle_authorization_reads: 0,
            idle_dequeues: 0,
        },
    ];
    assert_eq!(observed, expected);

    for (case, policy, hooks, resumed_at) in deadlines {
        assert_eq!(
            hooks.len(),
            resumed_at.len(),
            "{case:?}/{policy:?}: one resume per stop"
        );
        for (hook, resumed) in hooks.iter().zip(&resumed_at) {
            assert!(
                *resumed <= hook + budget,
                "{case:?}/{policy:?}: the stop hooked at {hook} ns was resumed at \
                     {resumed} ns, past its {budget} ns causal deadline"
            );
        }
    }
}

/// A stop that lands during a held `auto` cycle cancels it; that is a
/// signal end, not a capture failure. The between-frames step hands the
/// tick back — the loop then observes the stop and still writes the
/// report — instead of failing the capture. The cancelled attempt counts
/// one partial, and the child is resumed, never stranded stopped. (The
/// gate already idles a stop that lands before the cycle; this covers a
/// stop that lands during it, which the gate cannot see.)
#[test]
fn a_stop_during_a_held_auto_cycle_hands_the_tick_back_for_a_signal_end() {
    use crate::discovery::pause::PauseCounters;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut child = spawn(sleeper.to_str().unwrap(), &[]);
    let signals = SignalState::new();
    let mut held = HeldPause {
        batch_changes_plan: true,
        ..HeldPause::default()
    };
    let mut coordinator = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        let mut coordinator =
            PauseCoordinator::preflight(crate::cli::PausePolicy::Auto, &child, &mut io).unwrap();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        coordinator
    };
    child.release().unwrap();
    helper_stop(&child, &mut held);
    // The operator stop lands while the child is held stopped.
    assert!(
        original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the helper stop must hold the child before the stop lands"
    );
    signals.observe(libc::SIGTERM);
    let mut io = HeldPauseIo {
        child: &child,
        held: &mut held,
        signals: &signals,
    };
    let handed = pending_stop_pass(&mut coordinator, &mut io);
    let (plan_changed, paused) =
        handed.expect("a stop during the hold ends the tick, not the capture");
    assert!(!paused, "the cancelled cycle serviced nothing");
    assert_eq!(
        (plan_changed, paused),
        (held.plan_changed, false),
        "the tick reports whatever the cancelled cycle applied"
    );
    assert_eq!(
        coordinator.counters(),
        PauseCounters {
            attempts: 1,
            confirmed: 0,
            partial: 1,
            unavailable: 0,
        },
        "the cancelled attempt counts one partial"
    );
    assert_eq!(
        coordinator.refusal(),
        None,
        "a handed-back auto cycle is a signal end, not a refusal"
    );
    assert!(
        !original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the cancelled cycle resumes the held child"
    );
    // Dropping the child kills and reaps it.
}

/// Arms a held-pause coordinator under `policy` for a freshly spawned
/// sleeper, releases the child and holds it stopped through the helper.
fn armed_and_held(
    policy: cli::PausePolicy,
    child: &mut OwnedChild,
    held: &mut HeldPause,
    signals: &SignalState,
) -> PauseCoordinator {
    let coordinator = {
        let mut io = HeldPauseIo {
            child: &*child,
            held: &mut *held,
            signals,
        };
        let mut coordinator = PauseCoordinator::preflight(policy, &*child, &mut io).unwrap();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        coordinator
    };
    child.release().unwrap();
    helper_stop(child, held);
    assert!(
        original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the helper stop must hold the child before the stop lands"
    );
    coordinator
}

/// The `always` twin of the held-cycle stop: a required pause keeps
/// refusing. The between-frames step fails the capture with the
/// cancellation (production still seals the report: data always), the
/// refused attempt counts one partial, and the child is resumed, never
/// stranded stopped.
#[test]
fn a_stop_during_a_held_always_cycle_still_refuses_with_the_cancellation() {
    use crate::discovery::pause::{PauseCounters, PauseRefusal};
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut child = spawn(sleeper.to_str().unwrap(), &[]);
    let signals = SignalState::new();
    let mut held = HeldPause {
        batch_changes_plan: true,
        ..HeldPause::default()
    };
    let mut coordinator = armed_and_held(cli::PausePolicy::Always, &mut child, &mut held, &signals);
    signals.observe(libc::SIGTERM);
    let mut io = HeldPauseIo {
        child: &child,
        held: &mut held,
        signals: &signals,
    };
    let error = pending_stop_pass(&mut coordinator, &mut io)
        .expect_err("a required pause refuses a stop during its hold");
    assert!(
        format!("{error:#}").contains("pause coordination cancelled"),
        "the refusal names the cancellation: {error:#}"
    );
    assert_eq!(
        coordinator.counters(),
        PauseCounters {
            attempts: 1,
            confirmed: 0,
            partial: 1,
            unavailable: 0,
        },
        "the refused attempt counts one partial"
    );
    assert_eq!(
        coordinator.refusal(),
        Some(PauseRefusal::Interrupted),
        "a stop during the hold refuses as interrupted"
    );
    assert!(
        !original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the cancelled cycle resumes the held child"
    );
}

/// A stop landing in the first hold right after release (post-release
/// revalidation services a deferred stop) is the same signal end as a
/// stop during a tick's hold: under `auto` the step hands back so the
/// loop observes the stop and writes the report, counting one partial;
/// under `always` it still refuses with the cancellation. The child is
/// resumed either way.
#[test]
fn a_stop_during_the_post_release_hold_ends_auto_by_signal_and_refuses_always() {
    use crate::discovery::pause::PauseCounters;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    for policy in [cli::PausePolicy::Auto, cli::PausePolicy::Always] {
        let mut child = spawn(sleeper.to_str().unwrap(), &[]);
        let signals = SignalState::new();
        let mut held = HeldPause {
            deferred_revalidation: true,
            ..HeldPause::default()
        };
        let mut coordinator = armed_and_held(policy, &mut child, &mut held, &signals);
        signals.observe(libc::SIGTERM);
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        let revalidated = post_release_pass(&mut coordinator, &mut io);
        if policy == cli::PausePolicy::Auto {
            revalidated.expect("auto: a stop during the post-release hold is a signal end");
            assert_eq!(
                coordinator.counters(),
                PauseCounters {
                    attempts: 1,
                    confirmed: 0,
                    partial: 1,
                    unavailable: 0,
                },
                "auto: the cancelled attempt counts one partial"
            );
        } else {
            let error = revalidated.expect_err("always: a required pause refuses");
            assert!(
                format!("{error:#}").contains("pause coordination cancelled"),
                "always: the refusal names the cancellation: {error:#}"
            );
        }
        assert!(
            !original_child_is_stopped(child.pin().pidfd().unwrap()),
            "{policy:?}: the cancelled cycle resumes the held child"
        );
    }
}

/// Settling an owned-run pause preflight: success passes the coordinator
/// through; an `auto` failure degrades to one counted partial attempt
/// with arming disabled (the child runs free); `always` and `never`
/// failures propagate to the caller, which fails the run.
#[test]
fn auto_preflight_failure_degrades_to_one_partial_attempt() {
    use crate::discovery::pause::PauseCounters;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let child = spawn(sleeper.to_str().unwrap(), &[]);
    let mut degraded = settle_pause_preflight(
        crate::cli::PausePolicy::Auto,
        Err(anyhow::anyhow!("probe: no pidfd signal authority")),
        child.pid(),
        child.generation().get(),
    )
    .expect("auto degrades, never fails the child");
    assert_eq!(
        degraded.counters(),
        PauseCounters {
            attempts: 1,
            confirmed: 0,
            partial: 1,
            unavailable: 0,
        },
        "the degrade counts one partial attempt"
    );
    assert_eq!(degraded.status(), PauseStatus::Partial);
    let signals = SignalState::new();
    let mut held = HeldPause::default();
    let mut io = HeldPauseIo {
        child: &child,
        held: &mut held,
        signals: &signals,
    };
    assert_eq!(
        degraded.arm(&mut io).unwrap(),
        ArmResult::Disabled,
        "the degraded coordinator never arms"
    );
    assert_eq!(
        child.pin().original_exited(),
        Ok(false),
        "the child runs free, never killed by the degrade"
    );
    // Dropping the child kills and reaps it.
}

#[test]
fn non_auto_preflight_failures_propagate_to_fail_the_run() {
    for policy in [
        crate::cli::PausePolicy::Always,
        crate::cli::PausePolicy::Never,
    ] {
        match settle_pause_preflight(
            policy,
            Err(anyhow::anyhow!("probe: no pidfd signal authority")),
            7,
            9,
        ) {
            Ok(_) => panic!("{policy:?}: non-auto failures propagate"),
            Err(error) => assert!(
                format!("{error}").contains("no pidfd signal authority"),
                "{policy:?}: the cause survives: {error}"
            ),
        }
    }
}

#[test]
fn successful_preflight_passes_the_coordinator_through() {
    use crate::discovery::pause::PauseCounters;
    let through = PauseCoordinator::degraded_auto(7, 9);
    let settled = settle_pause_preflight(crate::cli::PausePolicy::Auto, Ok(through), 7, 9)
        .expect("success passes through");
    assert_eq!(
        settled.counters(),
        PauseCounters {
            attempts: 1,
            confirmed: 0,
            partial: 1,
            unavailable: 0,
        },
        "the coordinator passes through untouched"
    );
}

#[test]
fn member_stop_start_refusal_files_the_named_gap_without_counts() {
    let mut engine = crate::discovery::engine::Engine::empty_for_test();
    let out = start_run_member_stops_with(&mut engine, || {
        Err(anyhow::anyhow!("loading the member-stop object failed"))
    });
    assert!(out.is_none());
    let skips = engine.object_skips_for_test();
    assert_eq!(skips.len(), 1);
    assert_eq!(skips[0].subject, crate::render::MEMBER_STOP_SKIP_SUBJECT);
    assert_eq!(
        skips[0].reason,
        crate::render::MEMBER_STOP_UNAVAILABLE_REASON
    );
    // Repeat filings dedupe to the one row.
    let out =
        start_run_member_stops_with(&mut engine, || Err(anyhow::anyhow!("still unavailable")));
    assert!(out.is_none());
    assert_eq!(engine.object_skips_for_test().len(), 1);
}

/// U-19: the live discovery-noise summary is flushed on every
/// `run_loop` exit, including a failed or second-signal-abandoned
/// capture: no `?` may return between the capture call and the flush.
/// `run_loop` needs a live session, so the order is pinned statically.
#[test]
fn run_loop_reports_discovery_noise_before_returning_a_capture_error() {
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn run_loop");
    let flush = body
        .find("engine.report_discovery_noise();")
        .expect("run_loop flushes the discovery noise");
    let captures = &body[body.find("let evidence = match kind {").unwrap()..flush];
    assert!(captures.contains("capture_profile("));
    assert!(captures.contains("capture_trace("));
    assert!(
        !captures.contains(")?"),
        "a capture error must not return before the noise flush"
    );
    assert!(
        body[flush..]
            .trim_start_matches("engine.report_discovery_noise();")
            .contains("evidence"),
        "run_loop returns the capture result after the flush"
    );
}

/// SG-I7/M11: a second-SIGINT cleanup abandon reaches `main` through
/// every stop-path combinator as the typed outcome (exit 130), and the
/// error line is suppressed only when the abandon is the whole story.
#[test]
fn a_second_signal_abandon_survives_every_stop_path_combinator() {
    let interrupted = || anyhow::Error::new(crate::attach::CleanupInterrupted);
    let alone = combine_detach::<()>(Ok(()), Err(interrupted())).unwrap_err();
    assert_eq!(failure_exit_code(&alone), 130, "{alone:#}");
    assert!(failure_already_reported(&alone), "{alone:#}");
    let quiesce = finish_quiesce_error(
        anyhow!("terminal quiescence failed"),
        Ok(CaptureEnd::Signal),
        &mut (),
        |_| {},
        |_, _| Ok(()),
        |_| Ok(()),
        |_| Err(interrupted()),
    );
    let quiesce_publish_failed = finish_quiesce_error(
        anyhow!("terminal quiescence failed"),
        Ok(CaptureEnd::Signal),
        &mut (),
        |_| {},
        |_, _| Ok(()),
        |_| Err(anyhow!("seal failed")),
        |_| Err(interrupted()),
    );
    let preflight = combine_preflight_failure_with(
        anyhow!("pause preflight"),
        || Err(interrupted()),
        || Err(anyhow!("settling the child")),
    );
    for (name, error) in [
        (
            "terminal + detach",
            combine_detach::<()>(Err(anyhow!("publish failed")), Err(interrupted())).unwrap_err(),
        ),
        (
            "capture failure",
            combine_capture_failure(anyhow!("loop failed"), Ok(()), Err(interrupted())),
        ),
        (
            "capture + settle failure",
            combine_capture_failure(
                anyhow!("loop failed"),
                Err(anyhow!("settle failed")),
                Err(interrupted()),
            ),
        ),
        ("quiesce failure", quiesce),
        ("quiesce + publish failure", quiesce_publish_failed),
        ("preflight failure", preflight),
        (
            "run --pause always",
            always_wrap(
                &SignalState::new(),
                combine_capture_failure(anyhow!("loop failed"), Ok(()), Err(interrupted())),
            ),
        ),
    ] {
        assert_eq!(failure_exit_code(&error), 130, "{name}: {error:#}");
        assert!(
            !failure_already_reported(&error),
            "{name}: the primary failure still needs its line: {error:#}"
        );
        // DR-RETRO-C6-2: the abandon is named once, never repeated by
        // the typed outer context that keeps exit 130.
        assert_eq!(
            format!("{error:#}").matches("second SIGINT").count(),
            1,
            "{name}: {error:#}"
        );
    }
    let ordinary = combine_detach::<()>(Ok(()), Err(anyhow!("detach failed"))).unwrap_err();
    assert_eq!(failure_exit_code(&ordinary), 1);
    assert!(!failure_already_reported(&ordinary));
}

/// The abandon's own context survives the de-duplication; only its
/// repeated text is dropped.
#[test]
fn also_failed_names_a_second_signal_abandon_once_and_keeps_its_context() {
    let secondary =
        anyhow::Error::new(crate::attach::CleanupInterrupted).context("closing 3 links");
    let combined = also_failed(anyhow!("loop failed"), secondary, "detaching");
    let rendered = format!("{combined:#}");
    assert_eq!(rendered.matches("second SIGINT").count(), 1, "{rendered}");
    assert!(
        rendered.contains("detaching also failed: closing 3 links: loop failed"),
        "{rendered}"
    );
    assert_eq!(failure_exit_code(&combined), 130);
    let bare = also_failed(
        anyhow!("loop failed"),
        anyhow::Error::new(crate::attach::CleanupInterrupted),
        "detaching",
    );
    assert!(
        format!("{bare:#}").ends_with("detaching also failed: loop failed"),
        "{bare:#}"
    );
}

#[test]
fn also_failed_keeps_both_causes_in_order() {
    // WINS: one "also failed" core behind the four combine_* helpers.
    let chained = also_failed(anyhow!("primary"), anyhow!("secondary"), "cleanup");
    let rendered = format!("{chained:#}");
    assert!(
        rendered.contains("cleanup also failed: secondary"),
        "{rendered}"
    );
    assert!(rendered.contains("primary"), "{rendered}");
}

#[test]
fn capture_error_keeps_cleanup_and_settlement_context() {
    let finish = combine_finish_errors(
        Err(anyhow!("cleanup failed")),
        Err(anyhow!("settlement failed")),
    )
    .unwrap_err();
    let finish_rendered = format!("{finish:#}");
    assert!(
        finish_rendered.contains("cleanup failed"),
        "{finish_rendered}"
    );
    assert!(
        finish_rendered.contains("settlement failed"),
        "{finish_rendered}"
    );

    let error = combine_capture_failure(
        anyhow!("capture failed"),
        Err(finish),
        Err(anyhow!("detach failed")),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("capture failed"), "{rendered}");
    assert!(rendered.contains("cleanup failed"), "{rendered}");
    assert!(rendered.contains("settlement failed"), "{rendered}");
    assert!(rendered.contains("detach failed"), "{rendered}");

    let terminal = combine_detach::<()>(
        Err(anyhow!("terminal failed")),
        Err(anyhow!("detach failed")),
    );
    let terminal_rendered = format!("{:#}", terminal.unwrap_err());
    assert!(
        terminal_rendered.contains("terminal failed"),
        "{terminal_rendered}"
    );
    assert!(
        terminal_rendered.contains("detach failed"),
        "{terminal_rendered}"
    );
}

#[test]
fn drop_closes_the_barrier_and_reaps_an_unreleased_child() {
    let unreleased_pid = {
        let child = spawn("/bin/sleep", &["10"]);
        child.pid()
    };
    let invalid_handoff_pid = {
        let mut child = spawn("/bin/sleep", &["10"]);
        let pid = child.pid();
        assert!(child.hand_off_running().is_err());
        pid
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while [unreleased_pid, invalid_handoff_pid]
        .into_iter()
        .any(|pid| std::path::Path::new(&format!("/proc/{pid}")).exists())
    {
        assert!(
            Instant::now() < deadline,
            "owned child was not reaped by drop"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// MED (forward_signal): a child that exited before the first forwarded
/// signal settles as Exited, never as a forwarding error — its pin reads
/// "no longer active", so settle reaps the natural exit instead.
#[test]
fn settle_after_signal_reaps_a_child_that_exited_first() {
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    wait_until(
        || child.pin.wait_ready(Some(Duration::ZERO)).unwrap(),
        "the true fixture never exited",
    );
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    let outcome = settle_after_signal_with_grace(&mut child, &signals, Duration::from_millis(50))
        .expect("a pre-exited child settles as Exited, not as an error");
    assert_eq!(outcome, ChildOutcome::Exited(0));
}

#[test]
fn completed_generation_cannot_authorize_a_later_child_action() {
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    assert!(child.forward_signal(libc::SIGTERM).is_err());
    assert!(child.terminate_and_reap().is_err());
}

// ---- Slice 1b-2 error taxonomy (design §10.3) -----------------------

/// Name errors precede hazard errors: the fail-fast target check
/// refuses what is neither ELF nor script before any kernel
/// verdict is consulted, exactly as `spawn` would at the fork.
/// Scripts pass (pinned separately); a runnable ELF passes too.
#[test]
fn unrunnable_targets_are_refused_by_name_before_the_preflight() {
    let dir = tempfile::tempdir().unwrap();
    let blob = dir.path().join("blob");
    std::fs::write(&blob, "not an executable\n").unwrap();
    std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o755)).unwrap();
    let error = check_owned_target_runnable(blob.as_os_str(), &[], None).unwrap_err();
    let text = format!("{error}");
    assert!(
        text.contains("must be an ELF executable or a #! script"),
        "{text}"
    );
    assert!(check_owned_target_runnable(std::ffi::OsStr::new("/bin/true"), &[], None).is_ok());
}

/// An unknown invoker (a `--user` that resolves nowhere leaves
/// none) hides the interpreter token of a snap-starting script
/// refusal (fail-closed) while still naming the snap application.
#[test]
fn runnable_check_without_an_invoker_hides_the_token() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("firefox");
    std::fs::write(&script, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    // An unresolvable `--user` leaves no invoker identity; the
    // snap-starting shape keeps the token-hiding rule under test.
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = check_owned_target_runnable_with(
        script.as_os_str(),
        &[],
        Some(std::ffi::OsStr::new("")),
        Path::new("/"),
        None,
        &probes,
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.contains("is a script that starts the snap application firefox"),
        "{text}"
    );
    assert!(!text.contains("/bin/sh"), "{text}");
}

/// The invoker mapping behind the runnable pre-check is fail-closed:
/// a `--user` that resolves nowhere leaves no invoker, so the
/// snap-starting refusal hides the interpreter token. Deterministic
/// under any credentials: an unknown account errors both as root
/// (unknown account) and without root (`--user` needs root).
#[test]
fn runnable_check_invoker_mapping_hides_the_token_for_an_unknown_user() {
    assert_eq!(
        invoker_for_runnable_check(Some(OsStr::new("p11scope-definitely-no-such-user"))),
        None
    );
}

fn snap_probes<'a>(
    exists: &'a dyn Fn(&Path) -> bool,
    is_runnable: &'a dyn Fn(&Path) -> bool,
    resolve: &'a dyn Fn(&Path) -> Option<PathBuf>,
) -> SnapProbes<'a> {
    SnapProbes {
        exists,
        is_runnable,
        resolve,
    }
}

/// Snap commands start through snap-confine, whose file capabilities
/// no_new_privs withholds: refuse by name before the fork with the
/// working alternatives instead of letting snap-confine fail later.
/// The attach path is recommended first; naming the in-snap binary
/// comes second with its confinement cost, since it weakens the
/// application's own sandbox under no_new_privs.
#[test]
fn snap_launchers_are_refused_by_name_with_the_attach_alternative() {
    for (program, path) in [
        ("/snap/bin/firefox", None),
        ("firefox", Some("/nonexistent-dir:/snap/bin")),
    ] {
        let exists = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
        let is_runnable = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
        let resolve_none = |_: &Path| None;
        let probes = snap_probes(&exists, &is_runnable, &resolve_none);
        let error = snap_launcher_refusal(
            std::ffi::OsStr::new(program),
            &[],
            path.map(std::ffi::OsStr::new),
            Path::new("/"),
            &probes,
        )
        .unwrap_or_else(|| panic!("{program} must be refused"));
        let text = error.to_string();
        assert!(text.contains("firefox is a snap application"), "{text}");
        assert!(text.contains("no_new_privs"), "{text}");
        assert!(text.contains("p11scope profile --pid <pid>"), "{text}");
        assert!(text.contains("p11scope inspect --system"), "{text}");
        let attach = text.find("Recommended:").expect("attach first: {text}");
        let direct = text
            .find("Alternatively, name the program inside the snap directly")
            .expect("direct binary second: {text}");
        assert!(attach < direct, "{text}");
        assert!(text.contains("outside snap confinement"), "{text}");
        assert!(
            text.contains("browser sandboxes are weaker under no_new_privs"),
            "{text}"
        );
        assert!(text.contains("throwaway profile"), "{text}");
        assert!(
            text.contains("/snap/firefox/current/usr/lib/firefox/firefox"),
            "{text}"
        );
    }
    // Not a snap: an ordinary binary, a PATH hit before /snap/bin, a
    // /snap/bin name that does not exist, or an ELF binary that merely
    // lives under /snap (the refusal is for /snap/bin launchers only,
    // never a /snap prefix).
    for (program, path) in [
        ("/usr/bin/true", None),
        ("firefox", Some("/usr/bin:/snap/bin")),
        ("/snap/bin/absent", None),
        ("/snap/firefox/current/usr/lib/firefox/firefox", None),
    ] {
        let exists = |candidate: &Path| {
            candidate == Path::new("/snap/bin/firefox")
                || candidate == Path::new("/usr/bin/firefox")
                || candidate == Path::new("/usr/bin/true")
                || candidate == Path::new("/snap/firefox/current/usr/lib/firefox/firefox")
        };
        let is_runnable = |candidate: &Path| {
            candidate == Path::new("/snap/bin/firefox")
                || candidate == Path::new("/usr/bin/firefox")
                || candidate == Path::new("/usr/bin/true")
                || candidate == Path::new("/snap/firefox/current/usr/lib/firefox/firefox")
        };
        let resolve_none = |_: &Path| None;
        let probes = snap_probes(&exists, &is_runnable, &resolve_none);
        assert!(
            snap_launcher_refusal(
                std::ffi::OsStr::new(program),
                &[],
                path.map(std::ffi::OsStr::new),
                Path::new("/"),
                &probes,
            )
            .is_none(),
            "{program} {path:?}"
        );
    }
}

/// Other snaps get the generic in-snap path; only Firefox names its
/// exact binary.
#[test]
fn snap_refusal_uses_a_generic_example_for_other_snaps() {
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/spotify");
    let is_runnable = |candidate: &Path| candidate == Path::new("/snap/bin/spotify");
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = snap_launcher_refusal(
        std::ffi::OsStr::new("/snap/bin/spotify"),
        &[],
        None,
        Path::new("/"),
        &probes,
    )
    .expect("spotify must be refused")
    .to_string();
    assert!(text.contains("spotify is a snap application"), "{text}");
    assert!(text.contains("/snap/<snap>/current/<program>"), "{text}");
    assert!(!text.contains("/snap/firefox/"), "{text}");
}

/// The pre-check is not fooled by the system launcher directory or
/// by `.`/`..`/relative spellings of a launcher path.
#[test]
fn snap_precheck_covers_system_dir_and_dotdot_and_relative_spellings() {
    let exists = |candidate: &Path| {
        [
            "/var/lib/snapd/snap/bin/firefox",
            "/snap/bin/../bin/firefox",
            "/snap/./bin/firefox",
            "bin/firefox",
        ]
        .iter()
        .any(|hit| candidate == Path::new(hit))
    };
    let is_runnable = |candidate: &Path| candidate == Path::new("bin/firefox");
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    for (program, path, cwd) in [
        ("/var/lib/snapd/snap/bin/firefox", None, "/"),
        ("/snap/bin/../bin/firefox", None, "/"),
        ("/snap/./bin/firefox", None, "/"),
        ("bin/firefox", None, "/snap"),
        ("firefox", Some("bin"), "/snap"),
    ] {
        assert!(
            snap_launcher_refusal(
                std::ffi::OsStr::new(program),
                &[],
                path.map(std::ffi::OsStr::new),
                Path::new(cwd),
                &probes,
            )
            .is_some(),
            "{program} {path:?} from {cwd} must be refused"
        );
    }
    // A `..` spelling that escapes the launcher directory is not a
    // launcher.
    assert!(
        snap_launcher_refusal(
            std::ffi::OsStr::new("/snap/bin/../usr/bin/firefox"),
            &[],
            None,
            Path::new("/"),
            &probes,
        )
        .is_none(),
        "a spelling outside the launcher directories must not refuse"
    );
}

/// Whatever the spelling, a target resolving to the snap binary is a
/// snap launch — except `snap` itself, which only `snap run` turns
/// into a confined launch.
#[test]
fn snap_precheck_follows_resolution_to_the_snap_binary_and_snap_run() {
    let exists = |_: &Path| false;
    let is_runnable = |candidate: &Path| {
        candidate == Path::new("/usr/bin/snap") || candidate == Path::new("/opt/alias/spotify")
    };
    let resolve = |candidate: &Path| -> Option<PathBuf> {
        if candidate == Path::new("/opt/alias/spotify") || candidate == Path::new("/usr/bin/snap") {
            Some(PathBuf::from("/usr/bin/snap"))
        } else if candidate == Path::new("/opt/alias/tool") {
            Some(PathBuf::from("/opt/alias/tool"))
        } else {
            None
        }
    };
    let probes = snap_probes(&exists, &is_runnable, &resolve);
    let run_firefox = [OsString::from("run"), OsString::from("firefox")];
    let text = snap_launcher_refusal(
        std::ffi::OsStr::new("/opt/alias/spotify"),
        &[],
        None,
        Path::new("/"),
        &probes,
    )
    .expect("a name resolving to the snap binary must be refused")
    .to_string();
    assert!(text.contains("spotify is a snap application"), "{text}");
    let text = snap_launcher_refusal(
        std::ffi::OsStr::new("snap"),
        &run_firefox,
        Some(std::ffi::OsStr::new("/usr/bin")),
        Path::new("/"),
        &probes,
    )
    .expect("snap run must be refused")
    .to_string();
    assert!(text.contains("firefox is a snap application"), "{text}");
    assert!(text.contains("`snap run firefox`"), "{text}");
    // `snap` without `run` is not a confined launch.
    for args in [
        vec![OsString::from("list")],
        vec![],
        vec![OsString::from("run"), OsString::from("--help")],
    ] {
        // `snap run --help` names no application: still a snap
        // invocation, refused without an application name.
        let refusal = snap_launcher_refusal(
            std::ffi::OsStr::new("snap"),
            &args,
            Some(std::ffi::OsStr::new("/usr/bin")),
            Path::new("/"),
            &probes,
        );
        if args.first().is_some_and(|arg| arg == "run") {
            let text = refusal.expect("snap run must be refused").to_string();
            assert!(
                text.contains("`snap run` starts a snap application"),
                "{text}"
            );
        } else {
            assert!(refusal.is_none(), "snap {args:?} must not be refused");
        }
    }
    // A name resolving to itself is not a snap launch.
    assert!(
        snap_launcher_refusal(
            std::ffi::OsStr::new("/opt/alias/tool"),
            &[],
            None,
            Path::new("/"),
            &probes,
        )
        .is_none(),
        "a name resolving to itself must not be refused"
    );
}

/// Ubuntu's `/usr/bin/firefox` wrapper shape: a script whose basename
/// is a snap launcher gets the snap reason, not the interpreter
/// detour that would fail later inside snap-confine.
#[test]
fn script_starting_a_snap_application_gets_the_snap_reason() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("firefox");
    std::fs::write(&script, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let invoker = ChildIdentity::for_invoker()
        .ok()
        .map(|identity| (identity.uid, identity.gid));
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = check_owned_target_runnable_with(
        script.as_os_str(),
        &[],
        Some(std::ffi::OsStr::new("")),
        Path::new("/"),
        invoker,
        &probes,
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.contains(
            "is a script for /bin/sh that starts the snap application firefox \
                 (/snap/bin/firefox)"
        ),
        "{text}"
    );
    assert!(text.contains("snap-confine"), "{text}");
    assert!(text.contains("Recommended:"), "{text}");
    assert!(
        !text.contains("p11scope run -- /bin/sh"),
        "the failing interpreter detour must not be suggested: {text}"
    );
}

/// The snap-starting script refusal is printed to a terminal:
/// control bytes in the `#!` token and in the resolved path render
/// escaped, never raw.
#[test]
fn snap_script_refusal_escapes_control_bytes_in_token_and_path() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("we\x11ird");
    std::fs::write(&script, "#!bad\x07interp --flag\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let invoker = ChildIdentity::for_invoker()
        .ok()
        .map(|identity| (identity.uid, identity.gid));
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/we\x11ird");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = check_owned_target_runnable_with(
        script.as_os_str(),
        &[],
        Some(std::ffi::OsStr::new("")),
        Path::new("/"),
        invoker,
        &probes,
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.contains("bad\\u{7}interp"),
        "the token must render escaped: {text}"
    );
    assert!(
        !text.contains("bad\x07interp"),
        "no raw control byte from the token: {text}"
    );
    assert!(
        text.contains("we\\u{11}ird"),
        "the path must render escaped: {text}"
    );
    assert!(
        !text.contains("we\x11ird"),
        "no raw control byte from the path: {text}"
    );
}

/// The snap-starting script refusal runs as the observer (possibly
/// root via sudo) but the `#!` token is only shown when the invoker
/// could read the file itself: owner, primary group, or other read
/// bits decide.
#[test]
fn snap_script_token_is_hidden_from_an_invoker_who_cannot_read_it() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("guarded");
    std::fs::write(&script, "#!/bin/sh\nexec /snap/bin/guarded \"$@\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let meta = std::fs::metadata(&script).unwrap();
    let (owner, group) = (meta.uid(), meta.gid());
    let other = owner.wrapping_add(1);
    let other_group = group.wrapping_add(1);
    assert_ne!(other, owner);
    assert_ne!(other_group, group);
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/guarded");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let refusal = |invoker: Option<(u32, u32)>| {
        check_owned_target_runnable_with(
            script.as_os_str(),
            &[],
            Some(std::ffi::OsStr::new("")),
            Path::new("/"),
            invoker,
            &probes,
        )
        .unwrap_err()
        .to_string()
    };
    // Owner-readable: the owner sees the token, anyone else does not.
    let text = refusal(Some((owner, group)));
    assert!(text.contains("is a script for /bin/sh"), "{text}");
    let text = refusal(Some((other, other_group)));
    assert!(
        text.contains("is a script that starts the snap application guarded"),
        "{text}"
    );
    assert!(!text.contains("is a script for"), "{text}");
    // Group-readable: the primary group sees the token.
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o750)).unwrap();
    let text = refusal(Some((other, group)));
    assert!(text.contains("is a script for /bin/sh"), "{text}");
    let text = refusal(Some((other, other_group)));
    assert!(
        text.contains("is a script that starts the snap application guarded"),
        "{text}"
    );
    // Other-readable: everyone sees the token.
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o705)).unwrap();
    let text = refusal(Some((other, other_group)));
    assert!(text.contains("is a script for /bin/sh"), "{text}");
}

/// The readability check behind the token drop: owner bits, else
/// the primary group's, else other's; root reads anything. Write
/// and execute bits never grant a read.
#[test]
fn invoker_read_check_follows_owner_group_other_bits() {
    for (meta_uid, meta_gid, mode, uid, gid, expected) in [
        (1000, 100, 0o600, 1000, 100, true),
        (1000, 100, 0o000, 1000, 100, false),
        (1000, 100, 0o100, 1000, 100, false),
        (1000, 100, 0o040, 2000, 100, true),
        (1000, 100, 0o040, 2000, 200, false),
        (1000, 100, 0o400, 2000, 100, false),
        (1000, 100, 0o004, 2000, 200, true),
        (1000, 100, 0o006, 2000, 200, true),
        (1000, 100, 0o002, 2000, 200, false),
        (1000, 100, 0o000, 0, 0, true),
    ] {
        assert_eq!(
            invoker_can_read_file(meta_uid, meta_gid, mode, uid, gid),
            expected,
            "meta {meta_uid}:{meta_gid} {mode:o} invoker {uid}:{gid}"
        );
    }
}

/// The snap-starting script refusal hides the token the same way when
/// the invoker could not read the file.
#[test]
fn snap_script_refusal_hides_an_unreadable_token() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("firefox");
    std::fs::write(&script, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let meta = std::fs::metadata(&script).unwrap();
    let invoker = Some((meta.uid().wrapping_add(1), meta.gid().wrapping_add(1)));
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = check_owned_target_runnable_with(
        script.as_os_str(),
        &[],
        Some(std::ffi::OsStr::new("")),
        Path::new("/"),
        invoker,
        &probes,
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.contains("is a script that starts the snap application firefox (/snap/bin/firefox)"),
        "{text}"
    );
    assert!(!text.contains("is a script for"), "{text}");
    assert!(text.contains("snap-confine"), "{text}");
}

/// Over-refusal: a dangling `/snap/bin/tool` (lstat hit, not runnable)
/// with a later runnable `/usr/bin/tool` must not refuse — resolution
/// runs the later binary. `exists` simulates lstat (true for the
/// dangling link), `is_runnable` simulates stat+file+exec (false for
/// it), mirroring production.
#[test]
fn snap_precheck_skips_a_dangling_snap_shadow_for_the_later_runnable() {
    let exists = |candidate: &Path| {
        candidate == Path::new("/snap/bin/tool") || candidate == Path::new("/usr/bin/tool")
    };
    let is_runnable = |candidate: &Path| candidate == Path::new("/usr/bin/tool");
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    assert!(
        snap_launcher_refusal(
            std::ffi::OsStr::new("tool"),
            &[],
            Some(std::ffi::OsStr::new("/snap/bin:/usr/bin")),
            Path::new("/"),
            &probes,
        )
        .is_none(),
        "a dangling /snap/bin shadow must be skipped for the later runnable"
    );
}

/// Under-refusal: a non-executable earlier shadow (lstat hit, not
/// runnable) with a real `/snap/bin/tool` must refuse — resolution
/// lands on the snap launcher.
#[test]
fn snap_precheck_skips_an_earlier_shadow_for_the_snap_launcher() {
    let exists = |candidate: &Path| {
        candidate == Path::new("/tmp/shadow/tool") || candidate == Path::new("/snap/bin/tool")
    };
    let is_runnable = |candidate: &Path| candidate == Path::new("/snap/bin/tool");
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    assert!(
        snap_launcher_refusal(
            std::ffi::OsStr::new("tool"),
            &[],
            Some(std::ffi::OsStr::new("/tmp/shadow:/snap/bin")),
            Path::new("/"),
            &probes,
        )
        .is_some(),
        "a non-runnable earlier shadow must be skipped for /snap/bin"
    );
}

/// The PATH predicate uses stat semantics (follows symlinks) plus
/// file+exec, exactly like [`resolve_program_in_path`]: a dangling
/// symlink (lstat hit, stat miss), a non-executable file and a
/// directory are not runnable; an executable file and a symlink to one
/// are. No `/snap/bin` writes needed.
#[test]
fn snap_path_candidate_uses_stat_file_and_exec_semantics() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink(dir.path().join("absent-target"), &dangling).unwrap();
    assert!(
        std::fs::symlink_metadata(&dangling).is_ok(),
        "the dangling link is an lstat hit"
    );
    assert!(
        !snap_path_candidate_is_runnable(&dangling),
        "a dangling symlink is not runnable (stat miss)"
    );
    let shadow = dir.path().join("shadow");
    std::fs::write(&shadow, "not executable\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!snap_path_candidate_is_runnable(&shadow));
    assert!(!snap_path_candidate_is_runnable(dir.path()));
    let tool = dir.path().join("tool");
    std::fs::copy("/bin/true", &tool).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(snap_path_candidate_is_runnable(&tool));
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&tool, &link).unwrap();
    assert!(snap_path_candidate_is_runnable(&link));
}

/// Sol-full F8: an earlier PATH directory's readable but
/// non-executable shadow must not stop the search — resolution finds
/// the later executable (`execvp` semantics), and the ELF guard still
/// applies to the found candidate.
#[test]
fn path_search_skips_a_non_executable_shadow_for_the_later_executable() {
    let shadow_dir = tempfile::tempdir().unwrap();
    let shadow = shadow_dir.path().join("p11scope-shadowed-tool");
    std::fs::write(&shadow, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o644)).unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let tool = bin_dir.path().join("p11scope-shadowed-tool");
    std::fs::copy("/bin/true", &tool).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths([shadow_dir.path(), bin_dir.path()]).unwrap();
    let resolved =
        resolve_program_in_path(shadow.file_name().unwrap(), Some(path.as_os_str())).unwrap();
    assert_eq!(resolved, std::fs::canonicalize(&tool).unwrap());
    // Descriptor pinning and the launch-file guard are unchanged:
    // the found candidate still opens and classifies as ELF.
    let (kind, _) = classify_launch_file(&std::fs::File::open(&resolved).unwrap()).unwrap();
    assert_eq!(kind, LaunchKind::Elf);
}

/// Sol-full F8 twin: with no executable candidate anywhere, a
/// shadowed name keeps the permission refusal (`execvp` reports
/// EACCES, not ENOENT), while a name found nowhere is `NotFound`.
#[test]
fn path_search_without_an_executable_candidate_keeps_the_permission_refusal() {
    let shadow_dir = tempfile::tempdir().unwrap();
    let shadow = shadow_dir.path().join("p11scope-shadow-only-tool");
    std::fs::write(&shadow, "not executable\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o644)).unwrap();
    let path = std::env::join_paths([shadow_dir.path()]).unwrap();
    let error =
        resolve_program_in_path(shadow.file_name().unwrap(), Some(path.as_os_str())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let error = resolve_program_in_path(
        std::ffi::OsStr::new("p11scope-definitely-absent-tool"),
        Some(path.as_os_str()),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn prearm_end_cause_maps_ends() {
    use render::PrearmWatchEnd;
    assert_eq!(
        CaptureEnd::DurationExpired.prearm_end_cause(),
        PrearmWatchEnd::ScopeEnd
    );
    assert_eq!(
        CaptureEnd::TargetExit.prearm_end_cause(),
        PrearmWatchEnd::ScopeEnd
    );
    assert_eq!(
        CaptureEnd::LimitReached.prearm_end_cause(),
        PrearmWatchEnd::ScopeEnd
    );
    assert_eq!(CaptureEnd::Signal.prearm_end_cause(), PrearmWatchEnd::Stop);
    assert_eq!(CaptureEnd::Error.prearm_end_cause(), PrearmWatchEnd::Stop);
}

fn prearm_test_report(
    module: Option<crate::plan::ModuleId>,
    calls: u64,
    errors: u64,
    in_flight: u64,
) -> metrics::SlotReport {
    metrics::SlotReport {
        names: vec!["C_Sign".into()],
        aliased: false,
        semantic_authorized: true,
        module,
        module_ambiguous: false,
        module_unresolved: module.is_none(),
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls,
        errors,
        in_flight,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: std::collections::BTreeMap::new(),
        file_offset: 0x1000,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
    }
}

fn prearm_test_plan(modules: &[u32]) -> crate::plan::AttachPlan {
    let mut plan = crate::plan::AttachPlan::from_slots(Vec::new());
    plan.modules = modules
        .iter()
        .map(|id| crate::plan::ModuleSummary {
            id: crate::plan::ModuleId(*id),
            object: crate::discovery::identity::PinnedObjectId(*id),
            key: crate::plan::TEST_OBJECT,
            path: format!("/prearm/{id}.so"),
            tables: Vec::new(),
            interfaces: 0,
            source: "prearm",
            corroborated: false,
            skipped: Vec::new(),
            admission_class: None,
        })
        .collect();
    plan
}

#[test]
fn prearm_used_modules_counts_attributed_and_inflight() {
    use crate::plan::ModuleId;
    let plan = prearm_test_plan(&[3, 7]);
    let pins = crate::discovery::identity::PinnedObjects::empty();
    let reports = vec![
        prearm_test_report(Some(ModuleId(3)), 5, 0, 0),
        // All-zero rows are silence, not use.
        prearm_test_report(Some(ModuleId(7)), 0, 0, 0),
    ];
    assert_eq!(
        prearm_used_modules(&reports, &plan, &pins),
        BTreeSet::from([ModuleId(3)]),
    );
    // Entered-but-unreturned calls still count as observed use.
    let reports = vec![prearm_test_report(Some(ModuleId(7)), 0, 0, 2)];
    assert_eq!(
        prearm_used_modules(&reports, &plan, &pins),
        BTreeSet::from([ModuleId(7)]),
    );
    // Error rows count too: the endpoint was reached.
    let reports = vec![prearm_test_report(Some(ModuleId(7)), 0, 1, 0)];
    assert_eq!(
        prearm_used_modules(&reports, &plan, &pins),
        BTreeSet::from([ModuleId(7)]),
    );
}

#[test]
fn prearm_used_modules_fails_closed_on_unattributable() {
    use crate::plan::ModuleId;
    let plan = prearm_test_plan(&[3, 7]);
    let pins = crate::discovery::identity::PinnedObjects::empty();
    // An ownerless report no pin resolves marks every module used: a
    // quiet claim needs proven no-use, and unknown association never
    // proves it.
    let mut report = prearm_test_report(None, 4, 0, 0);
    report.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 42,
        sha256: None,
    });
    assert_eq!(
        prearm_used_modules(&[report], &plan, &pins),
        BTreeSet::from([ModuleId(3), ModuleId(7)]),
    );
    let report = prearm_test_report(None, 4, 0, 0);
    assert_eq!(
        prearm_used_modules(&[report], &plan, &pins),
        BTreeSet::from([ModuleId(3), ModuleId(7)]),
    );
    assert!(prearm_report_owners(&prearm_test_report(None, 4, 0, 0), &plan, &pins).is_empty());
}

#[test]
fn prearm_terminal_freezes_watches_at_stop_not_publication() {
    use crate::attach::BackendSelection;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::hooks::HookRegistry;

    // A trivial provider with no standard exports: the watch waits
    // unarmed — the close boundary is what this test pins, not coverage.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("stop-freeze.c");
    std::fs::write(&src, "int stop_freeze_marker;\n").unwrap();
    let provider = dir.path().join("stop-freeze.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&provider)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let pid = std::process::id();
    // Stop long ago, publication now: duration, signal and error ends
    // all close at the frozen stop, excluding the blind tail.
    for (end, cause) in [
        (
            CaptureEnd::DurationExpired,
            crate::render::PrearmWatchEnd::ScopeEnd,
        ),
        (CaptureEnd::Signal, crate::render::PrearmWatchEnd::Stop),
        (CaptureEnd::Error, crate::render::PrearmWatchEnd::Stop),
    ] {
        let args = CaptureArgs {
            kind: Kind::Profile,
            modules: Vec::new(),
            exclude_modules: vec![],
            manifests: Vec::new(),
            prearm_modules: vec![provider.clone()],
            forwarding_modules: Vec::new(),
            hooks: HookRegistry::builtin(),
            scope: ScopeArg::Pid(pid),
            metrics: false,
            counter_mode: None,
            select_endpoint: None,
            track_short_lived: false,
            verbose: false,
            quiet: false,
            duration: None,
            out: None,
            output_owner: None,
            out_is_stdout: false,
            max_events: None,
            max_scan_pids: None,
            ring_bytes: None,
            drain_interval: None,
            unsafe_requested: false,
            allow_confined_uretprobe: false,
            attach_backend: BackendSelection::default(),
        };
        let view = ProcessView::open(ProcessViewId(0), pid).expect("retain the self view");
        let mut engine =
            Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("pre-arm discover");
        assert!(engine.has_prearm_watches());
        let session = ScriptedSession::default();
        let reports: Vec<metrics::SlotReport> = Vec::new();
        finish_prearm_terminal(
            &mut engine,
            &session,
            &[],
            end,
            &reports,
            &metrics::KernelEvidence::default(),
            0,
            Some(1000),
            None,
            false,
            None,
        );
        let watch = engine.discovery().modules[0]
            .watch
            .as_ref()
            .expect("finish renders every watch");
        assert_eq!(watch.until_ns, Some(1000));
        assert_eq!(watch.ended_by, Some(cause));
    }
}

#[test]
fn owned_prearm_hold_without_owned_child_threads_no_claim() {
    // A non-`run` scope has no owned child: no hold and no owned-run
    // claim, so the terminal builder keeps every window.
    assert_eq!(owned_prearm_hold(None), (None, false, None));
}

#[test]
fn compose_prearm_hold_pins_every_claim_shape() {
    use crate::discovery::pause::PauseGateHold;

    let held = || PauseGateHold {
        start_ns: Some(5),
        end_ns: Some(900),
        continuous: true,
    };
    // Owned run with a proven hold: the run's pre-spawn scope start
    // replaces the coordinator's arm bound, and the release bound
    // travels alongside for the builder's pre-release check.
    assert_eq!(
        compose_prearm_hold(Some(held()), Some(50), Some(1000), true),
        (
            Some(PauseGateHold {
                start_ns: Some(50),
                end_ns: Some(900),
                continuous: true,
            }),
            true,
            Some(1000),
        )
    );
    // Owned run without a scope start: the unboundable claim start
    // fails closed downstream, never silently armed.
    assert_eq!(
        compose_prearm_hold(Some(held()), None, Some(1000), true),
        (
            Some(PauseGateHold {
                start_ns: None,
                end_ns: Some(900),
                continuous: true,
            }),
            true,
            Some(1000),
        )
    );
    // Owned run without a release bound: the builder withholds every
    // proof, never silently barrier-covered.
    assert_eq!(
        compose_prearm_hold(Some(held()), Some(50), None, true),
        (
            Some(PauseGateHold {
                start_ns: Some(50),
                end_ns: Some(900),
                continuous: true,
            }),
            true,
            None,
        )
    );
    // Passive owned run: no hold, but the owned-run scope and release
    // bound stand.
    assert_eq!(
        compose_prearm_hold(None, Some(50), Some(1000), true),
        (None, true, Some(1000))
    );
    // Non-`run` scope: any hold-shaped input is dropped entirely.
    assert_eq!(
        compose_prearm_hold(Some(held()), Some(50), Some(1000), false),
        (None, false, None)
    );
}

/// The owned-run startup wires the barrier-release bound into
/// `owned.prearm_release_ns` after the barrier release resolves and
/// before the post-release pause revalidation runs: the bound must be
/// the release the child actually crossed, and the revalidation must
/// see the wired claim. The startup needs a live child, so the order
/// is pinned statically (same `split_once` precedent as
/// `run_loop_reports_discovery_noise_before_returning_a_capture_error`).
#[test]
fn prearm_release_wiring_sits_between_release_and_revalidate() {
    let body =
        crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner_with_host");
    let released = body
        .find(".release_until(")
        .expect("owned startup releases the child barrier");
    let wired = body
        .find("owned.prearm_release_ns = ")
        .expect("owned startup wires the pre-arm release bound");
    let revalidated = body
        .find("post_release_pass(")
        .expect("owned startup revalidates after the release");
    let step = crate::test_support::split_sources::item_body("src/run.rs", "fn post_release_pass");
    assert!(
        step.contains(".revalidate_after_release("),
        "the post-release step is the revalidation"
    );
    assert!(
        released < wired && wired < revalidated,
        "prearm_release_ns is wired after release_until and before revalidate_after_release"
    );
    assert_eq!(
        body.matches("owned.prearm_release_ns = ").count(),
        1,
        "one wiring site feeds the terminal claim"
    );
}

/// The owned-run startup preloads the overlay-witness BPF session
/// before spawning the child: the one-time session load (BPF
/// verifier plus functional probe, ~1s in slow guests) must not
/// land inside a 500ms pause-cycle engine apply, where it
/// fail-closes the first overlay join unavailable and turns the
/// pause partial. The startup needs a live child, so the order is
/// pinned statically (same `split_once` precedent as
/// `prearm_release_wiring_sits_between_release_and_revalidate`).
#[test]
fn witness_preload_sits_before_owned_spawn() {
    let body =
        crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner_with_host");
    let preloaded = body
        .find("overlay_witness::preload_session()")
        .expect("owned startup preloads the witness session");
    let spawned = body
        .find("OwnedChild::spawn_verbose_as(")
        .expect("owned startup spawns the child");
    assert!(
        preloaded < spawned,
        "witness preload sits before OwnedChild::spawn_verbose_as"
    );
    assert_eq!(
        body.matches("overlay_witness::preload_session()").count(),
        1,
        "one preload site feeds the owned run"
    );
}

#[test]
fn prearm_terminal_pause_hold_empties_windows() {
    use crate::attach::BackendSelection;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::hooks::HookRegistry;

    // A real provider shape (proved exports, so plan slots exist),
    // never mapped here: the hold alone carries the exactness.
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/discovery-lifecycle.c");
    let provider = dir.path().join("hold-provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DDISCOVERY_LIFECYCLE_PROVIDER",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&provider)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    let pid = std::process::id();
    let args = CaptureArgs {
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: vec![provider],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        track_short_lived: false,
        verbose: false,
        quiet: false,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
    };
    let view = ProcessView::open(ProcessViewId(0), pid).expect("retain the self view");
    let mut engine =
        Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("pre-arm discover");
    assert!(engine.has_prearm_watches());
    assert!(
        !engine.plan().slots.is_empty(),
        "bare pre-arm must plan its proved exports"
    );
    engine.set_scope_start_ns(Some(50));
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 900);
    }
    let reports: Vec<metrics::SlotReport> = Vec::new();
    finish_prearm_terminal(
        &mut engine,
        &session,
        &[],
        CaptureEnd::DurationExpired,
        &reports,
        &metrics::KernelEvidence::default(),
        0,
        Some(5000),
        Some(crate::discovery::pause::PauseGateHold {
            start_ns: Some(50),
            end_ns: Some(900),
            continuous: true,
        }),
        true,
        Some(1000),
    );
    let record = &engine.discovery().modules[0];
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(Vec::new()));
}

#[test]
fn prearm_terminal_pause_hold_post_release_stamp_withholds_proof() {
    use crate::attach::BackendSelection;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::hooks::HookRegistry;

    // Twin of the emptying terminal above with the declared stamps dated
    // after the barrier release (800): the child ran free before its
    // first pause stop, so no proof is emitted. This bare fixture never
    // maps the provider, so a withheld proof leaves the windows
    // undisclosed (`None`) rather than an explicit window — the
    // regression is that it is not `Some([])`.
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/discovery-lifecycle.c");
    let provider = dir.path().join("hold-provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DDISCOVERY_LIFECYCLE_PROVIDER",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&provider)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    let pid = std::process::id();
    let args = CaptureArgs {
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: vec![provider],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        track_short_lived: false,
        verbose: false,
        quiet: false,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
    };
    let view = ProcessView::open(ProcessViewId(0), pid).expect("retain the self view");
    let mut engine =
        Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("pre-arm discover");
    assert!(engine.has_prearm_watches());
    engine.set_scope_start_ns(Some(50));
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 900);
    }
    let reports: Vec<metrics::SlotReport> = Vec::new();
    finish_prearm_terminal(
        &mut engine,
        &session,
        &[],
        CaptureEnd::DurationExpired,
        &reports,
        &metrics::KernelEvidence::default(),
        0,
        Some(5000),
        Some(crate::discovery::pause::PauseGateHold {
            start_ns: Some(50),
            end_ns: Some(900),
            continuous: true,
        }),
        true,
        Some(800),
    );
    let record = &engine.discovery().modules[0];
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, None);
}

#[test]
fn prearm_terminal_pause_hold_missing_release_withholds_proof() {
    use crate::attach::BackendSelection;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::hooks::HookRegistry;

    // Unboundable release (clock failure): the terminal forwards `None`
    // and the builder withholds every proof. Bare fixture, so the
    // withheld proof leaves windows undisclosed (`None`).
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/discovery-lifecycle.c");
    let provider = dir.path().join("hold-provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DDISCOVERY_LIFECYCLE_PROVIDER",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&provider)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    let pid = std::process::id();
    let args = CaptureArgs {
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: vec![provider],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        track_short_lived: false,
        verbose: false,
        quiet: false,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
    };
    let view = ProcessView::open(ProcessViewId(0), pid).expect("retain the self view");
    let mut engine =
        Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("pre-arm discover");
    assert!(engine.has_prearm_watches());
    engine.set_scope_start_ns(Some(50));
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 900);
    }
    let reports: Vec<metrics::SlotReport> = Vec::new();
    finish_prearm_terminal(
        &mut engine,
        &session,
        &[],
        CaptureEnd::DurationExpired,
        &reports,
        &metrics::KernelEvidence::default(),
        0,
        Some(5000),
        Some(crate::discovery::pause::PauseGateHold {
            start_ns: Some(50),
            end_ns: Some(900),
            continuous: true,
        }),
        true,
        None,
    );
    let record = &engine.discovery().modules[0];
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, None);
}

#[test]
fn prearm_stop_uses_first_stop_not_later_loop_end() {
    use crate::attach::FirstStop;
    // The earliest stop wins; a later loop-end sample never extends it.
    assert_eq!(
        prearm_stop_ns(FirstStop::Known(1000), Some(5000)),
        Some(1000)
    );
    assert_eq!(
        prearm_stop_ns(FirstStop::Known(5000), Some(1000)),
        Some(1000)
    );
    assert_eq!(prearm_stop_ns(FirstStop::Known(1000), None), Some(1000));
    assert_eq!(
        prearm_stop_ns(FirstStop::NotRequested, Some(5000)),
        Some(5000)
    );
    assert_eq!(prearm_stop_ns(FirstStop::NotRequested, None), None);
    // Round-3 (re-audit finding 2): a stop requested at an unknown
    // instant stays unknown — never backfilled with a later value.
    assert_eq!(prearm_stop_ns(FirstStop::Unknown, Some(5000)), None);
    assert_eq!(prearm_stop_ns(FirstStop::Unknown, None), None);
}

fn run_args(pause: cli::PausePolicy, command: &[&str]) -> RunArgs {
    RunArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: Vec::new(),
        forwarding_modules: Vec::new(),
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        pause,
        attach_backend: BackendSelection::default(),
        kill_on_timeout: false,
        user: None,
        command: command.iter().map(OsString::from).collect(),
    }
}

// DR-RETRO-PIDNS-1: every product call site of `pidns::numbering()`,
// driven unprivileged through the per-thread seam with a nested
// observer. Each refusal fires before anything is forked or attached.
fn nested<R>(body: impl FnOnce() -> R) -> R {
    crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::nested(), body)
}

/// Review P1: `run` refuses by name before resolving or forking its
/// command (the command here could not even run).
#[test]
fn a_nested_observer_refuses_run_before_anything_is_forked() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let error = nested(|| {
        run_owned(&run_args(
            cli::PausePolicy::Never,
            &["/definitely/missing/p11scope-pidns"],
        ))
        .expect_err("a nested observer must refuse run")
    });
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing run:"),
        "{text}"
    );
}

fn capture_args(scope: ScopeArg) -> CaptureArgs {
    CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: Vec::new(),
        forwarding_modules: Vec::new(),
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        scope,
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
    }
}

#[test]
fn refused_multi_host_precedes_capture_sinks_and_empty_provider_discovery() {
    let _signal_guard = ActualSignalTestGuard::hold();
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("existing-trace.jsonl");
    for selection in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            std::fs::write(&output, b"keep existing output\n").unwrap();
            let mut args = capture_args(ScopeArg::System);
            args.kind = Kind::Trace;
            args.duration = Some(Duration::from_millis(1));
            args.out = Some(output.clone());
            args.attach_backend = selection;
            args.allow_confined_uretprobe = true;
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = capture_with_host(&args, &|| Err(refusal)).unwrap_err();
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
            assert_eq!(std::fs::read(&output).unwrap(), b"keep existing output\n");
            assert_eq!(
                std::fs::read_dir(dir.path()).unwrap().count(),
                1,
                "no sink temp or discovery artifact"
            );
        }
    }
}

#[test]
fn refused_multi_host_precedes_owned_workload_and_output() {
    let _signal_guard = ActualSignalTestGuard::hold();
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    let dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("workload-ran");
    let output = dir.path().join("existing-profile.json");
    let script = format!("printf ran > '{}'", sentinel.display());
    for selection in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            std::fs::write(&output, b"keep existing report\n").unwrap();
            let mut args = run_args(cli::PausePolicy::Never, &["/bin/sh", "-c", &script]);
            args.duration = Some(Duration::from_millis(1));
            args.out = Some(output.clone());
            args.attach_backend = selection;
            args.allow_confined_uretprobe = true;
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = run_owned_inner_with_host(&args, Arc::new(SignalState::new()), &|| {
                // Include an unreleased fork child; do not merely wait
                // for its sentinel command to execute. Other test
                // threads' children are excluded and none is reaped.
                // SAFETY: siginfo_t is a zeroable C output structure.
                let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // SAFETY: a valid output pointer; WNOWAIT is read-only.
                let waited = unsafe {
                    libc::waitid(
                        libc::P_ALL,
                        0,
                        &mut status,
                        libc::WEXITED
                            | libc::WSTOPPED
                            | libc::WNOHANG
                            | libc::WNOWAIT
                            | libc::__WNOTHREAD,
                    )
                };
                assert_eq!(
                    (waited, io::Error::last_os_error().raw_os_error()),
                    (-1, Some(libc::ECHILD)),
                    "user workload was forked before host admission",
                );
                Err(refusal)
            })
            .unwrap_err();
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
            assert!(!sentinel.exists(), "the user workload must not execute");
            assert_eq!(std::fs::read(&output).unwrap(), b"keep existing report\n");
        }
    }
}

/// 7.10b widening wins (controller ruling): an owned `run` accepts
/// `--track-short-lived` and arms the PID target-exec consumer for its
/// direct child via `engine.arm_extensive(..., Some(pid))` (pinned by
/// `owned_run_under_cgroup_scope_arms_pid_consumer_for_direct_child`);
/// the old pre-fork "records nothing beside run" refusal is gone. With
/// a runnable command the flag reaches host admission: a refusing host
/// is consulted and its refusal surfaces, never the flag message.
#[test]
fn owned_run_track_short_lived_reaches_host_admission() {
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    let mut args = run_args(cli::PausePolicy::Never, &["/bin/true"]);
    args.track_short_lived = true;
    let probes = std::cell::Cell::new(0);
    let refusal = MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
    let host = || {
        probes.set(probes.get() + 1);
        Err(refusal)
    };
    let error = run_owned_inner_with_host(&args, Arc::new(SignalState::new()), &host)
        .err()
        .unwrap();
    assert_eq!(
        error.downcast_ref::<MultiHostRefusal>(),
        Some(&refusal),
        "{error:#}"
    );
    assert_eq!(probes.get(), 1);
}

/// File learning arms under detailed policies only: aggregate
/// metrics and every counter mode stay unarmed.
#[test]
fn file_learning_arms_only_for_detailed_policies() {
    use p11scope_ebpf_common::CounterMode;
    assert!(file_learning_armed(CapturePolicy::Allowlisted));
    assert!(file_learning_armed(
        CapturePolicy::UnsafeUnvalidatedMetadata
    ));
    assert!(!file_learning_armed(CapturePolicy::AggregateOnly));
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert!(!file_learning_armed(CapturePolicy::Counter(mode)));
    }
}

/// 7.10b widening keeps the documented counter-mode refusal: beside
/// `--counter-mode` the flag is refused by name at policy selection,
/// before anything is forked or the host is consulted.
#[test]
fn owned_run_track_short_lived_refuses_beside_counter_mode_before_fork() {
    use p11scope_ebpf_common::CounterMode;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let mut args = run_args(cli::PausePolicy::Never, &["/bin/true"]);
        args.metrics = true;
        args.counter_mode = Some(mode);
        args.track_short_lived = true;
        let error = run_owned_inner_with_host(&args, Arc::new(SignalState::new()), &|| {
            panic!("host admission must not run for a refused flag combination")
        })
        .unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!(
                "--track-short-lived cannot be combined with --counter-mode {}",
                mode.name()
            )),
            "{mode:?}: {error:#}"
        );
    }
}

/// The owned-run arm site passes the `owned_extensive_arm` decision
/// through to `engine.arm_extensive` unchanged: the effective flag
/// for `args.track_short_lived` under this policy, plus the direct
/// child as the explicit owned target. A `false`/`None` regression
/// at the call site disarms the PID target-exec consumer. The
/// startup needs a live child, so the wiring is pinned statically
/// (same `split_once` precedent as
/// `witness_preload_sits_before_owned_spawn`); the decision itself
/// is pinned behaviorally by
/// `owned_run_arm_decision_passes_effective_flag_and_direct_child`.
#[test]
fn owned_run_arm_site_uses_owned_decision() {
    let body =
        crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner_with_host");
    assert!(
        body.contains("owned_extensive_arm(args.track_short_lived, policy, pid)"),
        "owned startup arms through the owned decision helper"
    );
    assert!(
        body.contains("engine.arm_extensive(extensive, policy, owned)"),
        "owned startup passes the decision through unchanged"
    );
    assert_eq!(
        body.matches("engine.arm_extensive(").count(),
        1,
        "one arm site feeds the owned run"
    );
}

/// The owned-`run` arm decision carries the effective flag plus the
/// direct child as the explicit owned target: a `false`/`None`
/// regression here disarms the PID target-exec consumer the owned
/// run must arm.
#[test]
fn owned_run_arm_decision_passes_effective_flag_and_direct_child() {
    // Every Detailed policy arms with the flag set, and carries the
    // child either way.
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
        CapturePolicy::AggregateOnly,
    ] {
        assert_eq!(
            owned_extensive_arm(true, policy, 4242),
            (true, Some(4242)),
            "{policy:?}"
        );
        assert_eq!(
            owned_extensive_arm(false, policy, 4242),
            (false, Some(4242)),
            "{policy:?}"
        );
    }
    // A counter policy never arms, whatever the flag; the child is
    // still carried (the CLI combination already refused above).
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        assert_eq!(
            owned_extensive_arm(true, CapturePolicy::Counter(mode), 4242),
            (false, Some(4242)),
            "{mode:?}"
        );
    }
}

#[test]
fn counter_capture_and_run_require_host_after_build_policy_validation() {
    let _signal_guard = ActualSignalTestGuard::hold();
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    use p11scope_ebpf_common::CounterMode;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for backend in [
            BackendSelection::Auto,
            BackendSelection::Multi,
            BackendSelection::Singles,
        ] {
            for owned in [false, true] {
                let probes = std::cell::Cell::new(0);
                let refusal =
                    MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
                let host = || {
                    probes.set(probes.get() + 1);
                    Err(refusal)
                };
                let error = if owned {
                    let mut args = run_args(cli::PausePolicy::Never, &["/bin/true"]);
                    args.metrics = true;
                    args.counter_mode = Some(mode);
                    args.attach_backend = backend;
                    run_owned_inner_with_host(&args, Arc::new(SignalState::new()), &host)
                        .err()
                        .unwrap()
                } else {
                    let mut args = capture_args(ScopeArg::System);
                    args.metrics = true;
                    args.counter_mode = Some(mode);
                    args.attach_backend = backend;
                    capture_with_host(&args, &host).unwrap_err()
                };
                if cfg!(p11scope_counter_objects) {
                    assert_eq!(
                        error.downcast_ref::<MultiHostRefusal>(),
                        Some(&refusal),
                        "{error:#}"
                    );
                    assert_eq!(probes.get(), 1);
                } else {
                    assert!(
                        error
                            .to_string()
                            .starts_with("counter-mode-unavailable-in-build:"),
                        "{error:#}"
                    );
                    assert_eq!(probes.get(), 0);
                }
            }
        }
    }
}

#[test]
fn counter_modes_pass_the_cli_gate_into_capture_setup() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // Builds without counter objects (SMALL) refuse every mode
    // by name at the policy gate instead of reaching setup.
    let objects = env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1";
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let mut args = capture_args(ScopeArg::Pid(i32::MAX as u32));
        args.metrics = true;
        args.counter_mode = Some(mode);
        // The blanket counter refusal is gone: the next refusal is the
        // nested-namespace poison inside real capture setup (still no
        // target or BPF work). Reaching it proves the mode passed CLI
        // selection.
        let error = nested(|| capture(&args)).expect_err("counter mode must reach real setup");
        let text = format!("{error:#}");
        assert!(!text.contains("counter-mode-unwired"), "{mode:?}: {text}");
        if objects {
            assert!(
                text.starts_with("pid-namespace-mismatch:"),
                "{mode:?}: {text}"
            );
        } else {
            assert!(
                text.starts_with("counter-mode-unavailable-in-build:"),
                "{mode:?}: {text}"
            );
        }
    }
}

#[test]
fn counter_modes_pass_the_cli_gate_into_owned_run_setup() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // Builds without counter objects (SMALL) refuse every mode
    // by name at the policy gate instead of reaching setup.
    let objects = env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1";
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let mut args = run_args(
            cli::PausePolicy::Never,
            &["/definitely/missing/p11scope-counter-cli-gate"],
        );
        args.metrics = true;
        args.counter_mode = Some(mode);
        // Same gate proof on the run path: the poison fires before
        // anything is resolved or forked.
        let error = nested(|| run_owned(&args)).expect_err("counter mode must reach real setup");
        let text = format!("{error:#}");
        assert!(!text.contains("counter-mode-unwired"), "{mode:?}: {text}");
        if objects {
            assert!(
                text.starts_with("pid-namespace-mismatch:"),
                "{mode:?}: {text}"
            );
        } else {
            assert!(
                text.starts_with("counter-mode-unavailable-in-build:"),
                "{mode:?}: {text}"
            );
        }
    }
}

#[test]
fn counter_modes_select_counter_policies_through_capture_policy() {
    // Builds without counter objects (SMALL) refuse every mode
    // by name instead of selecting it.
    let objects = env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1";
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        // Metrics profile/run select the counter policy for every mode.
        if objects {
            assert_eq!(
                capture_policy(Kind::Profile, true, false, Some(mode), false, None).unwrap(),
                CapturePolicy::Counter(mode),
                "{mode:?}"
            );
        } else {
            let error =
                capture_policy(Kind::Profile, true, false, Some(mode), false, None).unwrap_err();
            let text = format!("{error:#}");
            assert!(
                text.contains("counter-mode-unavailable-in-build"),
                "{mode:?}: {text}"
            );
            assert!(!text.contains("counter-mode-unwired"), "{text}");
        }
        // Every other combination refuses by name, never with the
        // removed blanket token.
        let requires_metrics = format!(
            "--counter-mode {} requires --mode metrics on profile or run",
            mode.name()
        );
        for (kind, metrics, unsafe_requested, expected) in [
            (Kind::Trace, false, false, requires_metrics.as_str()),
            (Kind::Trace, true, false, requires_metrics.as_str()),
            (Kind::Profile, false, false, requires_metrics.as_str()),
            (
                Kind::Profile,
                true,
                true,
                "--counter-mode cannot be combined with --unsafe-unvalidated-metadata",
            ),
        ] {
            let error = capture_policy(kind, metrics, unsafe_requested, Some(mode), false, None)
                .unwrap_err();
            let text = format!("{error:#}");
            assert_eq!(
                text, expected,
                "{mode:?} metrics={metrics} unsafe={unsafe_requested}"
            );
            assert!(!text.contains("counter-mode-unwired"), "{text}");
        }
    }
    // Omission keeps every legacy selection.
    assert_eq!(
        capture_policy(Kind::Profile, false, false, None, false, None).unwrap(),
        CapturePolicy::Allowlisted
    );
    assert_eq!(
        capture_policy(Kind::Profile, true, false, None, false, None).unwrap(),
        CapturePolicy::AggregateOnly
    );
    assert_eq!(
        capture_policy(Kind::Trace, false, false, None, false, None).unwrap(),
        CapturePolicy::Allowlisted
    );
}

// 614b P2#2: `--track-short-lived` refuses beside every counter
// mode at policy selection, before build/flavor checks, so a
// counter session can never arm the exe-identity read. Detailed
// selections keep accepting the flag.
#[test]
fn counter_modes_refuse_track_short_lived_through_capture_policy() {
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let error = capture_policy(Kind::Profile, true, false, Some(mode), true, None).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            format!(
                "--track-short-lived cannot be combined with --counter-mode {}: \
                     extensive mode arms Detailed captures only",
                mode.name()
            ),
            "{mode:?}"
        );
    }
    // Detailed positives: the flag alone changes no selection.
    assert_eq!(
        capture_policy(Kind::Profile, false, false, None, true, None).unwrap(),
        CapturePolicy::Allowlisted
    );
    assert_eq!(
        capture_policy(Kind::Profile, true, false, None, true, None).unwrap(),
        CapturePolicy::AggregateOnly
    );
    assert_eq!(
        capture_policy(Kind::Trace, false, false, None, true, None).unwrap(),
        CapturePolicy::Allowlisted
    );
}

// 6.15: endpoint selection details a counter broad only. The CLI
// refuses this first; the policy re-checks so no programmatic
// caller can arm a selection the driver cannot resolve. A
// selection beside a counter mode changes no policy by itself.
#[test]
fn select_endpoint_requires_counter_policy_through_capture_policy() {
    for (kind, metrics) in [
        (Kind::Profile, true),
        (Kind::Profile, false),
        (Kind::Trace, false),
    ] {
        let error = capture_policy(kind, metrics, false, None, false, Some("C_Sign")).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "--select-endpoint requires --counter-mode counts|timestamps|latency \
                 on --mode metrics",
            "{kind:?}/{metrics}"
        );
    }
    // Beside a counter mode the selection rides along unchanged.
    // Builds without counter objects refuse by name instead.
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
        let mode = p11scope_ebpf_common::CounterMode::Counts;
        assert_eq!(
            capture_policy(
                Kind::Profile,
                true,
                false,
                Some(mode),
                false,
                Some("C_Sign")
            )
            .unwrap(),
            CapturePolicy::Counter(mode),
        );
    }
}

// 7.10b widening: the exe-identity read arms on every Detailed
// lane and scope that publishes a hint — the helper only needs
// the flag and the policy, since trace, metrics and exact-PID
// all publish now (gap splits on cgroup/system, target-exec
// hints on PID scope). Counter policies still never arm.
#[test]
fn extensive_arms_all_detailed_policies() {
    // Every Detailed policy arms with the flag set.
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
        CapturePolicy::AggregateOnly,
    ] {
        assert!(extensive_effective(true, policy), "{policy:?}");
        assert!(!extensive_effective(false, policy), "{policy:?}");
    }
    // P2#2 confinement still holds inside the helper: a counter
    // policy never arms, whatever the other inputs.
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        assert!(
            !extensive_effective(true, CapturePolicy::Counter(mode)),
            "{mode:?}"
        );
    }
}

#[test]
fn output_sink_open_marks_dash_stdout_for_trace() {
    // `-o -` on a trace opens no file but records stdout as the
    // complete sink; plain omission stays sink-less, and profile
    // (which refuses the dash at parse) never takes the arm.
    assert!(matches!(
        OutputSink::open(Kind::Trace, None, true),
        Ok(OutputSink::TraceStdout)
    ));
    assert!(matches!(
        OutputSink::open(Kind::Trace, None, false),
        Ok(OutputSink::None)
    ));
    assert!(matches!(
        OutputSink::open(Kind::Profile, None, false),
        Ok(OutputSink::None)
    ));
}

#[test]
fn run_loop_forwards_stdout_sink_to_capture_trace() {
    // `-o -` opens no file: the dash rides run_loop into
    // capture_trace as the operator's variable (never a bare
    // out=None collapse or a false literal), where the terminal
    // keeps EVIDENCE on stdout. The emitter twins prove the
    // behavior; this pins the wiring in source.
    let run_loop = crate::test_support::split_sources::item_body("src/run.rs", "fn run_loop");
    let trace_arm = run_loop
        .split_once("Kind::Trace =>")
        .expect("trace arm")
        .1
        .split_once("engine.report_discovery_noise();")
        .expect("loop end")
        .0;
    assert!(
        trace_arm.contains("OutputSink::TraceStdout => (None, true)"),
        "run_loop must map the dash sink to no file plus the stdout flag"
    );
    let call = trace_arm
        .split_once("capture_trace(")
        .expect("trace call")
        .1
        .split_once(')')
        .expect("call end")
        .0;
    assert!(
        call.contains("stdout_is_file,"),
        "forward the stdout flag, not a literal"
    );
    assert!(
        !call.contains("false"),
        "no false literal in the forwarded positions"
    );
}

#[test]
fn run_loop_forwards_built_counter_inputs_to_capture_profile() {
    // The profile loop builds real CounterCaptureInputs from the active
    // policy instead of passing None. The privileged collection cell
    // proves it behaviorally; this pins the wiring in source.
    let run_loop = crate::test_support::split_sources::item_body("src/run.rs", "fn run_loop");
    let profile_arm = run_loop
        .split_once("Kind::Trace =>")
        .expect("profile arm")
        .0;
    assert!(
        profile_arm.contains("counter_inputs_for_capture(policy, engine)"),
        "run_loop must build counter inputs from the active policy"
    );
    let call = profile_arm
        .split_once("capture_profile(")
        .expect("profile call")
        .1
        .split_once(')')
        .expect("call end")
        .0;
    assert!(
        call.contains("counter_inputs,"),
        "forward built inputs, not None"
    );
    assert!(
        !call.contains("None"),
        "no None literal in the inputs position"
    );
}

#[test]
fn run_loop_forwards_endpoint_selection_to_capture_profile() {
    // 6.15: the CLI selection rides run_loop into capture_profile
    // as the operator's variable (never a None literal), where the
    // metrics selection stage resolves it and the composer adds
    // the additive ledger. The stage/composer behavior is proven
    // by the driver twins; this pins the wiring in source.
    let run_loop = crate::test_support::split_sources::item_body("src/run.rs", "fn run_loop");
    let profile_arm = run_loop
        .split_once("Kind::Trace =>")
        .expect("profile arm")
        .0;
    let call = profile_arm
        .split_once("capture_profile(")
        .expect("profile call")
        .1
        .split_once(')')
        .expect("call end")
        .0;
    assert!(
        call.contains("select_endpoint,"),
        "forward the operator selection, not None"
    );
    assert!(
        !call.contains("None"),
        "no None literal in the forwarded positions"
    );
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    assert!(
        profile.contains("run_metrics_selection_stage("),
        "capture_profile must resolve the selection before the loop"
    );
    // B2 streams the report: the main seal composes the ledger via the
    // single shared envelope builder, called once per lane with the
    // ledger option, and the builder calls with_selected_detail on a
    // minimal doc in render.rs (proven by
    // streamed_report_is_byte_identical asserting selected_detail).
    // The direct j-ledger call no longer lives here by design.
    assert_eq!(
        profile.matches("evidence_envelope(").count(),
        2,
        "capture_profile must compose the additive ledger via one envelope call per lane"
    );
    // The ledger must reach each envelope call: slice each call
    // (`envelope(` … `);`) and require the forwarding inside it, so
    // switching either site to `None` fails even though the `-v`
    // text-frame use keeps a file-wide marker green. The profile lane
    // seals first, then metrics.
    let mut rest = profile;
    for lane in ["profile", "metrics"] {
        let after_call = rest
            .split_once("evidence_envelope(")
            .unwrap_or_else(|| panic!("{lane} envelope call"))
            .1;
        let (call, after_end) = after_call
            .split_once(");")
            .unwrap_or_else(|| panic!("{lane} envelope call end"));
        assert!(
            call.contains("selection_ledger.as_deref()"),
            "capture_profile must forward the ledger option to the {lane} envelope"
        );
        rest = after_end;
    }
    // K0: the close witness snapshot precedes quiescence, which
    // invalidates the PID lifecycle tap; a snapshot past it would
    // always read terminal and void every window as caller-changed.
    let snapshot = profile
        .find("k0_close_facts = k0_window.as_ref()")
        .expect("K0 close snapshot");
    let quiesce = profile.find("quiesce_terminal(").expect("quiescence");
    assert!(
        snapshot < quiesce,
        "capture_profile must snapshot the K0 close witness before quiescence"
    );
    // K0 tail: the shutdown-tail split collects exactly the records
    // the pre-quiescence snapshot cannot see — the quiescence-staged
    // suffix plus the terminal drain — and hands them to the close.
    // All four sites must survive in order: the staged-suffix slice,
    // the observed quiescence apply, the guarded terminal branch,
    // and the take into the close.
    let suffix = profile
        .find("staged_records[k0_prefix_records..]")
        .expect("K0 tail staged suffix");
    let observed = profile
        .find("apply_quiesced_discovery_observed(")
        .expect("K0 tail observed quiescence");
    let terminal = profile
        .find("drain_discovery_terminal_to_position_observed(")
        .expect("K0 tail observed terminal");
    let take = profile
        .find("tail_records: k0_tail_records.take()")
        .expect("K0 tail take");
    assert!(
        suffix < observed && observed < terminal && terminal < take,
        "capture_profile must collect the K0 tail in order"
    );
    // K0 loss snapshots: the open passes the comparable discovery
    // losses (the live total minus exit-only truncations) and whether
    // the capture is owned before the loop, and the close reads them
    // again after the terminal drain, inside `run_terminal`, so
    // growth inside the window voids the detail.
    let open = profile.find("open_k0_production(").expect("K0 open");
    let open_call = &profile[open..];
    let open_losses = open_call
        .find("k0_comparable_losses(&engine.capture_facts())")
        .expect("K0 open losses");
    let open_owned = open_call.find("owned.is_some(),").expect("K0 open owned");
    let open_end = open_call.find(");").expect("K0 open call end");
    assert!(
        open_losses < open_end && open_owned < open_end,
        "the K0 open passes its losses and owned flag"
    );
    // The nested terminal fn holds the K0 close: the balanced span
    // ends at its own closing brace, so nothing past it can satisfy
    // the finds.
    let terminal_fn = nested_fn_body(profile, "fn run_terminal(");
    // The close snapshots facts, then comparable losses from them.
    let facts_binding = terminal_fn
        .find("let after_facts = context.0.capture_facts()")
        .expect("K0 close facts");
    let close_binding = terminal_fn
        .find("let after_losses =")
        .expect("K0 close binding");
    assert!(
        facts_binding < close_binding,
        "the K0 close snapshots facts before losses"
    );
    let close_call = &terminal_fn[close_binding..];
    let close_losses = close_call
        .find("k0_comparable_losses(&after_facts)")
        .expect("K0 close losses");
    let close_end = close_call.find(';').expect("K0 close binding end");
    assert!(
        close_losses < close_end,
        "the K0 close snapshots its comparable losses"
    );
    let close = terminal_fn.find("close_k0_production(").expect("K0 close");
    let terminal_read = terminal_fn.find(".terminal(").expect("broad terminal read");
    assert!(
        terminal_read < close_binding && close_binding < close,
        "run_terminal must snapshot the K0 close losses after the terminal read and before the close"
    );
}

/// m5: the K0 debug line prints on the terminal-failure path too,
/// so a quiesce-error void shows its counts instead of failing the
/// live cells with a parse error. Both arms gate on the same
/// variable and share the format helper.
#[test]
fn k0_debug_line_prints_on_the_terminal_failure_path() {
    // `run_terminal` nests inside `capture_profile`, so the item read
    // is the profile fn and the gate span is its balanced nested fn:
    // a dead gate plus a compensating occurrence in another file can
    // no longer satisfy the count.
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let terminal_fn = nested_fn_body(profile, "fn run_terminal(");
    assert_eq!(
        terminal_fn.matches("var_os(\"P11SCOPE_K0_DEBUG\")").count(),
        2,
        "the normal close and the terminal-failure arm both gate the line"
    );
    assert_eq!(
        terminal_fn.matches("format_k0_debug_line(").count(),
        2,
        "the two gated arms call the format helper"
    );
    let _ = crate::test_support::split_sources::item_body("src/run.rs", "fn format_k0_debug_line");
    absent_elsewhere(
        "format_k0_debug_line(",
        &["fn capture_profile"],
        "the format helper keeps its definition and its two terminal call sites",
    );
}

#[test]
fn counter_inputs_come_from_policy_and_counters_plan() {
    use crate::attach::CapturePolicy;
    use crate::discovery::engine::Engine;
    let mut engine = Engine::empty_for_test();
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        vec![],
        crate::plan::AdmissionPolicy::Counters(crate::capacity::CounterBudget::new(512).unwrap()),
    )
    .unwrap();
    engine.inject_counter_start_state_for_test(
        crate::attach::Scope::Pid(1),
        Vec::new(),
        plan,
        crate::discovery::identity::PinnedObjects::empty(),
        Vec::new(),
    );
    // Counter policy + Counters plan -> bounded inputs from the budget.
    let inputs = counter_inputs_for_capture(
        CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Counts),
        &engine,
    )
    .expect("counter plan builds inputs");
    assert_eq!(inputs.rows(), 512);
    assert_eq!(inputs.rv_keys(), 65536);
    // Non-counter policies never build inputs.
    for policy in [CapturePolicy::AggregateOnly, CapturePolicy::Allowlisted] {
        assert!(
            counter_inputs_for_capture(policy, &engine).is_none(),
            "{policy:?} builds no counter inputs"
        );
    }
    // Counter policy without a Counters plan builds nothing.
    let mut detailed = Engine::empty_for_test();
    detailed.inject_counter_start_state_for_test(
        crate::attach::Scope::Pid(1),
        Vec::new(),
        crate::plan::AttachPlan::from_slots(vec![]),
        crate::discovery::identity::PinnedObjects::empty(),
        Vec::new(),
    );
    assert!(
        counter_inputs_for_capture(
            CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Counts),
            &detailed
        )
        .is_none()
    );
}

/// Review P2: a PID-scoped capture refuses by name before its target is
/// even opened (this PID cannot exist).
#[test]
fn a_nested_observer_refuses_a_pid_capture_before_opening_its_target() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let error = nested(|| {
        capture(&capture_args(ScopeArg::Pid(i32::MAX as u32)))
            .expect_err("a nested observer must refuse --pid")
    });
    let text = format!("{error:#}");
    assert!(
        text.starts_with(&format!(
            "pid-namespace-mismatch: refusing --pid {}:",
            i32::MAX
        )),
        "{text}"
    );
}

/// DR-RETRO-PIDNS-2: a `/proc` with no entry for this observer refuses
/// a --system capture by name before discovery or the uretprobe
/// self-probe, which would otherwise fail and point at the override.
#[test]
fn an_unserved_proc_refuses_a_system_capture_by_name() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let unserved = crate::pidns::PidNumbering {
        observer: crate::pidns::ObserverPidNs::Unknown("/proc/self/ns/pid: ENOENT".into()),
        proc_view: crate::pidns::ProcView::Unserved("/proc/self: ENOENT".into()),
    };
    let error = crate::pidns::test_seam::with_numbering(unserved, || {
        capture(&capture_args(ScopeArg::System)).expect_err("an unserved /proc must refuse")
    });
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing a --system capture: the mounted /proc"),
        "{text}"
    );
    assert!(!text.contains("--allow-uretprobe"), "{text}");
}

/// Review P3: the published evidence reads the observer's numbering,
/// so a nested capture can never seal `exact`/COMPLETE.
#[test]
fn a_nested_observers_evidence_names_its_numbering_as_a_gap() {
    let evidence = nested(|| terminal_evidence_for(render::SchedulingEvidence::default()));
    assert_eq!(evidence.pid_namespace.observer, "nested");
    assert!(
        evidence
            .gap_classes
            .observation
            .causes
            .contains(&"pid_namespace"),
        "{:?}",
        evidence.gap_classes
    );
    assert_eq!(evidence.completeness, "PARTIAL");
    let agreeing = terminal_evidence_for(render::SchedulingEvidence::default());
    assert_eq!(agreeing.pid_namespace.observer, "initial");
}

struct CgroupProofChild(std::process::Child);

impl Drop for CgroupProofChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn nested_own_numbering_for_test() -> crate::pidns::PidNumbering {
    crate::pidns::PidNumbering {
        observer: crate::pidns::ObserverPidNs::Nested,
        proc_view: crate::pidns::ProcView::Own,
    }
}

/// DR-K8S-5 carve-out: a nested observer, a `--cgroup` scope, an
/// empty plan, and every member visible and readable (two live
/// provider-free processes, the kind-e2e idle pod shape) ends as
/// an ordinary empty capture instead of the refusal.
#[test]
fn nested_cgroup_capture_with_all_members_proven_proceeds_empty() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let a = CgroupProofChild(
        std::process::Command::new("sleep")
            .arg("120")
            .die_with_parent()
            .spawn()
            .expect("sleep a"),
    );
    let b = CgroupProofChild(
        std::process::Command::new("sleep")
            .arg("120")
            .die_with_parent()
            .spawn()
            .expect("sleep b"),
    );
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n{}\n", a.0.id(), b.0.id()),
    )
    .expect("a cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over two sleeps captures");
    assert!(engine.plan().modules.is_empty(), "sleeps map no provider");
    assert_eq!(
        engine.scanned_view_count(),
        2,
        "both members scanned into views"
    );
    assert!(
        engine.discovery().scan_unavailable.is_none(),
        "the scan ran"
    );
    assert!(
        empty_plan_is_clean(engine.plan()),
        "no loss may hide behind the fixture: {:?} {:?}",
        engine.plan().skipped,
        engine.plan().modules_skipped
    );
    refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    )
    .expect("proven cgroup emptiness proceeds");
}

/// Twin: one cgroup member unreadable (its `cgroup.procs` denied)
/// keeps the refusal — the observer cannot tell "nothing there"
/// from "can't see". The denial probe mirrors the `scope_pids`
/// walk test: under a privilege that reads through mode 000 the
/// member is genuinely proven, so the capture genuinely proceeds.
#[test]
fn nested_cgroup_capture_with_an_unreadable_member_is_still_refused() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let leaf = dir.path().join("leaf.scope");
    std::fs::create_dir(&leaf).expect("a leaf cgroup");
    std::fs::write(leaf.join("cgroup.procs"), "99999999\n").expect("a cgroup.procs");
    let mut permissions = std::fs::metadata(&leaf).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&leaf, permissions).unwrap();
    let denied = std::fs::read_dir(&leaf).is_err();
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over a denied leaf captures");
    std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        engine.plan().modules.is_empty(),
        "nothing mapped means no modules either way"
    );
    let verdict = refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    );
    if !denied {
        verdict.expect("nothing was denied, so the empty cgroup proceeds");
        return;
    }
    let error = verdict.expect_err("a denied member keeps the refusal");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing a --cgroup capture:"),
        "{text}"
    );
}

/// Twin: a member listed as `0` (outside this PID namespace) is
/// not proven visible, so the refusal stays even when every other
/// member scanned cleanly.
#[test]
fn nested_cgroup_capture_with_an_invisible_member_is_still_refused() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let a = CgroupProofChild(
        std::process::Command::new("sleep")
            .arg("120")
            .die_with_parent()
            .spawn()
            .expect("sleep a"),
    );
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("0\n{}\n", a.0.id()),
    )
    .expect("a cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over one sleep captures");
    assert!(
        engine.plan().modules.is_empty(),
        "one sleep maps no provider"
    );
    let error = refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    )
    .expect_err("an invisible member keeps the refusal");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing a --cgroup capture:"),
        "{text}"
    );
}

/// The refusal names the plan gap that kept it: a denied member
/// reads as its cgroup.procs denial, not as an unnamed unknown.
/// Mirrors `nested_cgroup_capture_with_an_unreadable_member_is_still_refused`,
/// including its privilege branch.
#[test]
fn nested_cgroup_refusal_names_its_plan_gap() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let leaf = dir.path().join("leaf.scope");
    std::fs::create_dir(&leaf).expect("a leaf cgroup");
    std::fs::write(leaf.join("cgroup.procs"), "99999999\n").expect("a cgroup.procs");
    let mut permissions = std::fs::metadata(&leaf).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&leaf, permissions).unwrap();
    let denied = std::fs::read_dir(&leaf).is_err();
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over a denied leaf captures");
    std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755)).unwrap();
    let verdict = refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    );
    if !denied {
        verdict.expect("nothing was denied, so the empty cgroup proceeds");
        return;
    }
    let error = verdict.expect_err("a denied member keeps the refusal");
    let text = format!("{error:#}");
    assert!(text.contains("; gap: "), "{text}");
    assert!(text.contains("leaf.scope"), "{text}");
    assert!(text.contains("could not be "), "{text}");
    assert!(!text.contains('\n'), "the refusal stays one line: {text}");
}

/// The scan-unavailable reason outranks every plan gap: when the
/// memory scan could not run, the gaps below it are downstream.
#[test]
fn nested_empty_gap_prefers_scan_unavailable() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let leaf = dir.path().join("leaf.scope");
    std::fs::create_dir(&leaf).expect("a leaf cgroup");
    std::fs::write(leaf.join("cgroup.procs"), "99999999\n").expect("a cgroup.procs");
    let mut permissions = std::fs::metadata(&leaf).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&leaf, permissions).unwrap();
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over a denied leaf captures");
    std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        nested_empty_gap(Some("ptrace"), engine.plan()),
        Some(crate::pidns::NestedEmptyGap::ScanUnavailable("ptrace")),
    );
}

/// A clean plan names nothing: the gap selector only fires on the
/// unclean state the refusal already required.
#[test]
fn nested_empty_gap_is_none_for_a_clean_plan() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over an empty cgroup captures");
    assert!(empty_plan_is_clean(engine.plan()));
    assert_eq!(nested_empty_gap(None, engine.plan()), None);
}

/// A `--pid` scope keeps the refusal even over a proven-clean
/// engine: its kernel filter can never match outside the initial
/// namespace. (`--system` proceeds instead; see
/// `nested_system_capture_with_zero_modules_proceeds_empty`.)
#[test]
fn nested_pid_capture_keeps_the_refusal() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over an empty cgroup captures");
    assert!(engine.plan().modules.is_empty());
    assert!(empty_plan_is_clean(engine.plan()));
    let error = refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Pid(42),
        "--pid 42",
        &engine,
    )
    .expect_err("a pid scope keeps the refusal");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing --pid 42:"),
        "{text}"
    );
}

/// An idle node at capture start is normal (pods arrive later):
/// a nested observer's `--system` capture with zero modules
/// proceeds as an ordinary empty capture — PARTIAL with the
/// `pid_namespace` observation cause — instead of refusing.
/// The forced sweeps attach providers that appear mid-run.
#[test]
fn nested_system_capture_with_zero_modules_proceeds_empty() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over an empty cgroup captures");
    assert!(engine.plan().modules.is_empty());
    assert!(empty_plan_is_clean(engine.plan()));
    refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::System,
        "a --system capture",
        &engine,
    )
    .expect("an idle nested --system capture proceeds, degraded with its gap");
}

/// An empty cgroup (no members at all, fully readable, no `0`
/// entries) proves vacuous emptiness: nothing is hidden, so the
/// capture proceeds and names its zero-member proof.
#[test]
fn nested_empty_cgroup_with_no_members_proceeds_vacuously() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over an empty cgroup captures");
    assert!(engine.plan().modules.is_empty());
    assert!(empty_plan_is_clean(engine.plan()));
    assert_eq!(engine.scanned_view_count(), 0);
    refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    )
    .expect("an empty cgroup proves vacuous emptiness");
}

/// The carved-out empty line keeps the existing nothing-found
/// sentence and names its proof: how many members were scanned.
#[test]
fn proven_cgroup_emptiness_names_its_scanned_members() {
    let hint = proven_cgroup_empty_hint(Path::new("/sys/fs/cgroup/x"), 2);
    assert!(hint.contains("no PKCS#11 modules discovered"), "{hint}");
    assert!(hint.contains("2 processes scanned"), "{hint}");
    assert!(hint.contains("p11scope doctor --cgroup"), "{hint}");
    let one = proven_cgroup_empty_hint(Path::new("/sys/fs/cgroup/x"), 1);
    assert!(one.contains("1 process scanned"), "{one}");
    assert!(!one.contains("processes scanned"), "{one}");
}

/// Design §10.3: exec, kill/reap, cancellation, pause, and environment
/// failures stay distinct finite categories. They are not collapsed into
/// one generic runtime failure, and none of them is answered with
/// `PARTIAL` instead of a refusal.
#[test]
fn every_owned_run_error_category_is_named_and_distinct() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // exec: named as its own category before anything is forked.
    let exec = format!(
        "{:#}",
        run_owned(&run_args(
            cli::PausePolicy::Never,
            &["/definitely/missing/p11scope-taxonomy"],
        ))
        .expect_err("a command that cannot execute must refuse")
    );
    assert!(exec.contains("exec"), "{exec}");
    for other in ["pause", "attach session", "reaping", "handing back"] {
        assert!(!exec.contains(other), "exec was relabelled {other}: {exec}");
    }

    // kill/reap and cancellation: separate categories from each other and
    // from exec, each stated in the operator's own words.
    let mut child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    let reap = child.wait_for(None, false).unwrap_err().to_string();
    let cancellation = child.forward_signal(libc::SIGTERM).unwrap_err().to_string();
    let exec_failure = ExecFailure {
        errno: libc::ENOENT,
        exit_code: 127,
    }
    .to_string();
    let categories = [reap.as_str(), cancellation.as_str(), exec_failure.as_str()];
    for (index, one) in categories.iter().enumerate() {
        assert!(!one.is_empty(), "an unnamed category is not a category");
        for other in &categories[index + 1..] {
            assert_ne!(one, other, "two categories rendered identically");
        }
    }
    assert!(reap.contains("reaped"), "{reap}");
    assert!(cancellation.contains("generation"), "{cancellation}");
    assert!(exec_failure.contains("exec"), "{exec_failure}");

    // A required pause adds its own category to whatever actually failed;
    // it never replaces it, and it never attaches to an unrelated failure.
    let capture_available = crate::doctor::verdict(&crate::doctor::probe(None, None)) == 0;
    if !capture_available {
        // Required host admission now precedes the hazard preflight.
        // Both are finite environment refusals before a child is forked.
        let never = format!(
            "{:#}",
            run_owned(&run_args(cli::PausePolicy::Never, &["/bin/true"]))
                .expect_err("an unavailable capture lane must refuse")
        );
        // HIGH-1: without privilege the self-probe's refusal names the
        // missing privilege instead of a hazard; either is the
        // environment's own category, never a pause failure.
        let environment =
            |text: &str| text.contains("refusing to attach") || text.contains("live capture ");
        assert!(environment(&never), "{never}");
        assert!(
            !never.contains("pause"),
            "an environment failure is not a pause failure: {never}"
        );
        // Behind the override, the environment failure keeps its own
        // category: the session still cannot start without BPF.
        let mut overridden = run_args(cli::PausePolicy::Never, &["/bin/true"]);
        overridden.allow_confined_uretprobe = true;
        let behind_override = format!(
            "{:#}",
            run_owned(&overridden).expect_err("an unavailable capture lane must refuse")
        );
        assert!(
            behind_override.contains("attach session") || behind_override.contains("live capture "),
            "{behind_override}"
        );
        assert!(
            !behind_override.contains("pause"),
            "an environment failure is not a pause failure: {behind_override}"
        );
        let always = format!(
            "{:#}",
            run_owned(&run_args(cli::PausePolicy::Always, &["/bin/true"]))
                .expect_err("an unavailable capture lane must refuse")
        );
        assert!(always.contains("pause"), "{always}");
        assert!(
            environment(&always),
            "the required-pause category must not hide the real cause: {always}"
        );
    }
}

// ---- capture-loop tests, moved with the loops from src/main.rs ----

struct FailingWriter {
    kind: std::io::ErrorKind,
    fail_flush: bool,
}

struct FailAfterLines {
    allowed_lines: usize,
    bytes: Vec<u8>,
    attempts: Vec<Vec<u8>>,
}

impl Write for FailAfterLines {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.attempts.push(buf.to_vec());
        if self.bytes.iter().filter(|byte| **byte == b'\n').count() >= self.allowed_lines {
            return Err(std::io::Error::other("scripted write failure"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        if self.fail_flush {
            Ok(0)
        } else {
            Err(std::io::Error::from(self.kind))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.fail_flush {
            Err(std::io::Error::from(self.kind))
        } else {
            Ok(())
        }
    }
}

fn call_event() -> p11scope_ebpf_common::Event {
    p11scope_ebpf_common::Event {
        event_type: p11scope_ebpf_common::event_type::CALL,
        pid_tgid: u64::from(std::process::id()) << 32,
        ..Default::default()
    }
}

#[test]
fn first_use_probe_records_the_actual_profile_drain_before_reduction() {
    use crate::events::{EventDrain, ScriptedRecords};
    let pid = std::process::id();
    let probe = crate::first_use_probe::test_probe(pid);
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan);
    let mut tracker = process::Tracker::new();
    let mut event = call_event();
    event.ts_ns = 100;
    event.duration_ns = 20;
    event.image.task_cookie = 29;
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events([event], 1), 91);
    drain_profile_events(
        &mut drain,
        &mut state,
        &mut tracker,
        &Scope::System,
        Some(1),
    )
    .unwrap();
    let journal = serde_json::to_value(probe.finish()).unwrap();
    let facts = journal["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0]["fact"], "call");
    assert_eq!(facts[0]["domain"], 91);
    assert_eq!(facts[0]["task_cookie"], 29);
    assert_eq!(facts[0]["entry_ns"], 80);
    assert!(
        facts[0]["endpoint"].is_null(),
        "no later display-plan fallback"
    );
    assert!(facts[0]["consumed_ns"].as_u64().unwrap() > 0);
}

/// One event past the quantum, then a record the live profile poll must
/// never take: the loop's duration/signal check runs between quanta.
#[test]
fn a_live_profile_poll_returns_at_its_quantum_with_the_backlog_still_queued() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan);
    let mut tracker = process::Tracker::new();
    let events = (0..=LIVE_POLL_QUANTUM).map(|_| call_event());
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::events(events, LIVE_POLL_QUANTUM), 1);

    let (malformed, may_remain) = drain_profile_events(
        &mut drain,
        &mut state,
        &mut tracker,
        &Scope::Pid(std::process::id()),
        Some(LIVE_POLL_QUANTUM),
    )
    .unwrap();

    assert_eq!(malformed, 0);
    assert!(may_remain, "the quantum stop reports its backlog");
    assert_eq!(drain.source().remaining(), 1);
}

#[test]
fn cgroup_process_creation_inherits_once_and_tags_into_cgroup_no_inherit() {
    use crate::events::{EventDrain, ScriptedRecords};

    let event = p11scope_ebpf_common::Event {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 0,
        },
        child_image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 42,
            exec_id: 0,
        },
        event_type: p11scope_ebpf_common::event_type::FORK,
        pid_tgid: 41u64 << 32,
        session: 42,
        ..Default::default()
    };
    let plan = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    let mut state = semantics::State::new(&plan);
    let adapter = super::history_tests::Adapter::new();
    adapter.bind(41, 41);
    adapter.bind(42, 42);
    let mut tracker = process::Tracker::with_membership(1, 16, 16, Box::new(adapter));
    let parent_event = p11scope_ebpf_common::Event {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 0,
        },
        pid_tgid: 41u64 << 32,
        ..Default::default()
    };
    let parent_process = identify_tracked(
        tracker.producer_domain(),
        &mut tracker,
        &mut state,
        &parent_event,
    )
    .unwrap();
    state.observe_process(
        parent_process,
        &p11scope_ebpf_common::Event {
            event_type: p11scope_ebpf_common::event_type::CALL,
            pid_tgid: 41u64 << 32,
            session: 7,
            slot_id: 3,
            slot: 0,
            capture: p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ..Default::default()
        },
    );
    assert!(state.pid_has_process_state(41));
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events([event], usize::MAX), 1);
    let scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };

    assert_eq!(
        drain_profile_events(&mut drain, &mut state, &mut tracker, &scope, None,).unwrap(),
        (0, false)
    );
    assert!(
        state.pid_has_process_state(42),
        "cgroup scope retains existing semantic inheritance"
    );
    assert_eq!(drain.source().remaining(), 0, "fork records are handled");

    let into_event = p11scope_ebpf_common::Event {
        event_type: p11scope_ebpf_common::event_type::FORK_INTO_CGROUP,
        pid_tgid: 41u64 << 32,
        session: 43,
        ..Default::default()
    };
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::events([into_event], usize::MAX), 1);
    assert_eq!(
        drain_profile_events(&mut drain, &mut state, &mut tracker, &scope, None,).unwrap(),
        (0, false)
    );
    assert!(
        !state.pid_has_process_state(43),
        "destination cgroup membership is unproven"
    );
}

fn trace_fixture() -> (semantics::State, process::Tracker, trace::Tracer) {
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    (
        semantics::State::new(&plan),
        process::Tracker::new(),
        trace::Tracer::new(&plan),
    )
}

/// `--max-events` is a stop, not a filter: at zero the live poll breaks
/// and the run loop ends the capture; what is still queued waits for the
/// post-detach terminal drain.
#[test]
fn a_live_trace_poll_stops_at_the_last_permitted_line() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let mut remaining = Some(2);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = (0..5).map(|_| call_event());
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, 2), 1);

    let (malformed, may_remain) = drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut stdout, &mut stdout_open, &mut out_file),
        Some(LIVE_POLL_QUANTUM),
    )
    .unwrap();

    assert_eq!(malformed, 0);
    assert!(
        !may_remain,
        "a reached limit owns no more live work for the readiness loop"
    );
    assert_eq!(remaining, Some(0));
    assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 2);
    assert_eq!(
        drain.source().remaining(),
        3,
        "the rest waits for the terminal drain"
    );
}

/// The live trace poll also yields at the quantum while lines remain.
#[test]
fn a_live_trace_poll_returns_at_its_quantum_with_lines_still_permitted() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let mut remaining = Some(u64::MAX);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = (0..=LIVE_POLL_QUANTUM).map(|_| call_event());
    let mut drain =
        EventDrain::over_test_domain(ScriptedRecords::events(events, LIVE_POLL_QUANTUM), 1);

    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut stdout, &mut stdout_open, &mut out_file),
        Some(LIVE_POLL_QUANTUM),
    )
    .unwrap();

    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(remaining, Some(u64::MAX - LIVE_POLL_QUANTUM as u64));
}

/// May-remain re-poll: while the ring still has backlog and no bound
/// binds, the readiness loop polls again instead of sleeping.
#[test]
fn readiness_poll_repolls_until_the_ring_reads_empty() {
    let script = std::cell::RefCell::new(vec![true, true, false].into_iter());
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));
    let outcome = poll_ready(false, &budget, 4096, &mut || false, || {
        calls.set(calls.get() + 1);
        Ok((1, script.borrow_mut().next().unwrap()))
    })
    .unwrap();

    assert_eq!(calls.get(), 3);
    assert_eq!(
        outcome,
        ReadyOutcome {
            malformed: 3,
            repolls: 2,
            budget_exhausted: false,
            may_remain: false,
        }
    );
}

/// Finite quanta: the per-tick record budget stops the loop with the
/// backlog explicitly flagged, never an unbounded drain.
#[test]
fn readiness_poll_stops_at_its_record_budget_with_backlog_flagged() {
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(8192, Duration::from_secs(60));
    let outcome = poll_ready(false, &budget, 4096, &mut || false, || {
        calls.set(calls.get() + 1);
        Ok((0, true))
    })
    .unwrap();

    assert_eq!(calls.get(), 2);
    assert!(outcome.may_remain);
    assert!(outcome.budget_exhausted);
    assert_eq!(outcome.repolls, 1);
}

/// Fairness: an interrupt or elapsed duration stops the loop between
/// quanta, and that yield is not a budget exhaustion.
#[test]
fn readiness_poll_yields_between_quanta_without_calling_it_exhaustion() {
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));
    let outcome = poll_ready(false, &budget, 4096, &mut || calls.get() >= 1, || {
        calls.set(calls.get() + 1);
        Ok((0, true))
    })
    .unwrap();

    assert_eq!(calls.get(), 1);
    assert!(outcome.may_remain);
    assert!(!outcome.budget_exhausted);
    assert_eq!(outcome.repolls, 0);
}

/// The terminal drain takes exactly one poll: its bound is explicit,
/// and backlog past it is truncation, not a re-poll.
#[test]
fn readiness_poll_terminal_takes_one_poll_and_reports_truncation() {
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));
    let outcome = poll_ready(true, &budget, 65536, &mut || false, || {
        calls.set(calls.get() + 1);
        Ok((0, true))
    })
    .unwrap();

    assert_eq!(calls.get(), 1);
    assert!(outcome.may_remain);
    assert!(!outcome.budget_exhausted);
    assert_eq!(outcome.repolls, 0);
}

/// Wall-time budget: a hot ring stops the tick even when the record
/// budget would allow more.
#[test]
fn readiness_poll_wall_budget_stops_a_hot_ring() {
    let calls = std::cell::Cell::new(0);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::ZERO);
    let outcome = poll_ready(false, &budget, 4096, &mut || false, || {
        calls.set(calls.get() + 1);
        Ok((0, true))
    })
    .unwrap();

    assert_eq!(calls.get(), 1);
    assert!(outcome.may_remain);
    assert!(outcome.budget_exhausted);
}

/// The accumulator snapshot carries every scheduling counter, split,
/// and phase timer into the published evidence shape.
#[test]
fn scheduling_snapshot_maps_counters_splits_and_phases() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_live_drain(&ReadyOutcome {
        malformed: 0,
        repolls: 2,
        budget_exhausted: true,
        may_remain: true,
    });
    acc.add_phase(SchedulingPhase::Discovery, Duration::from_millis(7));
    acc.add_phase(SchedulingPhase::Drain, Duration::from_millis(3));
    acc.add_phase(SchedulingPhase::Detach, Duration::from_secs(61));
    let before = Instant::now();
    acc.note_drain_at(before);
    acc.note_drain_at(before + Duration::from_millis(40));
    acc.note_loop_end(10, 3, None, crate::render::LOOP_END_UNSTARTED);
    acc.note_terminal(14, 3);

    let ev = acc.snapshot(65536);

    assert_eq!(ev.drain_repolls, 2);
    assert_eq!(ev.drain_budget_exhaustions, 1);
    assert!(acc.last_drain_had_backlog());
    assert_eq!(ev.capture_event_loss, 10);
    assert_eq!(ev.detach_event_loss, 4);
    assert_eq!(ev.capture_discovery_loss, 3);
    assert_eq!(ev.detach_discovery_loss, 0);
    assert_eq!(ev.terminal_drain_bound, 65536);
    assert!(!ev.terminal_drain_truncated);
    assert_eq!(ev.phase_ms.discovery, 7);
    assert_eq!(ev.phase_ms.drain, 3);
    assert_eq!(ev.phase_ms.detach, 61_000);
    assert_eq!(ev.max_inter_drain_gap_ms, 40);
}

/// The published maximum is the true process peak: the kernel
/// high-water mark wins over the sparse periodic samples, and the
/// periodic maximum survives only as the fallback when the peak
/// read failed.
#[test]
fn resource_evidence_reports_the_kernel_peak_over_the_sampled_max() {
    let mut timeline = crate::timing::ResourceTimeline::new();
    timeline.note(
        crate::timing::ResourcePoint::Periodic,
        crate::timing::ResourceSample {
            rss_kb: Some(100),
            ..Default::default()
        },
    );
    let ev = resource_evidence_of(&timeline, Some(900));
    assert_eq!(ev.max_rss_kb, Some(900));
    assert_eq!(ev.samples, 1);
    let ev = resource_evidence_of(&timeline, None);
    assert_eq!(ev.max_rss_kb, Some(100));
    let ev = resource_evidence_of(&crate::timing::ResourceTimeline::new(), None);
    assert_eq!(ev.max_rss_kb, None);
}

/// The scheduling snapshot re-reads the kernel high-water mark: the
/// one production caller of `resource_evidence_of` passes a live
/// `read_peak_rss_kb()`, never `None` or a cached value.
#[test]
fn scheduling_snapshot_reads_the_kernel_peak_rss() {
    let _ = crate::test_support::split_sources::item_body("src/run.rs", "fn resource_evidence_of");
    let snapshot = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "SchedulingAccumulator::snapshot",
    );
    assert_eq!(
        snapshot
            .matches(
                "resource: resource_evidence_of(&self.resource, crate::timing::read_peak_rss_kb()),"
            )
            .count(),
        1,
        "the snapshot passes a live high-water read"
    );
    absent_elsewhere(
        "resource_evidence_of(",
        &["SchedulingAccumulator::snapshot"],
        "the definition and its one snapshot caller",
    );
}

/// The inter-drain gap is a capture-loop quantity: drains after
/// loop end (the undrained detach window, then the terminal drain)
/// must not extend it — the detach window is separately counted
/// (split) and timed (detach phase), and mixing it into the gap
/// misleads the E-system-tick acceptance (57 s of detach reads as
/// a 57 s drain stall).
#[test]
fn inter_drain_gap_freezes_at_loop_end() {
    let mut acc = SchedulingAccumulator::default();
    let before = Instant::now();
    acc.note_drain_at(before);
    acc.note_drain_at(before + Duration::from_millis(40));
    acc.note_loop_end(0, 0, None, crate::render::LOOP_END_UNSTARTED);
    acc.note_drain_at(before + Duration::from_secs(60));

    let ev = acc.snapshot(65536);

    assert_eq!(ev.max_inter_drain_gap_ms, 40);
}

/// Terminal discovery work meters separately from tick discovery:
/// the post-detach terminal drain can dominate the cumulative
/// timer on system runs, hiding the per-frame tick slice the
/// G-discovery-tick-slice confirmation needs. The cumulative
/// Discovery timer keeps counting both (no semantic break).
#[test]
fn terminal_discovery_meters_separately_from_tick_discovery() {
    let mut acc = SchedulingAccumulator::default();
    acc.add_phase(SchedulingPhase::Discovery, Duration::from_millis(7));
    acc.add_phase(
        SchedulingPhase::DiscoveryTerminal,
        Duration::from_millis(50),
    );
    acc.add_phase(SchedulingPhase::Discovery, Duration::from_millis(50));

    let ev = acc.snapshot(65536);

    assert_eq!(ev.phase_ms.discovery, 57);
    assert_eq!(ev.phase_ms.discovery_terminal, 50);
}

/// The first forced full sweep defers past attach: attach just
/// completed a full discovery, so forcing frame 1 re-sweeps cold
/// seconds-old state and blocks the drain path ~2.5s (the system
/// max-gap spike, every run at +1.8s). Steady-state frequency is
/// unchanged (every Nth frame still sweeps).
#[test]
fn first_forced_sweep_defers_past_attach() {
    assert!(!force_full_frame(1));
    assert!(!force_full_frame(4));
    assert!(force_full_frame(5));
    assert!(!force_full_frame(6));
    assert!(force_full_frame(10));
}

/// A terminal drain that stops at its bound reports truncation into
/// the published evidence.
#[test]
fn terminal_truncation_reaches_the_scheduling_snapshot() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_terminal_drain(true);

    let ev = acc.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);

    assert!(ev.terminal_drain_truncated);
    assert_eq!(ev.terminal_drain_bound, 65_536);
    assert!(!acc.last_drain_had_backlog());
}

/// T2/G-14 (RED): authoritative phase stamps noted on the accumulator
/// reach the published snapshot exactly.
#[test]
fn accumulator_carries_authoritative_phase_timestamps_into_snapshot() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_attach(Some(100));
    acc.note_loop_start(Some(200));
    acc.note_loop_end(10, 3, Some(300), crate::render::LOOP_END_EXPIRY);

    let ev = acc.snapshot(65536);

    assert_eq!(ev.phase_mono_ns.attach_mono_ns, Some(100));
    assert_eq!(ev.phase_mono_ns.loop_start_mono_ns, Some(200));
    assert_eq!(ev.phase_mono_ns.loop_end_mono_ns, Some(300));
    assert_eq!(
        ev.phase_mono_ns.loop_end_reason,
        crate::render::LOOP_END_EXPIRY
    );
    // The loss path is unchanged by the new arguments.
    assert_eq!(ev.capture_event_loss, 10);
    assert_eq!(ev.capture_discovery_loss, 3);
}

#[test]
fn capture_longrun_tick_budget_distinguishes_exact_bound_and_one_ns_over() {
    for (elapsed, over) in [
        (Duration::from_millis(1_895), false),
        (Duration::from_millis(1_895) + Duration::from_nanos(1), true),
    ] {
        let mut acc = SchedulingAccumulator::default();
        acc.note_longrun_first_loss(Some(0), 0, true);
        acc.note_longrun_tick(1, elapsed);
        acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
        let report = acc.longrun_report(true).unwrap();
        assert_eq!(report.ticks_observed, 1);
        assert_eq!(
            report
                .findings
                .iter()
                .any(|f| f.code == crate::longrun::FINDING_TICK_OVER_BUDGET),
            over
        );
    }
}

// Identity budget (RED): a synced spent budget plus a stalled
// newcomer queue warn on default stderr with counts, never clean.
#[test]
fn accumulator_identity_and_newcomer_sync_warn_with_counts() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl {
        identity_unavailable: 7,
        identity_budget_exhausted: true,
        ..Default::default()
    });
    let mut stats = crate::timing::NewcomerStats::new();
    stats.pending = 66;
    stats.oldest_pending_age_ms = Some(6_916_817);
    acc.note_newcomer_stats(stats);
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_BUDGET_EXHAUSTED),
        "{line}"
    );
    assert!(
        line.contains(crate::longrun::FINDING_NEWCOMER_QUEUE_STALLED),
        "{line}"
    );
    assert!(line.contains('7'), "{line}");
    assert!(line.contains("66"), "{line}");
    assert!(!line.contains("clean"), "{line}");
}

// Identity budget (RED twin): healthy synced identity and
// newcomer state keep the detector quiet.
#[test]
fn accumulator_healthy_identity_and_newcomer_stay_quiet() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl::default());
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(!acc.longrun_has_findings(true));
    assert!(acc.longrun_line(true).contains("clean"));
}

// Identity health (RED): a failed final identity-health read with
// no earlier sample — successful loss/tick samples, quiet newcomer
// queue — never yields "clean": the line names the unread state
// and warns on default stderr.
#[test]
fn failed_final_identity_sample_is_not_clean() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    let failed: Result<crate::metrics::KernelControl, ()> = Err(());
    acc.sync_identity_health_result(failed);
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(line.contains("identity_health_unknown"), "{line}");
    assert!(!line.contains("clean"), "{line}");
}

// Identity health (twin): a spent sample synced from an earlier
// tick survives a failed final read beside the unknown tail —
// the known counts stand instead of degrading to unknown alone
// or clean.
#[test]
fn spent_identity_sample_survives_a_failed_final_read() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl {
        identity_unavailable: 7,
        identity_budget_exhausted: true,
        ..Default::default()
    });
    // The final read failed: the loop-end helper records the
    // failure while the spent counts stand.
    let failed: Result<crate::metrics::KernelControl, ()> = Err(());
    acc.sync_identity_health_result(failed);
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_BUDGET_EXHAUSTED),
        "{line}"
    );
    assert!(line.contains('7'), "{line}");
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_HEALTH_UNKNOWN),
        "{line}"
    );
    assert!(!line.contains("clean"), "{line}");
}

// Identity health (RED): a per-tick snapshot whose COOKIE_CTL cell
// read unknown contributes nothing — the last good sample stands —
// instead of overwriting it with unread zeros.
#[test]
fn unknown_cookie_cell_keeps_the_last_good_sample() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl {
        identity_unavailable: 7,
        identity_budget_exhausted: true,
        ..Default::default()
    });
    acc.sync_identity_evidence(&crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl::default(),
        unknown_cells: crate::metrics::LEGACY_UNKNOWN_COOKIE,
        ..Default::default()
    });
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_BUDGET_EXHAUSTED),
        "{line}"
    );
    assert!(line.contains('7'), "{line}");
    assert!(!line.contains("clean"), "{line}");
}

// Identity health (RED twin): a readable spent COOKIE_CTL applies
// beside unrelated unknown EVIDENCE cells — only the cookie bit
// gates the sync.
#[test]
fn readable_cookie_cell_applies_beside_unrelated_evidence_gaps() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_evidence(&crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl {
            identity_unavailable: 7,
            identity_budget_exhausted: true,
            ..Default::default()
        },
        unknown_cells: crate::metrics::LEGACY_UNKNOWN_RING_LOSS,
        ..Default::default()
    });
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_BUDGET_EXHAUSTED),
        "{line}"
    );
    assert!(line.contains('7'), "{line}");
}

// Identity health (RED): profile loop — a healthy tick sample
// followed by an unread COOKIE snapshot and a failed final read
// is unknown, never clean. The last-good healthy counts stand,
// but the verdict cannot claim health through the end.
#[test]
fn profile_healthy_then_failed_final_is_unknown_never_clean() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_evidence(&crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl::default(),
        unknown_cells: 0,
        ..Default::default()
    });
    acc.sync_identity_evidence(&crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl::default(),
        unknown_cells: crate::metrics::LEGACY_UNKNOWN_COOKIE,
        ..Default::default()
    });
    // The final read failed: the loop-end helper records the
    // failure instead of skipping the sync.
    let failed: Result<crate::metrics::KernelControl, ()> = Err(());
    acc.sync_identity_health_result(failed);
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_HEALTH_UNKNOWN),
        "{line}"
    );
    assert!(!line.contains("clean"), "{line}");
}

// Identity health (RED): trace loop — a healthy per-tick control
// read followed by a failed final read is unknown, never clean.
#[test]
fn trace_healthy_then_failed_final_is_unknown_never_clean() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl::default());
    // The final read failed: the loop-end helper records the
    // failure instead of skipping the sync.
    let failed: Result<crate::metrics::KernelControl, ()> = Err(());
    acc.sync_identity_health_result(failed);
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_has_findings(true));
    let line = acc.longrun_line(true);
    assert!(
        line.contains(crate::longrun::FINDING_IDENTITY_HEALTH_UNKNOWN),
        "{line}"
    );
    assert!(!line.contains("clean"), "{line}");
}

// Identity health (twin): a healthy tick sample followed by a
// successful healthy final keeps the clean line — the helper's Ok
// path refreshes the sample and clears the unread tail.
#[test]
fn healthy_sample_then_successful_final_stays_clean() {
    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.sync_identity_health(&crate::metrics::KernelControl::default());
    acc.sync_identity_health_result::<()>(Ok(crate::metrics::KernelControl::default()));
    acc.note_newcomer_stats(crate::timing::NewcomerStats::new());
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(!acc.longrun_has_findings(true));
    assert!(acc.longrun_line(true).contains("clean"));
}

/// CLI text: only a detector with findings warns on default
/// stderr; a clean or unavailable detector stays diagnostics.
#[test]
fn longrun_findings_gate_the_stderr_warning() {
    let quiet = SchedulingAccumulator::default();
    assert!(!quiet.longrun_has_findings(true));
    let mut clean = SchedulingAccumulator::default();
    clean.note_longrun_first_loss(Some(0), 0, true);
    clean.note_longrun_tick(1, Duration::from_millis(50));
    clean.sync_identity_health(&crate::metrics::KernelControl::default());
    clean.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(!clean.longrun_has_findings(true));
    let mut loud = SchedulingAccumulator::default();
    loud.note_longrun_first_loss(Some(0), 0, true);
    loud.note_longrun_tick(1, Duration::from_millis(1_895) + Duration::from_nanos(1));
    loud.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(loud.longrun_has_findings(true));
}

#[test]
fn capture_longrun_gap_and_loss_stop_at_capture_end() {
    let mut acc = SchedulingAccumulator::default();
    let start = Instant::now();
    acc.note_longrun_first_loss(Some(2), 3, true);
    acc.note_longrun_first_loss(Some(99), 99, true);
    acc.note_longrun_tick(1, Duration::from_millis(50));
    acc.note_drain_at(start);
    acc.note_drain_at(start + Duration::from_millis(10_001));
    acc.note_loop_end(6, 9, Some(300), render::LOOP_END_EXPIRY);
    let report = acc.longrun_report(true).unwrap();
    assert_eq!(report.early_event_loss, Some(2));
    assert_eq!(report.steady_event_loss, Some(4));
    assert_eq!(report.early_discovery_loss, Some(3));
    assert_eq!(report.steady_discovery_loss, Some(6));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == crate::longrun::FINDING_LOOP_STALLED)
    );
    acc.note_terminal(100, 100);
    acc.note_drain_at(start + Duration::from_secs(60));
    acc.note_longrun_tick(2, Duration::from_secs(30));
    assert_eq!(acc.longrun_report(true).unwrap(), report);
}

#[test]
fn capture_longrun_exact_stall_bound_is_clean() {
    let mut acc = SchedulingAccumulator::default();
    let start = Instant::now();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(10));
    acc.sync_identity_health(&crate::metrics::KernelControl::default());
    acc.note_drain_at(start);
    acc.note_drain_at(start + Duration::from_millis(10_000));
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_report(true).unwrap().is_clean());
}

#[test]
fn capture_longrun_unavailable_samples_never_become_clean_zeros() {
    let mut acc = SchedulingAccumulator::default();
    assert!(acc.longrun_report(true).is_none());
    acc.note_longrun_first_loss(None, 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(10));
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_report(true).is_none());

    let mut acc = SchedulingAccumulator::default();
    acc.note_longrun_first_loss(Some(0), 0, true);
    acc.note_longrun_tick(1, Duration::from_millis(10));
    acc.note_loop_end(0, 0, Some(300), render::LOOP_END_EXPIRY);
    assert!(acc.longrun_report(false).is_none());
}

#[test]
fn capture_longrun_metrics_has_no_event_stream_and_preserves_report_fields() {
    let mut observed = SchedulingAccumulator::default();
    observed.note_longrun_first_loss(None, 3, false);
    observed.note_longrun_tick(1, Duration::from_millis(10));
    observed.note_loop_end(0, 6, Some(300), render::LOOP_END_EXPIRY);
    let report = observed.longrun_report(true).unwrap();
    assert_eq!(report.early_event_loss, None);
    assert_eq!(report.steady_event_loss, None);
    assert_eq!(report.early_discovery_loss, Some(3));
    assert_eq!(report.steady_discovery_loss, Some(3));
    assert!(observed.longrun_line(true).contains("max gap n/a"));
    let mut control = SchedulingAccumulator::default();
    control.note_loop_end(0, 6, Some(300), render::LOOP_END_EXPIRY);
    let mut observed_value = serde_json::to_value(observed.snapshot(65536)).unwrap();
    let mut control_value = serde_json::to_value(control.snapshot(65536)).unwrap();
    // VmHWM is process-wide and other test threads allocate at the
    // same time, so exact RSS equality is timing-dependent, not
    // behavioral. This test pins longrun metrics plus report fields
    // (asserted above and via every other snapshot key here); mask RSS.
    observed_value["resource"]["max_rss_kb"] = serde_json::json!(0);
    control_value["resource"]["max_rss_kb"] = serde_json::json!(0);
    assert_eq!(observed_value, control_value);
}

/// T2/G-14: a fresh accumulator snapshots unreached phases as null with
/// the unstarted reason — never 0, never an estimate.
#[test]
fn fresh_accumulator_snapshot_marks_phases_unstarted() {
    let ev = SchedulingAccumulator::default().snapshot(65536);

    assert_eq!(ev.phase_mono_ns.attach_mono_ns, None);
    assert_eq!(ev.phase_mono_ns.loop_start_mono_ns, None);
    assert_eq!(ev.phase_mono_ns.loop_end_mono_ns, None);
    assert_eq!(
        ev.phase_mono_ns.loop_end_reason,
        crate::render::LOOP_END_UNSTARTED
    );
}

/// T2/G-14 (RED): every loop ending maps to its closed reason label.
#[test]
fn capture_end_maps_to_closed_loop_end_reason() {
    assert_eq!(
        CaptureEnd::DurationExpired.reason_label(),
        crate::render::LOOP_END_EXPIRY
    );
    assert_eq!(
        CaptureEnd::Signal.reason_label(),
        crate::render::LOOP_END_OPERATOR_STOP
    );
    assert_eq!(
        CaptureEnd::TargetExit.reason_label(),
        crate::render::LOOP_END_TARGET_EXIT
    );
    assert_eq!(
        CaptureEnd::LimitReached.reason_label(),
        crate::render::LOOP_END_LIMIT_REACHED
    );
    assert_eq!(
        CaptureEnd::Error.reason_label(),
        crate::render::LOOP_END_ERROR
    );
}

/// No sleeps while backlog exists; the pause slice still wins; an
/// idle tick re-polls for readiness instead of idling out the frame.
#[test]
fn ready_sleep_skips_only_on_backlog() {
    let frame_due_in = Duration::from_secs(1);
    assert_eq!(
        ready_sleep_duration(true, true, frame_due_in),
        Duration::from_millis(1)
    );
    assert_eq!(
        ready_sleep_duration(false, true, frame_due_in),
        Duration::ZERO
    );
    assert_eq!(
        ready_sleep_duration(false, false, frame_due_in),
        READY_IDLE_POLL
    );
    assert_eq!(
        ready_sleep_duration(false, false, Duration::from_millis(1)),
        Duration::from_millis(1)
    );
    assert_eq!(
        ready_sleep_duration(true, false, frame_due_in),
        Duration::from_millis(1)
    );
}

/// F-T4-2, the gate alone on scripted times. A frame ran at 0. The pause
/// helper's hook fires 1 ms later and its stop stays pending from then on.
/// The loop ticks every `READY_IDLE_POLL`, as an idle capture does. At
/// every drain interval (trace's 200 ms, profile's 1 s, the 60 s maximum),
/// the first tick after the hook must admit the pause service, well inside
/// the stop's 500 ms causal budget. The frame-only gate waited for the
/// next frame instead: 999 ms after the hook at the profile default. With
/// no stop pending the gate still admits frames only, once per drain
/// interval, and never asks the pause on a frame tick.
#[test]
fn a_pending_pause_stop_is_due_on_the_next_tick_at_any_drain_interval() {
    let budget = Duration::from_nanos(crate::discovery::pause::CYCLE_NS);
    let hook = Duration::from_millis(1);
    let drains = [TRACE_CADENCE, PROFILE_CADENCE, Duration::from_secs(60)];
    // The first tick the gate admits, its pass, and whether it asked for
    // the pause state although it was a frame tick.
    let first_due = |drain: Duration, hook: Option<Duration>| {
        let mut since_frame = Duration::ZERO;
        loop {
            since_frame += READY_IDLE_POLL;
            let mut asked = false;
            let pass = discovery_due(
                since_frame,
                drain,
                || {
                    asked = true;
                    hook.is_some_and(|hook| since_frame >= hook)
                },
                || false,
            );
            if let Some(pass) = pass {
                return (since_frame, pass, asked && pass == DiscoveryPass::Frame);
            }
        }
    };

    let pending: Vec<_> = drains
        .iter()
        .map(|&drain| (drain, first_due(drain, Some(hook))))
        .collect();
    for (drain, (due, _, _)) in &pending {
        let waited = *due - hook;
        assert!(
            waited <= budget,
            "drain {drain:?}: the first due tick came {waited:?} after the hook, \
                 past the {budget:?} causal budget"
        );
    }
    for (drain, (due, pass, _)) in &pending {
        assert_eq!(
            *pass,
            DiscoveryPass::PendingStop,
            "drain {drain:?}: a pending stop between frames must admit the pause \
                 service alone, not a frame"
        );
        assert!(
            *due - hook <= READY_IDLE_POLL,
            "drain {drain:?}: the stop waited {:?}, more than one idle tick",
            *due - hook
        );
    }

    for drain in drains {
        let (due, pass, asked_on_frame) = first_due(drain, None);
        assert_eq!(
            (due, pass),
            (drain, DiscoveryPass::Frame),
            "drain {drain:?}: without a pending stop only the frame is due"
        );
        assert!(
            !asked_on_frame,
            "drain {drain:?}: a frame tick must not pay for the pause check"
        );
    }
}

/// Both capture loops idle on ring readiness, not on a fixed sleep: a
/// revert of either loop body to `thread::sleep` keeps every
/// behavioral unit test green (the loops only run live), so pin the
/// call sites statically, sliced like
/// `terminal_capture_modes_wire_shared_finish_and_drain_helpers`.
#[test]
fn capture_loops_idle_on_readiness() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            body.matches("wait_until_ready(").count(),
            1,
            "{function} must idle on exactly one ring-readiness wait"
        );
        assert!(
            !body.contains("thread::sleep"),
            "{function} idles on a fixed sleep instead of ring readiness"
        );
    }
}

/// F-T4-2's loop wiring, which the BPF-free tick tests cannot reach. Both
/// capture loops ask the one gate with the owned pending-stop check,
/// count the gated pass through the shared cadence step, and send a
/// pending stop to the between-frames service. The count lives in the
/// shared step — the per-iteration body (the preamble plus the tick
/// closure, sliced from the capture loop) names the counter alias
/// exactly twice (the borrow plus the shared-step call), so no direct
/// `*frame_tick` mutation outside the step can shift the cadence — and
/// the backing counter exactly once (the borrow), so no `frames`
/// mutation anywhere before the borrow, preamble included, can shift
/// it either — and trace's frame clock advances through its own
/// shared step, never directly, so a pending-stop pass leaves the
/// frame and discovery cadence unchanged. Sliced like
/// `capture_loops_idle_on_readiness`.
#[test]
fn capture_loops_service_a_pending_stop_between_frames() {
    let tick_of = |body: &'static str| -> &'static str {
        body.split_once("    loop {")
            .unwrap()
            .1
            .split_once("let mut finish_context =")
            .unwrap()
            .0
    };
    let profile = tick_of(crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn capture_profile",
    ));
    let trace = tick_of(crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn capture_trace",
    ));
    for (function, tick) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            tick.matches("discovery_due(").count(),
            1,
            "{function} must gate discovery once per tick"
        );
        let pending_stop_check = if function == "capture_trace" {
            "owned_stop_pending(engine, session, owned.as_deref(), interrupted)"
        } else {
            "owned_stop_pending(context.0, context.1, context.2.as_deref(), interrupted)"
        };
        assert!(
            tick.contains(pending_stop_check),
            "{function} must ask the gate for a pending pause stop"
        );
        if function == "capture_trace" {
            assert!(
                tick.find(pending_stop_check).unwrap()
                    < tick.find("with_trace_identity_frame(").unwrap(),
                "trace must decide the pending-stop pass before granting frame proof work"
            );
        }
        assert_eq!(
            tick.matches("count_discovery_pass(frame_tick, pass)")
                .count(),
            1,
            "{function} must count the gated pass through the shared cadence step"
        );
        assert_eq!(
            tick.matches("frame_tick").count(),
            2,
            "{function} must touch the frame counter only through the shared step: \
                 the borrow plus the shared-step call, no direct mutation"
        );
        assert_eq!(
            tick.matches("frames").count(),
            1,
            "{function} must name the backing counter only for the borrow: \
                 no direct mutation before it"
        );
        assert!(
            tick.contains("match counted.pass {"),
            "{function} must dispatch on the counted pass"
        );
        assert!(
            tick.contains("DiscoveryPass::PendingStop => service_pending_stop("),
            "{function} must service a pending stop between frames"
        );
        let frame = tick
            .split_once("DiscoveryPass::Frame => ")
            .and_then(|(_, rest)| rest.split_once("DiscoveryPass::PendingStop =>"))
            .unwrap_or_else(|| panic!("{function} must match the frame pass first"))
            .0;
        assert!(
            frame.contains("drain_discovery_tick(") && frame.contains("counted.force_full"),
            "{function}: only a frame pass runs the full pass, with its counted sweep verdict"
        );
        assert_eq!(
            tick.matches("drain_discovery_tick(").count(),
            1,
            "{function} must run the full pass from exactly one arm"
        );
    }
    assert_eq!(
        trace
            .matches("advance_trace_frame_clock(frame_clock, pass, Instant::now())")
            .count(),
        1,
        "trace must advance its frame clock through the shared step once per tick"
    );
    assert!(
        !trace.contains("*frame_clock ="),
        "trace must not advance its frame clock outside the shared step"
    );
}

/// View-collapse fix7 21:10 addendum (immediate round on release):
/// both capture loops fold the handles-freed take into the
/// immediate-frame request — a round owed on release rewinds the
/// frame clock exactly like the learned/exec-recovery takes, so the
/// next iteration runs its frame instead of sleeping to cadence.
/// Sliced like `capture_loops_service_a_pending_stop_between_frames`.
#[test]
fn capture_loops_request_immediate_round_on_handles_freed() {
    let tick_of = |body: &'static str| -> &'static str {
        body.split_once("    loop {")
            .unwrap()
            .1
            .split_once("let mut finish_context =")
            .unwrap()
            .0
    };
    let profile = tick_of(crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn capture_profile",
    ));
    let trace = tick_of(crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn capture_trace",
    ));
    for (function, tick) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            tick.matches("take_handles_freed_frame()").count(),
            1,
            "{function} must take the handles-freed round exactly once per tick"
        );
        let immediate = tick
            .split_once("request_profile_recovery_frame(")
            .unwrap_or_else(|| panic!("{function} must request its recovery frame"))
            .1
            .split_once(");")
            .unwrap_or_else(|| panic!("{function} must close its recovery-frame request"))
            .0;
        assert!(
            immediate.contains("take_handles_freed_frame()")
                && immediate.contains("take_learned_frame()"),
            "{function} must join the handles-freed take into the immediate-frame request"
        );
    }
}

/// F-T8-1, one tick on scripted clock reads. The gate reads the frame clock
/// at drain − 1 ms, and the tick's work (a 30 ms event drain) then crosses
/// the frame boundary, so any later read sees drain + 29 ms. With separate
/// reads the snapshot and render decisions came from those later reads.
/// The frame rendered and reset the clock with no discovery pass:
/// `(false, true, true)`. With one read per tick, this tick skips the whole
/// frame and the next tick does all of it.
#[test]
fn a_profile_tick_does_the_whole_frame_or_none_of_it() {
    let drain = PROFILE_CADENCE;
    let decide = |reads: [Duration; 3]| {
        let mut reads = reads.into_iter();
        let frame = profile_frame_decisions(|| reads.next().expect("at most three reads"), drain);
        let discovery = discovery_due(frame.since_frame, drain, || false, || false)
            == Some(DiscoveryPass::Frame);
        (discovery, frame.fresh_snapshot, frame.render)
    };
    let crossing = drain + Duration::from_millis(29);
    assert_eq!(
        decide([drain - Duration::from_millis(1), crossing, crossing]),
        (false, false, false),
        "a tick that starts before the frame boundary does none of the frame"
    );
    let next = drain + Duration::from_millis(30);
    assert_eq!(
        decide([next, next, next]),
        (true, true, true),
        "the next tick does all of it"
    );
}

#[test]
fn immediate_exec_recovery_request_schedules_a_whole_profile_frame_once() {
    let drain = PROFILE_CADENCE;
    let rendered = Instant::now();
    let mut last_frame = rendered;
    let after_long_tick = rendered + Duration::from_millis(500);
    request_profile_recovery_frame(&mut last_frame, drain, true, || after_long_tick);
    let mut reads = 0;
    let frame = profile_frame_decisions(
        || {
            reads += 1;
            after_long_tick.duration_since(last_frame)
        },
        drain,
    );
    assert_eq!(reads, 1);
    assert_eq!(
        discovery_due(frame.since_frame, drain, || false, || false),
        Some(DiscoveryPass::Frame)
    );
    assert!(frame.fresh_snapshot && frame.render);
    let mut cache = Some(7);
    assert_eq!(
        profile_tick_snapshot(frame, &mut cache, || Ok(11)).unwrap(),
        11
    );

    // The next completed render takes over the ordinary cadence. A
    // consumed signal cannot keep requesting frames or read another clock.
    last_frame = after_long_tick;
    request_profile_recovery_frame(&mut last_frame, drain, false, || {
        panic!("ordinary cadence needs no recovery clock read")
    });
    let next = profile_frame_decisions(
        || (after_long_tick + Duration::from_millis(1)).duration_since(last_frame),
        drain,
    );
    assert_eq!(
        discovery_due(next.since_frame, drain, || false, || false),
        None
    );
    assert!(!next.fresh_snapshot && !next.render);
}

#[test]
fn no_exec_recovery_request_preserves_profile_cadence_and_pending_stop() {
    let drain = PROFILE_CADENCE;
    let rendered = Instant::now();
    let mut last_frame = rendered;
    request_profile_recovery_frame(&mut last_frame, drain, false, || {
        panic!("ordinary cadence reads no recovery clock")
    });
    assert_eq!(last_frame, rendered);
    let frame = profile_frame_decisions(|| Duration::from_millis(1), drain);
    assert_eq!(
        discovery_due(frame.since_frame, drain, || true, || false),
        Some(DiscoveryPass::PendingStop)
    );
    assert!(!frame.fresh_snapshot && !frame.render);
}

/// One scripted profile tick, offset from the loop's first tick.
#[derive(Clone, Copy)]
struct ScriptedTick {
    start: Duration,
    /// Its passes and its event drain. The gate reads the frame clock
    /// before this work; any later frame decision reads after it.
    work: Duration,
    stop_pending: bool,
}

/// What one scripted tick decided: its discovery pass, whether it read the
/// maps fresh, and whether it rendered.
type TickFrame = (Option<DiscoveryPass>, bool, bool);

/// Drives scripted ticks through the production frame decisions, as
/// `capture_profile` does. Each tick gets `profile_frame_decisions` for its
/// frame, then `discovery_due` on its read for the pass. A render resets the
/// frame clock at the tick's end, where the render block runs. The clock
/// starts a full interval before the first tick, as `capture_profile` sets
/// it.
fn run_profile_ticks(drain: Duration, ticks: &[ScriptedTick]) -> Vec<TickFrame> {
    // Absolute times are shifted by one interval, so the clock starts at 0.
    let mut last_frame = Duration::ZERO;
    ticks
        .iter()
        .map(|tick| {
            let start = drain + tick.start;
            let mut reads = 0;
            let frame = profile_frame_decisions(
                || {
                    reads += 1;
                    let at = if reads == 1 { start } else { start + tick.work };
                    at.saturating_sub(last_frame)
                },
                drain,
            );
            let pass = discovery_due(frame.since_frame, drain, || tick.stop_pending, || false);
            if frame.render {
                last_frame = start + tick.work;
            }
            (pass, frame.fresh_snapshot, frame.render)
        })
        .collect()
}

fn frame_passes(decided: &[TickFrame]) -> usize {
    decided
        .iter()
        .filter(|(pass, _, _)| *pass == Some(DiscoveryPass::Frame))
        .count()
}

fn assert_whole_profile_frames(decided: &[TickFrame]) {
    for (index, &(pass, fresh_snapshot, render)) in decided.iter().enumerate() {
        let frame = pass == Some(DiscoveryPass::Frame);
        assert!(
            frame == fresh_snapshot && frame == render,
            "tick {index}: pass {pass:?}, fresh snapshot {fresh_snapshot}, render {render}"
        );
    }
}

/// F-T8-1: busy 30 ms ticks back to back for 20 s at the 1 s profile
/// default. Every frame must keep its discovery pass, at least 19. The
/// separate reads gave one, the very first. Each later tick that crossed
/// a boundary rendered and reset the clock without a pass, so the next
/// rendering tick's gate always fell 10 ms short.
#[test]
fn busy_profile_ticks_keep_one_discovery_pass_per_frame() {
    let drain = PROFILE_CADENCE;
    let ms = Duration::from_millis;
    let busy: Vec<_> = (0u32..)
        .map(|k| ScriptedTick {
            start: ms(30) * k,
            work: ms(30),
            stop_pending: false,
        })
        .take_while(|tick| tick.start < Duration::from_secs(20))
        .collect();
    let decided = run_profile_ticks(drain, &busy);
    assert!(
        frame_passes(&decided) >= 19,
        "20 s of busy 30 ms ticks gave {} discovery passes",
        frame_passes(&decided)
    );
    assert_whole_profile_frames(&decided);
}

/// F-T8-1: a 200 ms pending-stop service straddles the frame boundary
/// between idle 2 ms ticks. It must not cost the next tick its frame pass.
#[test]
fn a_profile_pending_stop_cannot_skip_the_next_frames_discovery() {
    let drain = PROFILE_CADENCE;
    let ms = Duration::from_millis;
    let idle = |start| ScriptedTick {
        start,
        work: Duration::ZERO,
        stop_pending: false,
    };
    let mut straddle: Vec<_> = (0u32..500).map(|k| idle(ms(2) * k)).collect();
    let service = straddle.len();
    straddle.push(ScriptedTick {
        start: ms(999),
        work: ms(200),
        stop_pending: true,
    });
    // The 1 ms pause slice follows the service, then 2 ms idle polls.
    straddle.extend((0u32..900).map(|k| idle(ms(1200) + ms(2) * k)));
    let decided = run_profile_ticks(drain, &straddle);
    assert_eq!(
        decided[service],
        (Some(DiscoveryPass::PendingStop), false, false),
        "the straddling service does none of the frame"
    );
    assert_eq!(
        decided[service + 1],
        (Some(DiscoveryPass::Frame), true, true),
        "the tick after the service runs the frame's discovery pass"
    );
    assert_whole_profile_frames(&decided);
    assert_eq!(frame_passes(&decided), 3, "frames at 0, 1.2 s and 2.2 s");
}

/// What one scripted tick did through the shared tick path: its
/// discovery pass, its snapshot/render decisions, and the counted frame
/// state after it.
struct TickEffect {
    pass: Option<DiscoveryPass>,
    fresh_snapshot: bool,
    render: bool,
    /// Cumulative frame count after this tick (shared counter).
    frames: u64,
    /// This tick's discovery forced a full sweep (shared cadence).
    force_full: bool,
}

/// Cumulative effect counters over scripted ticks.
#[derive(Default)]
struct TickEffectTotals {
    forced_sweeps: usize,
    fresh_snapshots: usize,
    cached_snapshots: usize,
    renders: usize,
    pending_stops: usize,
}

/// Drives scripted ticks through the production tick path, as
/// `capture_profile` does: `profile_frame_decisions` for the frame, the
/// gate for the pass, the shared counted pass for discovery, the shared
/// snapshot step for the maps, and the frame's render verdict. Discovery,
/// snapshot and render effects are recorded fakes; the decisions, the
/// frame counting and the forced-sweep cadence are production code. The
/// clock starts a full interval before the first tick and a render resets
/// it at the tick's end, as `capture_profile` sets them.
fn run_profile_ticks_with_effects(
    drain: Duration,
    ticks: &[ScriptedTick],
) -> (Vec<TickEffect>, TickEffectTotals) {
    // Absolute times are shifted by one interval, so the clock starts at 0.
    let mut last_frame = Duration::ZERO;
    let mut frames = 0u64;
    let mut cache: Option<u64> = None;
    let mut snapshot_seq = 0u64;
    let mut totals = TickEffectTotals::default();
    let mut effects = Vec::new();
    for tick in ticks {
        let start = drain + tick.start;
        let mut reads = 0;
        let frame = profile_frame_decisions(
            || {
                reads += 1;
                let at = if reads == 1 { start } else { start + tick.work };
                at.saturating_sub(last_frame)
            },
            drain,
        );
        let pass = discovery_due(frame.since_frame, drain, || tick.stop_pending, || false);
        let mut force_full = false;
        if let Some(pass) = pass {
            let counted = count_discovery_pass(&mut frames, pass);
            force_full = counted.force_full;
            match counted.pass {
                DiscoveryPass::Frame => {
                    if force_full {
                        totals.forced_sweeps += 1;
                    }
                }
                DiscoveryPass::PendingStop => {
                    totals.pending_stops += 1;
                }
                // This harness gates with no backlog, so no pass here.
                DiscoveryPass::Backlog => {
                    unreachable!("profile cadence harness admits no backlog pass")
                }
            }
        }
        let mut read_fresh = false;
        profile_tick_snapshot(frame, &mut cache, || {
            read_fresh = true;
            snapshot_seq += 1;
            Ok(snapshot_seq)
        })
        .unwrap();
        if read_fresh {
            totals.fresh_snapshots += 1;
        } else {
            totals.cached_snapshots += 1;
        }
        if frame.render {
            totals.renders += 1;
            last_frame = start + tick.work;
        }
        effects.push(TickEffect {
            pass,
            fresh_snapshot: frame.fresh_snapshot,
            render: frame.render,
            frames,
            force_full,
        });
    }
    (effects, totals)
}

/// What one scripted trace tick did through the shared tick path: its
/// discovery pass, the frame-clock stamp after it, and the counted
/// frame state after it.
struct TraceTickEffect {
    pass: Option<DiscoveryPass>,
    /// Frame-clock stamp after this tick, as an offset from the
    /// driver's clock start (production stamps `Instant::now()` on a
    /// frame pass).
    frame_stamp: Duration,
    /// Cumulative frame count after this tick (shared counter).
    frames: u64,
    /// This tick's discovery forced a full sweep (shared cadence).
    force_full: bool,
}

/// Cumulative effect counters over scripted trace ticks.
#[derive(Default)]
struct TraceTickEffectTotals {
    forced_sweeps: usize,
    pending_stops: usize,
}

/// Drives scripted ticks through the production trace tick path, as
/// `capture_trace` does: `discovery_due` on the frame-clock elapsed,
/// the shared clock-advance step, and the shared counted pass for
/// discovery. Discovery effects are recorded fakes; the gate, the
/// clock advance, the frame counting and the forced-sweep cadence are
/// production code. The clock starts a full interval before the first
/// tick, as `capture_trace` sets it. The gate and the advance share
/// one scripted read per tick: production stamps a fresh `now` right
/// after the gate, before the discovery drain, so the tick's work
/// never shifts the stamp and `work` stays unused here.
fn run_trace_ticks_with_effects(
    drain: Duration,
    ticks: &[ScriptedTick],
) -> (Vec<TraceTickEffect>, TraceTickEffectTotals) {
    let start = Instant::now();
    let mut last_frame = start;
    let mut frames = 0u64;
    let mut totals = TraceTickEffectTotals::default();
    let mut effects = Vec::new();
    for tick in ticks {
        let now = start + drain + tick.start;
        let pass = discovery_due(
            now.duration_since(last_frame),
            drain,
            || tick.stop_pending,
            || false,
        );
        let mut force_full = false;
        if let Some(pass) = pass {
            advance_trace_frame_clock(&mut last_frame, pass, now);
            let counted = count_discovery_pass(&mut frames, pass);
            force_full = counted.force_full;
            match counted.pass {
                DiscoveryPass::Frame => {
                    if force_full {
                        totals.forced_sweeps += 1;
                    }
                }
                DiscoveryPass::PendingStop => {
                    totals.pending_stops += 1;
                }
                // This harness gates with no backlog, so no pass here.
                DiscoveryPass::Backlog => {
                    unreachable!("trace cadence harness admits no backlog pass")
                }
            }
        }
        effects.push(TraceTickEffect {
            pass,
            frame_stamp: last_frame.duration_since(start),
            frames,
            force_full,
        });
    }
    (effects, totals)
}

/// G6: pending-stop passes must not shift the forced-sweep cadence.
/// Idle 2 ms ticks with stop-pending ticks scattered between frames and
/// one 200 ms service straddling the frame-5 boundary: the next frame
/// after the cluster performs exactly one forced sweep plus a fresh
/// snapshot and a render, the frame count advances by exactly one per
/// frame pass, and every pending stop leaves the count, the snapshot
/// and the render untouched. The counting, cadence and snapshot steps
/// are the shared production path, not a test mirror.
#[test]
fn pending_stop_passes_do_not_shift_the_forced_sweep_cadence() {
    let drain = PROFILE_CADENCE;
    let ms = Duration::from_millis;
    let idle = |start| ScriptedTick {
        start,
        work: Duration::ZERO,
        stop_pending: false,
    };
    // Idle 2 ms ticks from 0 to just under 5 s: frames land every
    // drain from the first tick — at 0, 1, 2, 3 s and the forced 5th
    // right after the cluster past 4 s — with no 6th frame in range.
    let mut ticks: Vec<_> = (0u32..2500).map(|k| idle(ms(2) * k)).collect();
    // Scattered pending stops between the early frames.
    for tick in [50, 150, 250, 350, 450] {
        ticks[tick].stop_pending = true;
    }
    // A cluster of pending stops ahead of the forced frame, including
    // one 200 ms service straddling the frame-5 boundary at 4 s.
    for tick in [2050, 2150, 2250, 2350, 2450] {
        ticks[tick].stop_pending = true;
    }
    ticks[1999] = ScriptedTick {
        start: ms(3998),
        work: ms(200),
        stop_pending: true,
    };
    let (effects, totals) = run_profile_ticks_with_effects(drain, &ticks);

    // Every frame pass counts exactly one frame; nothing else counts.
    for (index, effect) in effects.iter().enumerate() {
        let before = if index == 0 {
            0
        } else {
            effects[index - 1].frames
        };
        if effect.pass == Some(DiscoveryPass::Frame) {
            assert_eq!(
                effect.frames,
                before + 1,
                "tick {index}: a frame pass counts exactly one frame"
            );
        } else {
            assert_eq!(
                effect.frames,
                before,
                "tick {index}: a {pass:?} pass must not count a frame",
                pass = effect.pass
            );
        }
    }
    // Pending stops change nothing: no count, no forced sweep, no fresh
    // snapshot, no render.
    for (index, effect) in effects.iter().enumerate() {
        if effect.pass == Some(DiscoveryPass::PendingStop) {
            assert!(
                !effect.force_full && !effect.fresh_snapshot && !effect.render,
                "tick {index}: a pending stop forces nothing and renders nothing"
            );
        }
    }
    assert_eq!(totals.pending_stops, 11, "the scripted pending stops");
    // The straddling service does none of the frame; the next frame
    // after the cluster is the forced 5th: exactly one forced sweep
    // plus a fresh snapshot and a render, frames 4 to 5.
    assert_eq!(
        (
            effects[1999].pass,
            effects[1999].fresh_snapshot,
            effects[1999].render
        ),
        (Some(DiscoveryPass::PendingStop), false, false),
        "the straddling service does none of the frame"
    );
    assert_eq!(
        (
            effects[2000].pass,
            effects[2000].fresh_snapshot,
            effects[2000].render
        ),
        (Some(DiscoveryPass::Frame), true, true),
        "the tick after the service runs the frame"
    );
    assert_eq!(effects[2000].frames, 5, "that frame is the 5th");
    assert!(
        effects[2000].force_full,
        "the 5th frame forces the full sweep"
    );
    assert_eq!(effects[1999].frames, 4, "no count across the service");
    assert_eq!(totals.forced_sweeps, 1, "exactly one forced sweep");
    assert_eq!(effects.last().unwrap().frames, 5, "no extra frame counts");
    assert_eq!(totals.fresh_snapshots, 5, "one fresh snapshot per frame");
    assert_eq!(totals.renders, 5, "one render per frame");
    assert_eq!(
        totals.cached_snapshots,
        ticks.len() - 5,
        "every other tick reuses the cached snapshot"
    );
    let decided: Vec<TickFrame> = effects
        .iter()
        .map(|effect| (effect.pass, effect.fresh_snapshot, effect.render))
        .collect();
    assert_whole_profile_frames(&decided);
}

/// C5: the shared trace clock step advances the frame clock on a frame
/// pass and leaves it alone on any other pass.
#[test]
fn trace_frame_clock_advances_only_on_a_frame_pass() {
    let start = Instant::now();
    let mut clock = start;
    let later = start + Duration::from_millis(200);
    advance_trace_frame_clock(&mut clock, DiscoveryPass::PendingStop, later);
    assert_eq!(
        clock, start,
        "a pending-stop pass leaves the frame clock alone"
    );
    advance_trace_frame_clock(&mut clock, DiscoveryPass::Frame, later);
    assert_eq!(clock, later, "a frame pass stamps the frame clock");
}

/// C5 (G6 mirror for trace): pending-stop passes must not shift the
/// forced-sweep cadence or the frame clock. Idle 50 ms ticks over the
/// 200 ms drain with stop-pending ticks scattered between frames, a
/// cluster ahead of the forced frame, and a stop pending on a
/// frame-due tick itself (the frame wins): every frame pass counts
/// exactly one frame and stamps the clock at its gate time, every
/// pending stop leaves the count, the stamp and the sweep verdict
/// untouched, and the 5th frame forces the one full sweep. The gate,
/// the clock advance, the counting and the cadence are the shared
/// production path, not a test mirror.
#[test]
fn trace_pending_stop_passes_shift_neither_the_clock_nor_the_cadence() {
    let drain = TRACE_CADENCE;
    let ms = Duration::from_millis;
    let idle = |start| ScriptedTick {
        start,
        work: Duration::ZERO,
        stop_pending: false,
    };
    // Idle 50 ms ticks from 0 to 950 ms: frames land every drain from
    // the first tick — at 0, 200, 400, 600 and the forced 800 ms —
    // with no 6th frame in range.
    let mut ticks: Vec<_> = (0u32..20).map(|k| idle(ms(50) * k)).collect();
    // Scattered pending stops between the early frames.
    for tick in [1, 5, 9, 13] {
        ticks[tick].stop_pending = true;
    }
    // A cluster of pending stops ahead of the forced frame.
    for tick in [14, 15] {
        ticks[tick].stop_pending = true;
    }
    // A stop pending on the forced frame's own tick: the gate runs
    // the frame, not the stop.
    ticks[16].stop_pending = true;
    let (effects, totals) = run_trace_ticks_with_effects(drain, &ticks);

    // Every frame pass counts exactly one frame and stamps the clock
    // at its gate time; nothing else counts or stamps.
    for (index, effect) in effects.iter().enumerate() {
        let (before, stamp_before) = if index == 0 {
            (0, Duration::ZERO)
        } else {
            (effects[index - 1].frames, effects[index - 1].frame_stamp)
        };
        if effect.pass == Some(DiscoveryPass::Frame) {
            assert_eq!(
                effect.frames,
                before + 1,
                "tick {index}: a frame pass counts exactly one frame"
            );
            assert_eq!(
                effect.frame_stamp,
                drain + ticks[index].start,
                "tick {index}: a frame pass stamps the clock at its gate time"
            );
        } else {
            assert_eq!(
                effect.frames,
                before,
                "tick {index}: a {pass:?} pass must not count a frame",
                pass = effect.pass
            );
            assert_eq!(
                effect.frame_stamp,
                stamp_before,
                "tick {index}: a {pass:?} pass must not move the frame clock",
                pass = effect.pass
            );
        }
    }
    // Pending stops change nothing: no count, no stamp, no sweep.
    for (index, effect) in effects.iter().enumerate() {
        if effect.pass == Some(DiscoveryPass::PendingStop) {
            assert!(
                !effect.force_full,
                "tick {index}: a pending stop forces no sweep"
            );
        }
    }
    assert_eq!(totals.pending_stops, 6, "the scripted pending stops");
    // The frame wins its own tick: the stop pending there runs as the
    // forced 5th frame.
    assert_eq!(
        effects[16].pass,
        Some(DiscoveryPass::Frame),
        "the gate runs the frame when both are due"
    );
    assert_eq!(effects[16].frames, 5, "that frame is the 5th");
    assert!(
        effects[16].force_full,
        "the 5th frame forces the full sweep"
    );
    assert_eq!(effects[15].frames, 4, "no count across the cluster");
    assert_eq!(
        effects[15].frame_stamp, effects[12].frame_stamp,
        "no clock shift across the cluster"
    );
    assert_eq!(totals.forced_sweeps, 1, "exactly one forced sweep");
    assert_eq!(effects.last().unwrap().frames, 5, "no extra frame counts");
    assert_eq!(
        effects
            .iter()
            .filter(|effect| effect.pass == Some(DiscoveryPass::Frame))
            .map(|effect| effect.frame_stamp)
            .collect::<Vec<_>>(),
        [200, 400, 600, 800, 1000].map(ms),
        "frames stamp exactly one drain apart"
    );
}

/// F-T8-1's loop wiring, which the scripted frame tests cannot reach. The
/// profile loop reads its frame clock once per tick, through
/// `profile_frame_decisions`, and its gate, snapshot and render all follow
/// that one read — the snapshot through the shared snapshot step. Its
/// only other read sizes the idle wait. Sliced like
/// `capture_loops_idle_on_readiness`.
#[test]
fn the_profile_loop_decides_each_frame_from_one_clock_read() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    for (marker, decision) in [
        (
            "let tick_frame = profile_frame_decisions(|| last_frame.elapsed(), drain);",
            "the tick's one frame-clock read",
        ),
        (
            "discovery_due(tick_frame.since_frame, drain,",
            "the gate on that read",
        ),
        (
            "profile_tick_snapshot(tick_frame, snapshot_cache,",
            "the snapshot on that read, through the shared step",
        ),
        (
            "if tick_frame.render {",
            "the render and reset on that read",
        ),
        (
            "drain.saturating_sub(last_frame.elapsed())",
            "the idle wait",
        ),
    ] {
        assert_eq!(
            profile.matches(marker).count(),
            1,
            "capture_profile: {decision}"
        );
    }
    let snapshot_step =
        crate::test_support::split_sources::item_body("src/run.rs", "fn profile_tick_snapshot");
    assert_eq!(
        snapshot_step
            .matches("if !tick_frame.fresh_snapshot {")
            .count(),
        1,
        "the shared snapshot step gates the fresh read on the frame verdict"
    );
    assert_eq!(
        profile.matches("last_frame.elapsed()").count(),
        2,
        "capture_profile reads its frame clock only for the tick's frame and the idle wait"
    );
}

/// Every rendered profile frame finishes through the reclaiming helper,
/// passing the real heap hook. The helper's once-per-call composition is
/// execution-tested; the call itself stays pinned as source text like the
/// frame-decision test above: the real loop needs attached BPF, which unit
/// tests cannot drive. Comment-stripped, so keeping the call as a comment
/// still fails; the `if` count pins the call against an `if false` guard.
#[test]
fn rendered_profile_frames_finish_through_the_reclaiming_helper() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let render = profile
        .split_once("if tick_frame.render {")
        .unwrap()
        .1
        .split_once("request_profile_recovery_frame(")
        .unwrap()
        .0;
    let code = render
        .lines()
        .map(|line| line.split_once("//").map_or(line, |(code, _)| code))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        code.matches("finish_profile_render_frame(").count(),
        1,
        "capture_profile finishes each rendered frame through the helper once"
    );
    assert_eq!(
        code.matches("crate::inventory::reclaim_pass_heap").count(),
        1,
        "the finish call passes the real heap hook"
    );
    assert_eq!(
        code.matches("if ").count(),
        2,
        "the render block holds only its frame-bytes check and the finish call"
    );
}

/// Every finished profile frame runs its heap hook exactly once: three
/// rendered frames with the sink open reclaim three times and keep the
/// capture running; a closed sink with no file output reclaims, then ends
/// it; a closed sink with file output keeps running for the report.
#[test]
fn finished_profile_frames_reclaim_once_each() {
    use std::cell::Cell;
    let runs = Cell::new(0u64);
    let mut scheduling = SchedulingAccumulator::default();
    let ago = |ms: u64| Instant::now() - Duration::from_millis(ms);
    for _ in 0..3 {
        assert!(
            !finish_profile_render_frame(&mut scheduling, ago(5), true, false, || runs
                .set(runs.get() + 1),),
            "an open sink keeps the capture running"
        );
    }
    assert_eq!(runs.get(), 3, "each finished frame reclaims exactly once");
    assert!(
        finish_profile_render_frame(&mut scheduling, ago(5), false, false, || runs
            .set(runs.get() + 1),),
        "a closed sink with no file output ends the capture"
    );
    assert_eq!(runs.get(), 4);
    assert!(
        !finish_profile_render_frame(&mut scheduling, ago(5), false, true, || runs
            .set(runs.get() + 1),),
        "a closed sink with file output keeps the capture running"
    );
    assert_eq!(runs.get(), 5);
    assert!(
        scheduling.snapshot(0).phase_ms.render >= 25,
        "each finish accounts its Render phase"
    );
}

/// Requested-wait margin at the default ring: one full idle timeout
/// admits 2 ms x 128k/s = 256 records, far under the default ring.
/// This bounds the REQUESTED wait only — it is not a scheduling
/// proof (audit F1: the OS may deschedule past the timeout, and no
/// arithmetic here observes that). The scheduling claim rests on the
/// requalification campaign, not this bound.
#[test]
fn ready_idle_timeout_margin_at_default_ring() {
    const FASTEST_BURST_PER_S: u128 = 128_000;
    const RECORD_BYTES: u128 =
        (core::mem::size_of::<p11scope_ebpf_common::EventRecord>() + 8) as u128;
    let capacity = u128::from(p11scope_ebpf_common::RING_BYTES) / RECORD_BYTES;
    let worst_case = READY_IDLE_POLL.as_millis() * FASTEST_BURST_PER_S / 1000;
    assert!(
        worst_case * 2 < capacity,
        "idle timeout admits {worst_case} records at {FASTEST_BURST_PER_S}/s, \
             without 2x margin under the {capacity}-record default ring"
    );
}

/// A pipe pair for readiness-wait tests: readable end borrowed, write
/// end owned, both closed on drop.
fn readiness_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    // SAFETY: fds points to two writable integers; pipe initializes both.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: successful pipe returned two distinct owned descriptors.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn write_byte(writer: &OwnedFd) {
    // SAFETY: one initialized byte; the write end is open.
    assert_eq!(
        unsafe { libc::write(writer.as_raw_fd(), [7u8].as_ptr().cast(), 1) },
        1
    );
}

/// The readiness wait wakes on data, not on the timeout: a readable
/// fd with a huge timeout returns immediately. A sleep-the-timeout
/// implementation fails this (it would wait out the full timeout),
/// which is exactly the audit F1 mutant this pins against.
#[test]
fn ready_wait_returns_early_on_readable_fd() {
    use std::os::fd::AsFd as _;
    let (reader, writer) = readiness_pipe();
    write_byte(&writer);
    let start = Instant::now();
    wait_until_ready(&[reader.as_fd()], Duration::from_secs(30));
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "readiness wait sat out the timeout on a readable fd"
    );
}

/// Data arriving mid-wait wakes the wait: a writer after ~100 ms with
/// a 30 s timeout returns in well under the timeout.
#[test]
fn ready_wait_wakes_on_mid_wait_data() {
    use std::os::fd::AsFd as _;
    let (reader, writer) = readiness_pipe();
    let delayed = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        write_byte(&writer);
    });
    let start = Instant::now();
    wait_until_ready(&[reader.as_fd()], Duration::from_secs(30));
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "readiness wait missed data that arrived mid-wait"
    );
    delayed.join().unwrap();
}

/// An empty fd waits out (approximately) the timeout and returns, so
/// the idle cadence is preserved when nothing arrives — and the wait
/// never spins: it blocks for most of the timeout.
#[test]
fn ready_wait_empty_fd_times_out() {
    use std::os::fd::AsFd as _;
    let (reader, _writer) = readiness_pipe();
    let start = Instant::now();
    wait_until_ready(&[reader.as_fd()], Duration::from_millis(200));
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(100),
        "readiness wait returned without blocking on an empty fd: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "readiness wait overran its timeout: {elapsed:?}"
    );
}

/// RB-2: the idle wait watches the DISCOVERY ring beside EVENTS, so a
/// filling discovery ring wakes the loop to stage it instead of waiting
/// out the tick.
#[test]
fn ready_wait_wakes_on_either_ring() {
    use std::os::fd::AsFd as _;
    let (events, _events_writer) = readiness_pipe();
    let (discovery, discovery_writer) = readiness_pipe();
    write_byte(&discovery_writer);
    let start = Instant::now();
    wait_until_ready(
        &[events.as_fd(), discovery.as_fd()],
        Duration::from_secs(30),
    );
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "a readable discovery ring did not wake the wait"
    );
}

/// M-1: the loop-end discovery loss is the producer's fresh counter, not
/// the Engine's copy from its last batch, which missed loss produced in
/// the last frame; the copy is only the fallback.
#[test]
fn loop_end_discovery_loss_reads_the_producer_fresh() {
    assert_eq!(loop_end_discovery_loss(Ok(9), 4), 9);
    assert_eq!(loop_end_discovery_loss(Err(anyhow!("read failed")), 4), 4);
    assert_eq!(loop_end_discovery_loss(Ok(3), 4), 4, "never less than seen");
}

/// RB-2: both capture loops stage the discovery ring on every tick,
/// immediately before their one readiness wait.
#[test]
fn capture_loops_stage_discovery_every_tick() {
    for (mode, item) in [
        ("profile", "fn capture_profile"),
        ("trace", "fn capture_trace"),
    ] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", item);
        // Comment decoys must not satisfy the finds: strip `//` tails
        // so only code positions order the staging before the wait.
        let code = body
            .lines()
            .map(|line| line.split_once("//").map_or(line, |(code, _)| code))
            .collect::<Vec<_>>()
            .join("\n");
        // Either the single-quantum staging call or the rounds drain
        // that re-polls it: both stage the ring on this tick.
        let stage = ["session.stage_discovery(", "drain_discovery_rounds("]
            .into_iter()
            .filter_map(|marker| code.find(marker))
            .min()
            .unwrap_or_else(|| panic!("{mode} never stages discovery"));
        let wait = code.find("wait_until_ready(").unwrap();
        assert!(stage < wait, "{mode} stages before its readiness wait");
        assert!(
            code[stage..wait].matches(';').count() <= 2,
            "{mode} stages right before the wait"
        );
    }
}

/// The poll timeout rounds up: exact milliseconds pass through, a
/// nonzero sub-millisecond timeout waits 1 ms rather than
/// truncating to `poll(0)`, and only zero maps to zero (which
/// `wait_until_ready` short-circuits before polling anyway).
#[test]
fn poll_timeout_rounds_sub_millisecond_up() {
    assert_eq!(poll_timeout_ms(Duration::ZERO), 0);
    assert_eq!(poll_timeout_ms(Duration::from_nanos(1)), 1);
    assert_eq!(poll_timeout_ms(Duration::from_micros(500)), 1);
    assert_eq!(poll_timeout_ms(Duration::from_millis(1)), 1);
    assert_eq!(poll_timeout_ms(Duration::from_millis(200)), 200);
    assert_eq!(poll_timeout_ms(Duration::from_secs(30)), 30_000);
    assert_eq!(poll_timeout_ms(Duration::MAX), i32::MAX);
}

/// Zero timeout never blocks, even on an empty fd: the backlog path
/// keeps its no-sleep contract exactly.
#[test]
fn ready_wait_zero_timeout_never_blocks() {
    use std::os::fd::AsFd as _;
    let (reader, _writer) = readiness_pipe();
    let start = Instant::now();
    wait_until_ready(&[reader.as_fd()], Duration::ZERO);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "zero readiness wait blocked"
    );
}

/// The cancel marker is the harness's control-latency signal: exact
/// text, signal number, and tick count, printed before detach work.
#[test]
fn cancel_marker_names_the_signal_and_tick_count() {
    assert_eq!(
        cancel_marker(Some(2), 42),
        "p11scope: cancel: loop exited on signal 2 after 42 ticks"
    );
}

/// The readiness line is the contract scripts wait on (the live frame is
/// TTY-only): it must name the attached probe count and how to stop.
#[test]
fn capture_ready_line_names_probes_and_how_to_stop() {
    assert_eq!(
        capture_ready_line(136, false),
        "p11scope: capturing: 136 probes attached; stop with Ctrl-C"
    );
    assert_eq!(
        capture_ready_line(1, false),
        "p11scope: capturing: 1 probe attached; stop with Ctrl-C"
    );
}

/// The startup line precedes the readiness line: every live
/// capture prints it on stderr before the slow discovery/attach
/// work, so the run never looks hung. It carries the same stop
/// hint but a distinct needle — harnesses keep waiting for
/// `p11scope: capturing: `, which an earlier extra line does not
/// break.
#[test]
fn starting_line_precedes_ready_line() {
    assert_eq!(
        capture_starting_line(),
        "p11scope: starting: loading probes and scanning processes \
             (a busy machine can take a minute or more); stop with Ctrl-C"
    );
    let ready = capture_ready_line(136, false);
    assert!(
        ready.starts_with("p11scope: capturing: "),
        "the readiness needle keeps its prefix: {ready}"
    );
    assert!(
        !capture_starting_line().contains("capturing: "),
        "the startup line must not trip the readiness needle"
    );
}

#[test]
fn target_caller_line_names_pid_and_exe() {
    let caller = render::CaptureCaller {
        exe: Some("/opt/target/harness".to_string()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: None,
    };
    assert_eq!(
        target_caller_line(4242, &caller),
        "p11scope: target: pid 4242 exe /opt/target/harness"
    );
}

#[test]
fn target_caller_line_names_unknown_reason() {
    for reason in [TARGET_CALLER_EXITED, TARGET_CALLER_EXE_UNREADABLE] {
        let caller = render::CaptureCaller {
            exe: None,
            exe_unknown_reason: Some(reason),
            exe_id: None,
            exec_to_exe: None,
        };
        assert_eq!(
            target_caller_line(4242, &caller),
            format!("p11scope: target: pid 4242 caller unknown: {reason}")
        );
    }
}

#[test]
fn target_caller_line_escapes_exe_controls() {
    // The exe is target-controlled: control bytes are rewritten at
    // this terminal boundary, never printed raw.
    let caller = render::CaptureCaller {
        exe: Some("/tmp/x\x1b[1m".to_string()),
        exe_unknown_reason: None,
        exe_id: None,
        exec_to_exe: None,
    };
    let line = target_caller_line(4242, &caller);
    assert!(!line.contains('\x1b'), "{line}");
    assert!(line.contains("pid 4242 exe /tmp/x"), "{line}");
}

#[test]
fn target_exec_line_names_pid_and_both_exes() {
    // The end-of-capture stderr note after a mid-capture exec: the
    // operator's own target pid beside the attach-time program, with
    // the end-of-capture program beside it — matching the JSON
    // caller, which keeps the attach-time exe.
    let line = target_exec_line(4242, "/usr/bin/bash", "/usr/bin/pkcs11-tool");
    assert_eq!(
        line,
        "p11scope: target: pid 4242 exe /usr/bin/bash \
             (exec'd to /usr/bin/pkcs11-tool during the capture)"
    );
}

#[test]
fn target_exec_line_escapes_both_exes_controls() {
    // Both exes are target-controlled: control bytes are rewritten at
    // this terminal boundary, never printed raw.
    let line = target_exec_line(4242, "/tmp/old\x07", "/tmp/new\x1b[1m");
    assert!(!line.contains('\x1b'), "{line}");
    assert!(!line.contains('\x07'), "{line}");
    assert!(line.contains("pid 4242 exe /tmp/old"), "{line}");
    assert!(line.contains("/tmp/new"), "{line}");
}

#[test]
fn resolve_pid_caller_with_names_all_outcomes() {
    // Named: the observed path wins without consulting the exit proof.
    let named = resolve_pid_caller_with(
        7,
        |_| {
            Some(ExeObservation {
                path: "/bin/app".to_string(),
                id: None,
            })
        },
        |_| panic!("a readable observation never consults the exit proof"),
        || true,
    );
    assert_eq!(named.exe.as_deref(), Some("/bin/app"));
    assert_eq!(named.exe_unknown_reason, None);
    // Unreadable plus proven exit: the exit is named.
    let exited = resolve_pid_caller_with(7, |_| None, |_| true, || true);
    assert_eq!(exited.exe, None);
    assert_eq!(exited.exe_unknown_reason, Some(TARGET_CALLER_EXITED));
    // Unreadable but live: unreadable, never presumed exited.
    let hidden = resolve_pid_caller_with(7, |_| None, |_| false, || true);
    assert_eq!(hidden.exe, None);
    assert_eq!(
        hidden.exe_unknown_reason,
        Some(TARGET_CALLER_EXE_UNREADABLE)
    );
    // Changed generation: a readable observation is discarded, never
    // misattached, and the exit is named without consulting the
    // proof.
    let changed = resolve_pid_caller_with(
        7,
        |_| panic!("a changed generation never consults the observation"),
        |_| panic!("a changed generation never consults the exit proof"),
        || false,
    );
    assert_eq!(changed.exe, None);
    assert_eq!(changed.exe_unknown_reason, Some(TARGET_CALLER_EXITED));
    // Changed under the read: same discard when the bracket fails
    // after the observation was already taken.
    let mut first = true;
    let raced = resolve_pid_caller_with(
        7,
        |_| {
            Some(ExeObservation {
                path: "/bin/recycled".to_string(),
                id: None,
            })
        },
        |_| panic!("a changed generation never consults the exit proof"),
        || std::mem::replace(&mut first, false),
    );
    assert_eq!(raced.exe, None);
    assert_eq!(raced.exe_unknown_reason, Some(TARGET_CALLER_EXITED));
}

#[test]
fn resolve_pid_caller_names_live_self() {
    // The real reader over a pid that is certainly alive and
    // readable: this test process names its own exe.
    let caller = resolve_pid_caller(std::process::id(), None);
    let exe = caller.exe.as_deref().unwrap_or_default();
    assert!(!exe.is_empty(), "{caller:?}");
    assert_eq!(caller.exe_unknown_reason, None);
}

#[test]
fn resolve_pid_caller_with_pin_names_live_self() {
    // The pin-bound reader over a live pin names the same exe: the
    // bracket passes through when the generation is unchanged.
    let pin = crate::process::PidPin::open(std::process::id()).expect("pinning the test process");
    let caller = resolve_pid_caller(std::process::id(), Some(&pin));
    let exe = caller.exe.as_deref().unwrap_or_default();
    assert!(!exe.is_empty(), "{caller:?}");
    assert_eq!(caller.exe_unknown_reason, None);
}

#[test]
fn resolve_pid_caller_names_unreaped_zombie_exited() {
    // A zombie answers `kill(pid, 0)` but its exe link is gone: the
    // exit must be named, never misreported as hidepid/unreadable —
    // both unpinned (the stat verdict) and through the real pin held
    // across the kill (the pidfd poll verdict where pidfd applies).
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .expect("spawning the zombie fixture");
    let pid = child.id();
    let pin = crate::process::PidPin::open(pid).expect("pinning the live child");
    child.kill().expect("killing the zombie fixture");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !crate::process::process_is_zombie(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        crate::process::process_is_zombie(pid),
        "the killed child is unreaped"
    );
    let caller = resolve_pid_caller(pid, None);
    let pinned = resolve_pid_caller(pid, Some(&pin));
    child.wait().expect("reaping the zombie fixture");
    assert_eq!(caller.exe, None, "{caller:?}");
    assert_eq!(
        caller.exe_unknown_reason,
        Some(TARGET_CALLER_EXITED),
        "{caller:?}"
    );
    assert_eq!(pinned.exe, None, "{pinned:?}");
    assert_eq!(
        pinned.exe_unknown_reason,
        Some(TARGET_CALLER_EXITED),
        "{pinned:?}"
    );
}

#[test]
fn resolve_pid_caller_with_carries_the_exe_file_identity() {
    // The injected observation rides the named outcome: a known exe
    // carries its file identity for the exec reconcile.
    let caller = resolve_pid_caller_with(
        7,
        |_| {
            Some(ExeObservation {
                path: "/bin/app".to_string(),
                id: Some((9, 9)),
            })
        },
        |_| panic!("a readable observation never consults the exit proof"),
        || true,
    );
    assert_eq!(caller.exe.as_deref(), Some("/bin/app"));
    assert_eq!(caller.exe_id, Some((9, 9)));
    assert_eq!(caller.exe_unknown_reason, None);
    assert_eq!(caller.exec_to_exe, None);
}

#[test]
fn resolve_pid_caller_stats_the_live_exe_identity() {
    // The real reader stats the same exe object it names: this test
    // process carries its own (dev, ino).
    use std::os::unix::fs::MetadataExt as _;
    let pid = std::process::id();
    let caller = resolve_pid_caller(pid, None);
    let exe = caller.exe.as_deref().unwrap_or_default();
    assert!(!exe.is_empty(), "{caller:?}");
    let meta = std::fs::metadata(format!("/proc/{pid}/exe")).expect("statting the test exe");
    assert_eq!(caller.exe_id, Some((meta.dev(), meta.ino())), "{caller:?}");
}

#[test]
fn resolve_pid_caller_keeps_the_exe_identity_across_a_rename() {
    // The rename-proof scenario at the production seam: one live
    // child, no exec. Rename-only and unlink-only change the exe link
    // text but keep the executable file identity, so neither may
    // claim an exec.
    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("linger.c");
    let original = dir.path().join("rename-A");
    std::fs::write(
        &source,
        "#include <unistd.h>\nint main(void) { for (;;) pause(); return 0; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O0", "-o"])
            .arg(&original)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    let mut child = KillOnDrop(
        std::process::Command::new(&original)
            .die_with_parent()
            .spawn()
            .expect("spawning the rename fixture"),
    );
    let pid = child.0.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"));
        if exe.is_ok_and(|link| link.to_string_lossy().ends_with("rename-A")) {
            break;
        }
        assert!(Instant::now() < deadline, "the rename fixture never exec'd");
        std::thread::sleep(Duration::from_millis(5));
    }
    let attach = resolve_pid_caller(pid, None);
    assert!(
        attach
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("rename-A"),
        "{attach:?}"
    );
    let attach_id = attach
        .exe_id
        .expect("a readable exe carries its file identity");
    // Rename-only: new link text, same identity, no exec.
    let renamed = dir.path().join("rename-B");
    std::fs::rename(&original, &renamed).unwrap();
    let end = resolve_pid_caller(pid, None);
    assert!(
        end.exe.as_deref().unwrap_or_default().ends_with("rename-B"),
        "{end:?}"
    );
    assert_eq!(end.exe_id, Some(attach_id), "{end:?}");
    let reconciled = render::reconcile_caller_exec(&attach, end);
    assert_eq!(
        reconciled.exe.as_deref(),
        Some(attach.exe.as_deref().unwrap())
    );
    assert_eq!(reconciled.exec_to_exe, None, "{reconciled:?}");
    // Unlink-only: " (deleted)" text, same identity, no exec.
    std::fs::remove_file(&renamed).unwrap();
    let unlinked = resolve_pid_caller(pid, None);
    assert!(
        unlinked
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("rename-B (deleted)"),
        "{unlinked:?}"
    );
    assert_eq!(unlinked.exe_id, Some(attach_id), "{unlinked:?}");
    let reconciled = render::reconcile_caller_exec(&attach, unlinked);
    assert_eq!(reconciled.exec_to_exe, None, "{reconciled:?}");
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the fixture is still the same live child"
    );
}

/// A gated-exec fixture child, killed and reaped on drop so it never
/// outlives its test even when an assertion fires before the gate
/// opens.
struct GatedFixtureChild(std::process::Child);
impl Drop for GatedFixtureChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Wait until `/proc/<pid>/exe` ends with `needle`, or fail with
/// `what`: the deterministic gate for exec-between-read twins.
fn wait_for_exe_suffix(pid: u32, needle: &str, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let link = std::fs::read_link(format!("/proc/{pid}/exe"));
        if link.is_ok_and(|link| link.to_string_lossy().ends_with(needle)) {
            return;
        }
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Compile a C fixture with `gcc -O0`, like the rename twin.
fn compile_gated_fixture(dir: &std::path::Path, name: &str, source: &str) -> std::path::PathBuf {
    let origin = dir.join(format!("{name}.c"));
    let binary = dir.join(name);
    std::fs::write(&origin, source).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O0", "-o"])
            .arg(&binary)
            .arg(&origin)
            .status()
            .unwrap()
            .success(),
        "compiling the {name} fixture"
    );
    binary
}

/// The gated-exec fixture: wait for the gate file, then exec the
/// target image. `argv[1]` is the gate path, `argv[2]` the target.
const GATED_EXEC_SOURCE: &str = r#"#include <unistd.h>
#include <sys/stat.h>
int main(int argc, char **argv) {
    struct stat st;
    if (argc != 3) return 2;
    for (;;) {
        if (stat(argv[1], &st) == 0) break;
        usleep(5000);
    }
    char *const args[] = {argv[2], NULL};
    execv(argv[2], args);
    return 127;
}
"#;

/// The linger fixture, unchanged from the rename twin.
const GATED_LINGER_SOURCE: &str =
    "#include <unistd.h>\nint main(void) { for (;;) pause(); return 0; }\n";

/// Test mirror of the production exit proof in [`resolve_pid_caller`],
/// so gated twins exercise the real proof through the injected seam.
fn twin_proven_exited(pid: u32) -> bool {
    crate::process::process_proven_exited(pid) || crate::process::generation_dead(pid)
}

#[test]
fn resolve_pid_caller_withholds_a_renamed_path_when_an_exec_lands_between_its_reads() {
    // Terminal-acquisition twin: attach coherently reads program A;
    // the still-running A is renamed; the end-of-capture acquisition
    // opens the renamed executable, then the child execs program B
    // before the path and identity are derived through the held
    // descriptor. The coherent pre-exec pair (renamed old path + old
    // identity) must never publish the renamed path as an exec
    // destination: the rename was never an exec, and the observation
    // predates the exec to B.
    let dir = tempfile::tempdir().unwrap();
    let race_a = compile_gated_fixture(dir.path(), "race-A", GATED_EXEC_SOURCE);
    let race_b = compile_gated_fixture(dir.path(), "race-B", GATED_LINGER_SOURCE);
    let gate = dir.path().join("go");
    let mut child = GatedFixtureChild(
        std::process::Command::new(&race_a)
            .arg(&gate)
            .arg(&race_b)
            .die_with_parent()
            .spawn()
            .expect("spawning the gated-exec fixture"),
    );
    let pid = child.0.id();
    wait_for_exe_suffix(pid, "race-A", "the gated fixture never exec'd race-A");
    let pin = crate::process::PidPin::open(pid).expect("pinning the live child");
    let attach = resolve_pid_caller_with(pid, read_exe_observation, twin_proven_exited, || {
        pin.still_the_same()
    });
    assert!(
        attach
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("race-A"),
        "{attach:?}"
    );
    let attach_id = attach
        .exe_id
        .expect("a readable attach exe carries its file identity");
    let renamed = dir.path().join("race-A-renamed");
    std::fs::rename(&race_a, &renamed).unwrap();
    let end = resolve_pid_caller_with(
        pid,
        |path| {
            read_exe_observation_with(path, || {
                std::fs::write(&gate, b"go").unwrap();
                wait_for_exe_suffix(pid, "race-B", "the gated child never exec'd race-B");
            })
        },
        twin_proven_exited,
        || pin.still_the_same(),
    );
    assert!(
        end.exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("race-A-renamed"),
        "{end:?}"
    );
    assert_eq!(
        end.exe_id,
        Some(attach_id),
        "the held descriptor pins the pre-exec object: {end:?}"
    );
    assert!(
        pin.still_the_same(),
        "the lifetime bracket held across the exec"
    );
    let reconciled = render::reconcile_caller_exec(&attach, end);
    assert!(
        reconciled
            .exe
            .as_deref()
            .is_some_and(|exe| exe.ends_with("race-A")),
        "the attach-time name stays: {reconciled:?}"
    );
    assert!(
        reconciled
            .exec_to_exe
            .as_deref()
            .is_none_or(|to| !to.ends_with("race-A-renamed")),
        "the renamed old image was published as an exec destination: {reconciled:?}"
    );
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the fixture is still the same live child"
    );
}

#[test]
fn resolve_pid_caller_withholds_a_mixed_attach_when_an_exec_lands_between_its_reads() {
    // Attach-acquisition twin: the attach acquisition opens program A,
    // then the child execs program B before the path and identity are
    // derived through the held descriptor. The coherent pre-exec
    // attach (old path + old identity) proves the real A->B exec and
    // names the true destination B.
    let dir = tempfile::tempdir().unwrap();
    let race_a = compile_gated_fixture(dir.path(), "race-A", GATED_EXEC_SOURCE);
    let race_b = compile_gated_fixture(dir.path(), "race-B", GATED_LINGER_SOURCE);
    let gate = dir.path().join("go");
    let mut child = GatedFixtureChild(
        std::process::Command::new(&race_a)
            .arg(&gate)
            .arg(&race_b)
            .die_with_parent()
            .spawn()
            .expect("spawning the gated-exec fixture"),
    );
    let pid = child.0.id();
    wait_for_exe_suffix(pid, "race-A", "the gated fixture never exec'd race-A");
    let pin = crate::process::PidPin::open(pid).expect("pinning the live child");
    let attach = resolve_pid_caller_with(
        pid,
        |path| {
            read_exe_observation_with(path, || {
                std::fs::write(&gate, b"go").unwrap();
                wait_for_exe_suffix(pid, "race-B", "the gated child never exec'd race-B");
            })
        },
        twin_proven_exited,
        || pin.still_the_same(),
    );
    let meta_a = std::fs::metadata(&race_a).expect("statting race-A");
    let meta_b = std::fs::metadata(&race_b).expect("statting race-B");
    assert!(
        attach
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("race-A"),
        "{attach:?}"
    );
    assert_eq!(
        attach.exe_id,
        Some((meta_a.dev(), meta_a.ino())),
        "the held descriptor pins the pre-exec object: {attach:?}"
    );
    let end = resolve_pid_caller_with(pid, read_exe_observation, twin_proven_exited, || {
        pin.still_the_same()
    });
    assert!(
        end.exe.as_deref().unwrap_or_default().ends_with("race-B"),
        "{end:?}"
    );
    assert_eq!(end.exe_id, Some((meta_b.dev(), meta_b.ino())), "{end:?}");
    assert!(
        pin.still_the_same(),
        "the lifetime bracket held across the exec"
    );
    let reconciled = render::reconcile_caller_exec(&attach, end);
    assert!(
        reconciled
            .exec_to_exe
            .as_deref()
            .is_some_and(|to| to.ends_with("race-B")),
        "the real exec to race-B was suppressed by a mixed attach observation: {reconciled:?}"
    );
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the fixture is still the same live child"
    );
}

#[test]
fn resolve_pid_caller_proves_a_real_exec_without_a_mid_read_exec() {
    // Stable real-exec control for the gated twins: the exec lands
    // strictly between the two acquisitions, so both observations are
    // coherent and the reconcile names the true destination. This
    // passes before and after the coherent-acquisition fix.
    let dir = tempfile::tempdir().unwrap();
    let race_a = compile_gated_fixture(dir.path(), "race-A", GATED_EXEC_SOURCE);
    let race_b = compile_gated_fixture(dir.path(), "race-B", GATED_LINGER_SOURCE);
    let gate = dir.path().join("go");
    let mut child = GatedFixtureChild(
        std::process::Command::new(&race_a)
            .arg(&gate)
            .arg(&race_b)
            .die_with_parent()
            .spawn()
            .expect("spawning the gated-exec fixture"),
    );
    let pid = child.0.id();
    wait_for_exe_suffix(pid, "race-A", "the gated fixture never exec'd race-A");
    let pin = crate::process::PidPin::open(pid).expect("pinning the live child");
    let attach = resolve_pid_caller(pid, Some(&pin));
    assert!(
        attach
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("race-A"),
        "{attach:?}"
    );
    std::fs::write(&gate, b"go").unwrap();
    wait_for_exe_suffix(pid, "race-B", "the gated child never exec'd race-B");
    let end = resolve_pid_caller(pid, Some(&pin));
    assert!(
        end.exe.as_deref().unwrap_or_default().ends_with("race-B"),
        "{end:?}"
    );
    let reconciled = render::reconcile_caller_exec(&attach, end);
    assert!(
        reconciled
            .exec_to_exe
            .as_deref()
            .is_some_and(|to| to.ends_with("race-B")),
        "a clean A->B exec names its destination: {reconciled:?}"
    );
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the fixture is still the same live child"
    );
}

#[test]
fn reconcile_end_caller_exec_withholds_the_transition_without_a_pin() {
    // N1: a recycled pid with no retained pin must not produce
    // `exec_to_exe` — the end read is unbracketed, so a different
    // device and inode proves no exec. The attach-time identity
    // stays: it still names the program that made the calls.
    let attach = render::CaptureCaller {
        exe: Some("/usr/bin/first".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = render::CaptureCaller {
        exe: Some("/usr/bin/unrelated".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 12)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_end_caller_exec(&attach, end, false);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/first"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None, "{reconciled:?}");
}

#[test]
fn reconcile_end_caller_exec_keeps_the_transition_with_a_pin() {
    // Healthy twin: the same two reads bracketed by a retained pin
    // still disclose the exec.
    let attach = render::CaptureCaller {
        exe: Some("/usr/bin/first".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = render::CaptureCaller {
        exe: Some("/usr/bin/second".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 12)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_end_caller_exec(&attach, end, true);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/first"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(
        reconciled.exec_to_exe.as_deref(),
        Some("/usr/bin/second"),
        "{reconciled:?}"
    );
}

/// O11: the never-stop fallback when the named pid's view will not
/// open must not promise a report — a later failure can still abort
/// before anything is reported. It names the cause and the degraded
/// mode instead.
#[test]
fn named_view_fallback_line_promises_no_report() {
    let line = named_view_open_fallback_line(1, "permission denied");
    assert!(line.contains("--pid 1"), "{line}");
    assert!(line.contains("permission denied"), "{line}");
    assert!(!line.contains("reporting"), "no promised report: {line}");
}

/// CLI text: with nothing attached yet, the readiness line says
/// what the capture waits for instead of reading as a failure.
#[test]
fn capture_ready_line_waits_for_the_provider_when_nothing_attached() {
    assert_eq!(
        capture_ready_line(0, true),
        "p11scope: capturing: waiting for the command to load a provider; stop with Ctrl-C"
    );
    assert_eq!(
        capture_ready_line(0, false),
        "p11scope: capturing: waiting for a provider to load; stop with Ctrl-C"
    );
}

/// CLI text: the Selected line lands before the `-v` hint in a
/// concise frame, and at the end of a frame without one.
#[test]
fn selected_line_inserts_before_hint_or_at_end() {
    let hint = crate::cli::VERBOSE_HINT;
    let concise = format!("totals\ncoverage: complete\n{hint}\n");
    assert_eq!(
        insert_before_hint(
            &concise,
            "Selected C_Sign: 2 calls, 0 errors (detail window closed cleanly)"
        ),
        format!(
            "totals\ncoverage: complete\nSelected C_Sign: 2 calls, 0 errors (detail window \
                 closed cleanly)\n{hint}\n"
        ),
        "concise frames keep the hint last"
    );
    let quiet = "totals\ncoverage: complete\n";
    assert_eq!(
        insert_before_hint(
            quiet,
            "Selected C_Sign: 2 calls, 0 errors (detail window closed cleanly)"
        ),
        "totals\ncoverage: complete\nSelected C_Sign: 2 calls, 0 errors (detail window closed \
             cleanly)\n",
        "frames without a hint append the line"
    );
}

#[test]
fn loader_readiness_line_exposes_only_the_active_hook_count() {
    for (count, expected) in [
        (0, "p11scope: loader readiness: 0 active hook(s)"),
        (1, "p11scope: loader readiness: 1 active hook(s)"),
        (2, "p11scope: loader readiness: 2 active hook(s)"),
        (256, "p11scope: loader readiness: 256 active hook(s)"),
    ] {
        assert_eq!(loader_readiness_line(count), expected);
    }
}

/// Startup T1: the recount marker names its milliseconds, or `n/a`
/// when the clock read failed.
#[test]
fn startup_hook_recount_line_names_ms_or_na() {
    assert_eq!(
        startup_hook_recount_line(Some(123)),
        "p11scope: timing: startup hook_recount=123ms"
    );
    assert_eq!(
        startup_hook_recount_line(None),
        "p11scope: timing: startup hook_recount=n/a"
    );
}

/// Startup T1: both capture loops bracket the loader-hook recount
/// with its marker. The loops need a live session, so the bracketing
/// is pinned statically.
#[test]
fn both_capture_loops_bracket_the_hook_recount_with_a_marker() {
    for item in ["fn capture_profile", "fn capture_trace"] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", item);
        let call = "engine.active_loader_hook_count(session)";
        assert_eq!(
            body.matches(call).count(),
            1,
            "the profile and trace loops each recount once"
        );
        let at = body.find(call).expect("recount call");
        let marker = "startup_hook_recount_line(";
        body[at + call.len()..]
            .find(marker)
            .expect("recount marker after the call");
    }
    absent_elsewhere(
        "engine.active_loader_hook_count(session)",
        &["fn capture_profile", "fn capture_trace"],
        "the profile and trace loops each recount once",
    );
    let _ =
        crate::test_support::split_sources::item_body("src/run.rs", "fn startup_hook_recount_line");
    absent_elsewhere(
        "startup_hook_recount_line(",
        &["fn capture_profile", "fn capture_trace"],
        "each recount carries its marker",
    );
}

/// Startup T2: the recount gate returns the count only when
/// diagnostics are on; the off path never runs the recount.
#[test]
fn loader_readiness_hooks_gates_the_recount_on_diagnostics() {
    assert_eq!(
        loader_readiness_hooks(false, || panic!("the off path must not recount")),
        None
    );
    assert_eq!(loader_readiness_hooks(true, || 7), Some(7));
}

/// A0 (R5): the seal-tree measurement runs only when diagnostics
/// are on; the default path never walks the sealed tree.
#[test]
fn seal_value_bytes_gated_on_capture_diagnostics() {
    assert_eq!(
        seal_value_bytes_if_diagnostics(false, || panic!(
            "the default path must not walk the sealed tree"
        )),
        None
    );
    assert_eq!(seal_value_bytes_if_diagnostics(true, || 7), Some(7));
}

/// The sealed size is assigned before the publication error
/// propagates, in both lanes: a rescue always returns the `-o`
/// error, so assigning after the `?` would lose R5 exactly when
/// the rescue ran. Ledger-style per-lane slice.
#[test]
fn sealed_size_is_assigned_before_publication_errors() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let mut rest = profile;
    for lane in ["profile", "metrics"] {
        let after_publish = rest
            .split_once("publish_streamed_report_with_drop_accounting(")
            .unwrap_or_else(|| panic!("{lane} publish call"))
            .1;
        let (before_propagate, after_propagate) = after_publish
            .split_once(".map_err(|error| terminal_publication_error")
            .unwrap_or_else(|| panic!("{lane} publication error propagation"));
        assert!(
            before_propagate.contains("*seal_value_bytes ="),
            "capture_profile must assign the sealed size before propagating the {lane} publication error, so a rescue still reports R5"
        );
        rest = after_propagate;
    }
}

/// A write error on the last buffered chunk names the same step
/// as a write error elsewhere: the inner `BufWriter` flush
/// reports as a write, while the outer file flush keeps the
/// flushing wording.
#[test]
fn seal_writer_names_the_inner_flush_as_a_write() {
    let writer =
        crate::test_support::split_sources::item_body("src/run.rs", "fn write_json_report");
    assert!(
        writer.contains("writer.flush().context(\"writing profile output\")"),
        "the inner flush must report as a write"
    );
    assert!(
        writer.contains("file.flush().context(\"flushing profile output\")"),
        "the outer file flush keeps the flushing wording"
    );
}

/// Startup T2: both capture loops emit the ready line before the
/// gated loader-readiness line. The loops need a live session, so
/// the order is pinned statically.
#[test]
fn both_capture_loops_emit_readiness_after_the_ready_line() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (name, body) in [("profile", profile), ("trace", trace)] {
        let mut pos = 0;
        for marker in [
            "capture_ready_line(",
            "loader_readiness_hooks(",
            "loader_readiness_line(",
            "startup_hook_recount_line(",
        ] {
            let at = body[pos..]
                .find(marker)
                .unwrap_or_else(|| panic!("{name} loop lacks {marker}"));
            pos += at + marker.len();
        }
    }
}

/// Per-scope initial-arming order: a `--pid` capture and an owned
/// `run` complete the deferred initial arming (and, in profile, the
/// endpoint selection) before the `capturing:` line, so they have
/// no post-ready window; wide `--system`/`--cgroup` captures keep
/// the completion after the ready line.
/// Both loops re-sync their plan consumers after the completion —
/// its cleanup pass can change the plan silently (no plan-changed
/// tick fires for it), so the semantic state, the tracer, the trace
/// header and the endpoint selection all resolve against the
/// post-completion plan, exactly as when the start armed inline.
/// The completion's stop check honours the `--duration` deadline
/// beside Ctrl-C, so a short duration is not spent inside arming
/// and then overrun. The loops need a live session, so the order
/// is pinned statically; the acceptance transcripts prove it runs.
#[test]
fn capture_loops_arm_before_ready_for_pid_and_owned_run_and_after_for_wide_scopes() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for body in [profile, trace] {
        assert_eq!(
            body.matches("complete_initial_arming(").count(),
            1,
            "the profile and trace loops each complete once"
        );
    }
    absent_elsewhere(
        "complete_initial_arming(",
        &["fn capture_profile", "fn capture_trace"],
        "the profile and trace loops each complete once",
    );
    // Each chain ends at the hook recount: the only other syncs
    // sit in the terminal paths past it, so a missing re-sync fails
    // the chain instead of matching a later one.
    for (name, body, syncs) in [
        ("profile", profile, &["state.sync_plan("][..]),
        (
            "trace",
            trace,
            &["state.sync_plan(", "tracer.sync_plan("][..],
        ),
    ] {
        let mut markers = vec![
            if name == "profile" {
                // The owned `run` child is a direct-child capture:
                // its K0 window opens before `capturing:` too, so
                // a child gated on the line cannot call into the
                // selection-time read.
                "let arm_before_ready = matches!(scope, Scope::Pid(_)) || owned.is_some();"
            } else {
                "let arm_before_ready = matches!(scope, Scope::Pid(_));"
            },
            "if !arm_before_ready {",
            "capture_ready_line(",
            "complete_initial_arming(",
        ];
        markers.extend_from_slice(syncs);
        if name == "profile" {
            // The selection sits between the completion and the
            // pre-ready emission: its detail window is open before
            // `capturing:` on the pid and owned-run paths. The
            // stage only resolves the endpoint; the production
            // open is the broad read that actually opens it.
            markers.push("run_metrics_selection_stage(");
            markers.push("open_k0_production(");
        }
        markers.extend_from_slice(&[
            "if arm_before_ready {",
            "capture_ready_line(",
            "loader_readiness_hooks(",
        ]);
        let mut pos = 0;
        for marker in markers {
            let at = body[pos..]
                .find(marker)
                .unwrap_or_else(|| panic!("{name} loop lacks {marker}"));
            pos += at + marker.len();
        }
        let complete = body.find("complete_initial_arming(").unwrap();
        let call_end = body[complete..]
            .find(")?;")
            .expect("the completion call ends");
        let call = &body[complete..complete + call_end];
        assert!(
            call.contains("interrupted.interrupted()"),
            "{name} completion honours Ctrl-C between views"
        );
        assert!(
            call.contains("duration.is_some_and(|limit| clock.elapsed() >= limit)"),
            "{name} completion honours the duration deadline between views"
        );
    }
    let pid_ready = trace
        .find("if arm_before_ready {")
        .expect("trace emits the pid-scope ready line");
    let header = trace
        .find("trace::header(")
        .expect("trace assembles its header");
    assert!(
        pid_ready < header,
        "the trace header reads the post-completion plan, after the ready line"
    );
}

/// Kernel-found work must not promote early frames: under desktop
/// churn every frame batch queues more unowned pids, so promotion
/// re-runs the full frame pass at the minimum interval instead of
/// the drain cadence and starves newcomer admission itself. The
/// ordinary frame cadence plus between-frame backlog passes service
/// newcomers; neither capture loop may move its frame clock for a
/// discovery hint.
#[test]
fn capture_loops_never_promote_frames_for_kernel_found_work() {
    crate::test_support::split_sources::assert_absent_in_run(
        "take_fast_discovery_frame(",
        "no capture loop consumes a fast-frame promotion hint",
    );
    crate::test_support::split_sources::assert_absent_in_run(
        "request_fast_discovery_frame(",
        "no capture loop moves its frame clock for kernel-found work",
    );
}

#[test]
fn target_exit_marker_says_the_target_exited() {
    assert_eq!(
        target_exit_marker(),
        "p11scope: capture ended: target exited"
    );
}

#[test]
fn target_exit_cleanup_pending_line_shows_only_on_trip() {
    assert_eq!(
        target_exit_cleanup_pending_line(true).as_deref(),
        Some(
            "p11scope: the target exited but its cleanup was still pending with no progress for 6 s; \
                 the capture ends with the calls collected so far"
        )
    );
    assert_eq!(target_exit_cleanup_pending_line(false), None);
}

/// CLI text: an owned run never clears the screen — the child's own
/// output shares the terminal — so no per-frame redraws happen and
/// the final frame prints once, as plain text without escapes.
#[test]
fn owned_run_display_never_clears_and_prints_final_once() {
    let frame = "p11scope - PID scope - up 00:00:01 - mode profile - /bin/false\n";
    let owned = LiveDisplay::for_capture(true);
    assert_eq!(owned.frame_bytes(frame, false), None);
    assert_eq!(owned.frame_bytes(frame, true).as_deref(), Some(frame));
    assert!(
        !owned
            .frame_bytes(frame, true)
            .expect("final frame")
            .contains('\x1b'),
        "owned final frame must carry no escape"
    );
}

/// CLI text: `run` names a nonzero child status on stderr, so a
/// nonzero observer exit is never silent about whose status it is.
/// A clean exit and a handed-back child stay silent.
#[test]
fn nonzero_child_status_renders_its_exit_line() {
    assert_eq!(
        child_exit_status_line(Some(1)).as_deref(),
        Some("command exited with status 1")
    );
    assert_eq!(
        child_exit_status_line(Some(127)).as_deref(),
        Some("command exited with status 127")
    );
    assert_eq!(child_exit_status_line(Some(0)), None);
    assert_eq!(child_exit_status_line(None), None);
}

/// The sink watches the same observation the loop polls: the first
/// observed stop signal raises the shared cancel flag (F4 wiring).
#[test]
fn observed_stop_signal_raises_the_shared_cancel_flag() {
    let interrupted = SignalState::new();
    let cancel = interrupted.cancel_flag();
    assert!(!cancel.load(Ordering::SeqCst));
    interrupted.observe(libc::SIGINT);
    assert!(cancel.load(Ordering::SeqCst));
    assert!(interrupted.interrupted());
}

/// End to end through the profile single-quantum step: two quanta of
/// scripted backlog drain in one readiness tick with re-polls counted.
#[test]
fn live_profile_ready_loop_drains_two_quanta_of_backlog() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan);
    let mut tracker = process::Tracker::new();
    let events = (0..2 * LIVE_POLL_QUANTUM).map(|_| call_event());
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));

    let outcome = poll_ready(false, &budget, LIVE_POLL_QUANTUM, &mut || false, || {
        drain_profile_events(
            &mut drain,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            Some(LIVE_POLL_QUANTUM),
        )
    })
    .unwrap();

    assert_eq!(drain.source().remaining(), 0);
    assert_eq!(outcome.repolls, 2);
    assert!(!outcome.may_remain);
    assert!(!outcome.budget_exhausted);
}

/// The line limit still ends live draining: reaching it reports no
/// live backlog, so the readiness loop does not re-poll past it.
#[test]
fn live_trace_ready_loop_stops_at_the_line_limit() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let mut remaining = Some(2);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = (0..LIVE_POLL_QUANTUM + 3).map(|_| call_event());
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));

    let outcome = poll_ready(false, &budget, LIVE_POLL_QUANTUM, &mut || false, || {
        drain_trace_events_from_with_identities(
            &mut drain,
            (
                &mut remaining,
                &mut state,
                &mut tracker,
                &Scope::Pid(std::process::id()),
                &mut tracer,
            ),
            None,
            #[cfg(feature = "h6-reexec-diagnostic")]
            None,
            (&mut stdout, &mut stdout_open, &mut out_file),
            Some(LIVE_POLL_QUANTUM),
        )
    })
    .unwrap();

    assert_eq!(remaining, Some(0));
    assert_eq!(outcome.repolls, 0);
    assert!(!outcome.may_remain);
}

/// After detach the drain is finite and reads the ring whole: past the
/// limit nothing more is printed, but every record still reaches semantics.
#[test]
fn the_terminal_trace_drain_reads_the_ring_whole_past_the_limit() {
    use crate::events::{EventDrain, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let mut remaining = Some(0);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = (0..crate::events::LIVE_POLL_QUANTUM + 5).map(|_| call_event());
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);

    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut stdout, &mut stdout_open, &mut out_file),
        None,
    )
    .unwrap();

    assert!(stdout.is_empty());
    assert_eq!(remaining, Some(0));
    assert_eq!(drain.source().remaining(), 0);
}

#[test]
fn terminal_trace_count_evidence_counts_before_limit_and_excludes_process_creation() {
    use crate::events::{EventDrain, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let reports = [metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec!["C_Initialize".to_string()],
        aliased: false,
        semantic_authorized: true,
        module: None,
        module_ambiguous: false,
        module_unresolved: false,
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls: 5,
        errors: 0,
        in_flight: 2,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: std::collections::BTreeMap::new(),
    }];
    let mut remaining = Some(1);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = [
        call_event(),
        p11scope_ebpf_common::Event {
            event_type: p11scope_ebpf_common::event_type::FORK,
            ..Default::default()
        },
        p11scope_ebpf_common::Event {
            event_type: p11scope_ebpf_common::event_type::FORK_INTO_CGROUP,
            ..Default::default()
        },
        call_event(),
        call_event(),
    ];
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);

    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Cgroup {
                id: 0,
                path: PathBuf::from("/"),
                dir: Arc::new(File::open("/").unwrap()),
            },
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut stdout, &mut stdout_open, &mut out_file),
        None,
    )
    .unwrap();

    assert_eq!(tracer.raw_calls(), 3);
    let value: serde_json::Value = serde_json::from_str(
        terminal_trace_count_line(&reports, &tracer)
            .strip_prefix("COUNT_EVIDENCE ")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "stats_entered": 7,
            "stats_returned": 5,
            "raw_calls": 3,
        })
    );
    assert_eq!(remaining, Some(0));
    assert!(stdout.iter().filter(|byte| **byte == b'\n').count() <= 1);
}

#[test]
fn task_8d_terminal_trace_emission_orders_exact_count_before_evidence() {
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let reports = [metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec!["C_Initialize".to_string()],
        aliased: false,
        semantic_authorized: true,
        module: None,
        module_ambiguous: false,
        module_unresolved: false,
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls: 5,
        errors: 0,
        in_flight: 2,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: std::collections::BTreeMap::new(),
    }];
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file = Some(Vec::new());
    let mut remaining = None;
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::events([call_event()], usize::MAX),
        1,
    );
    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut Vec::new(), &mut true, &mut None::<Vec<u8>>),
        None,
    )
    .unwrap();

    emit_trace_terminal(
        &reports,
        &tracer,
        "EVIDENCE {}",
        &mut stdout,
        &mut stdout_open,
        &mut out_file,
    )
    .unwrap();

    assert_eq!(out_file.as_ref().unwrap(), &stdout);
    let lines = String::from_utf8(stdout).unwrap();
    let lines = lines.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1], "EVIDENCE {}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            lines[0].strip_prefix("COUNT_EVIDENCE ").unwrap()
        )
        .unwrap(),
        serde_json::json!({
            "stats_entered": 7,
            "stats_returned": 5,
            "raw_calls": 1,
        })
    );
}

fn pipe_pair() -> (File, File) {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: `pipe` succeeded, so both ends are open and owned here.
    unsafe {
        (
            std::os::fd::FromRawFd::from_raw_fd(fds[0]),
            std::os::fd::FromRawFd::from_raw_fd(fds[1]),
        )
    }
}

/// A slow sink with a bounded appetite: 1KB reads at ~20KB/s up to
/// 4KB total, then parked until `done`, then a fast drain to EOF.
/// The cap bounds what any test-thread stall can drain (the pipe
/// stays lossy); the `parked` flag bounds what any reader-thread
/// stall can drain during the terminal phase. Returns every byte the
/// pipe delivered, so file/stdout subtraction is valid.
fn spawn_slow_sink_reader(
    mut reader: File,
    parked: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
) -> std::thread::JoinHandle<u64> {
    use std::io::Read as _;
    std::thread::spawn(move || {
        let mut delivered = 0u64;
        let mut taken = 0u64;
        let mut chunk = vec![0u8; 1024];
        loop {
            if done.load(Ordering::SeqCst) {
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) => return delivered,
                        Ok(n) => delivered += n as u64,
                        Err(error) => panic!("slow-sink reader failed: {error}"),
                    }
                }
            }
            if parked.load(Ordering::SeqCst) || taken >= 4096 {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            match reader.read(&mut chunk) {
                Ok(0) => return delivered,
                Ok(n) => {
                    delivered += n as u64;
                    taken += n as u64;
                }
                Err(error) => panic!("slow-sink reader failed: {error}"),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    })
}

fn emit_pre_terminal_lines(
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<Vec<u8>>,
    lines: usize,
    line_len: usize,
) {
    for _ in 0..lines {
        emit_trace_line(&"A".repeat(line_len), stdout, stdout_open, out_file).unwrap();
    }
}

fn terminal_evidence_for(scheduling: render::SchedulingEvidence) -> render::Evidence {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut evidence = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        scheduling,
        None,
        None,
        None,
        0,
    );
    evidence.mark_terminal_drain_unproven();
    evidence
}

fn parse_terminal_records(file: &[u8]) -> serde_json::Value {
    let text = String::from_utf8(file.to_vec()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let count_pos = lines
        .iter()
        .position(|line| line.starts_with("COUNT_EVIDENCE "));
    let evidence_pos = lines.iter().position(|line| line.starts_with("EVIDENCE "));
    let (Some(count_pos), Some(evidence_pos)) = (count_pos, evidence_pos) else {
        panic!("terminal records missing from {} lines", lines.len());
    };
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("EVIDENCE "))
            .count(),
        1,
        "expected exactly one EVIDENCE record"
    );
    assert_eq!(
        count_pos + 1,
        evidence_pos,
        "COUNT must immediately precede EVIDENCE"
    );
    serde_json::from_str(lines[evidence_pos].strip_prefix("EVIDENCE ").unwrap()).unwrap()
}

/// Runs the accounted terminal emission over a regular-file stdout
/// (no drops) and returns the stdout text with the `-o` file bytes.
/// `stdout_is_file` selects the `-o -` shape (stdout is the sink).
fn terminal_stdout_and_file(
    verbosity: crate::cli::TextVerbosity,
    with_file: bool,
    stdout_is_file: bool,
) -> (String, Option<Vec<u8>>) {
    let file = tempfile::tempfile().unwrap();
    let mut probe = file.try_clone().unwrap();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(file)).unwrap();
    let mut stdout_open = true;
    let mut out_file = with_file.then(Vec::new);
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut out_file,
        stdout_is_file,
        verbosity,
    )
    .unwrap();
    drop(sink);
    use std::io::{Read as _, Seek as _};
    probe.seek(std::io::SeekFrom::Start(0)).unwrap();
    let mut stdout = Vec::new();
    probe.read_to_end(&mut stdout).unwrap();
    (String::from_utf8(stdout).unwrap(), out_file)
}

/// What `terminal_file_with_seam` observes: the emission
/// result, the seam-logged handed bytes, the on-disk `-o` bytes
/// read before the sink drops, the recovery files, and the COUNT
/// line the handed stream must start with.
struct TerminalFileOutcome {
    result: anyhow::Result<()>,
    handed: Vec<u8>,
    on_disk: Vec<u8>,
    recovery: Vec<Vec<u8>>,
    count_line: String,
}

/// Runs the accounted terminal emission over a real trace `-o`
/// sink (production `buffered_sink` shape) with the seam armed.
/// Mirrors `terminal_stdout_and_file` with a failing-capable
/// file.
fn terminal_file_with_seam(fault: crate::output::fault_seam::TraceFault) -> TerminalFileOutcome {
    let stdout_file = tempfile::tempfile().unwrap();
    let mut sink =
        crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(stdout_file)).unwrap();
    let mut stdout_open = true;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&out_path)
        .unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut out_file = Some(TraceFileWriter::new_for_tests(
        buffered_sink(file),
        out_path.clone(),
    ));
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    // The COUNT line the file must start with (fixture: no
    // truncation, empty reports).
    let count_line = format!("{}\n", terminal_trace_count_line(&[], &tracer));
    let _arm = fault_seam::arm_trace(fault);
    let result = emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut out_file,
        false,
        crate::cli::TextVerbosity::Concise,
    );
    let handed = fault_seam::trace_handed();
    // On-disk bytes before the sink drops (the destructor
    // backstop must never be what the test observes).
    let on_disk = std::fs::read(&out_path).unwrap();
    let mut recovery: Vec<Vec<u8>> = std::fs::read_dir(&recovered_base)
        .map(|entries| {
            entries
                .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
                .collect()
        })
        .unwrap_or_default();
    recovery.sort();
    drop(out_file);
    TerminalFileOutcome {
        result,
        handed,
        on_disk,
        recovery,
        count_line,
    }
}

/// The final-tail killing test: the seam lets the pre-tail flush
/// land and fails exactly the final tail write, through the real
/// terminal emission. The recovered file holds every handed byte
/// with the typed note; the on-disk prefix is a proper prefix
/// (the fault hit after durable progress, not at setup).
#[test]
fn terminal_trace_final_tail_write_failure_recovers_every_handed_byte() {
    let outcome = terminal_file_with_seam(fault_seam::TraceFault::FlushN(1));
    let TerminalFileOutcome {
        result,
        handed,
        on_disk,
        recovery,
        count_line,
    } = outcome;
    let error = result.expect_err("the final tail flush must fail");
    let message = format!("{error:#}");
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    assert_eq!(recovery.len(), 1, "one fallback file holds the save");
    assert_eq!(
        recovery[0], handed,
        "durable prefix + tail + in-flight, byte-exact"
    );
    // The fault hit exactly the final write: every handed byte
    // precedes it, starting with COUNT and ending with the tail.
    assert!(
        handed.starts_with(count_line.as_bytes()),
        "the handed stream starts with COUNT"
    );
    let totals = format!("{}\n", crate::render::totals_line(0, 0, 0));
    assert!(
        handed
            .windows(totals.len())
            .any(|window| window == totals.as_bytes()),
        "the handed stream carries the totals tail line"
    );
    let hint = format!("{}\n", crate::cli::VERBOSE_HINT);
    assert!(
        handed.ends_with(hint.as_bytes()),
        "the handed stream ends with the concise tail hint"
    );
    assert!(!on_disk.is_empty(), "the pre-tail flush landed");
    assert!(
        handed.starts_with(&on_disk) && on_disk.len() < handed.len(),
        "the on-disk prefix is a proper prefix of the handed stream"
    );
}

/// The finished-stream positive: with no fault tripped, the
/// explicit finish lands every handed byte on disk, saves
/// nothing, and satisfies the drop guard on the way out.
#[test]
fn terminal_trace_finish_lands_every_handed_byte() {
    let outcome = terminal_file_with_seam(fault_seam::TraceFault::FlushN(usize::MAX));
    let TerminalFileOutcome {
        result,
        handed,
        on_disk,
        recovery,
        count_line,
    } = outcome;
    result.expect("an untripped finish succeeds");
    assert!(
        handed.starts_with(count_line.as_bytes()) && !handed.is_empty(),
        "the seam recorded a nonempty handed stream"
    );
    assert_eq!(
        on_disk, handed,
        "the explicit finish lands every handed byte"
    );
    assert!(recovery.is_empty(), "no fault, no recovery file");
}

/// The stdout-full killing test: through the real terminal
/// emission, COUNT buffers to the file, a non-`BrokenPipe`
/// stdout flush fails before the finish, and the scope finish
/// fails too. Both causes survive and the recovery holds the
/// COUNT line although nothing was durable yet (the save is the
/// only copy). (`/dev/full`: buffered stdout writes succeed,
/// the flush fails ENOSPC — deterministically, unprivileged.)
#[test]
fn terminal_trace_stdout_flush_failure_and_finish_failure_lose_nothing() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(full)).unwrap();
    let mut stdout_open = true;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&out_path)
        .unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    let count_line = format!("{}\n", terminal_trace_count_line(&[], &tracer));
    let _arm = fault_seam::arm_trace(fault_seam::TraceFault::FlushN(0));
    let result = crate::output::with_trace_file_sink(
        Some((out_path.clone(), buffered_sink(file))),
        |out_file| {
            let result = emit_trace_terminal_accounted(
                &mut evidence,
                CapturePolicy::AggregateOnly,
                DEFAULT_TRACE_MAX_EVENTS,
                false,
                &[],
                &tracer,
                &mut scheduling,
                &mut sink,
                &mut stdout_open,
                out_file,
                false,
                crate::cli::TextVerbosity::Concise,
            );
            let error = result.expect_err("the stdout flush must fail the emission");
            // Nothing is durable yet at body-exit time (the only
            // file flush so far is the scope finish below): the
            // recovery save is the only copy. Read here — the
            // destructor backstop may land bytes afterwards.
            assert!(
                std::fs::read(&out_path).unwrap().is_empty(),
                "nothing landed before the scope finish"
            );
            Err::<(), _>(error)
        },
    );
    let error = result.expect_err("stdout and finish both fail");
    let message = format!("{error:#}");
    assert!(message.contains("flushing stdout"), "{message}");
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    let handed = fault_seam::trace_handed();
    assert_eq!(
        handed,
        count_line.as_bytes(),
        "only COUNT was handed before the stdout failure"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the save");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        handed,
        "the save is the only copy"
    );
}

/// Default trace stdout stays concise: the multi-kilobyte EVIDENCE
/// blob rides the `-o` file, never default stdout (plain `-o FILE`
/// or omitted; `-o -` is the twin that keeps it). COUNT and the
/// human tail still print there.
#[test]
fn terminal_trace_concise_stdout_omits_evidence() {
    let (stdout, file) = terminal_stdout_and_file(crate::cli::TextVerbosity::Concise, true, false);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("COUNT_EVIDENCE ")),
        "{stdout}"
    );
    assert!(
        !lines.iter().any(|line| line.starts_with("EVIDENCE ")),
        "concise stdout must not carry the blob: {stdout}"
    );
    assert!(stdout.contains("0 completed calls"), "{stdout}");
    let file = String::from_utf8(file.unwrap()).unwrap();
    assert!(
        file.lines().any(|line| line.starts_with("EVIDENCE ")),
        "the -o file keeps the record: {file}"
    );
}

/// Plain default (`-o` omitted entirely) stays display-only: concise
/// stdout without a file and without `-o -` omits the blob too. The
/// `-o -` twin below is the only concise shape that keeps it.
#[test]
fn terminal_trace_concise_plain_stdout_omits_evidence() {
    let (stdout, file) = terminal_stdout_and_file(crate::cli::TextVerbosity::Concise, false, false);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("COUNT_EVIDENCE ")),
        "{stdout}"
    );
    assert!(
        !lines.iter().any(|line| line.starts_with("EVIDENCE ")),
        "plain concise stdout must not carry the blob: {stdout}"
    );
    assert!(stdout.contains("0 completed calls"), "{stdout}");
    assert!(file.is_none(), "no -o file in the plain shape");
}

/// `-v` restores the EVIDENCE record on stdout for piped consumers.
#[test]
fn terminal_trace_verbose_stdout_keeps_evidence() {
    let (stdout, _) = terminal_stdout_and_file(crate::cli::TextVerbosity::Verbose, false, false);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("COUNT_EVIDENCE ")),
        "{stdout}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with("EVIDENCE ")),
        "{stdout}"
    );
}

/// `-o -` makes stdout the complete sink: concise keeps the EVIDENCE
/// record there, since no file takes it. Plain concise without `-o`
/// stays display-only (the plain twin above pins the omission).
#[test]
fn terminal_trace_concise_stdout_is_file_keeps_evidence() {
    let (stdout, file) = terminal_stdout_and_file(crate::cli::TextVerbosity::Concise, false, true);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("COUNT_EVIDENCE ")),
        "{stdout}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with("EVIDENCE ")),
        "stdout-is-file stdout must carry the record: {stdout}"
    );
    assert!(file.is_none(), "no -o file in the stdout-is-file shape");
}

/// F3: the file's EVIDENCE record accounts every terminal drop,
/// byte-exact against trace-file/stdout comparison. Production order
/// (pre-terminal flush, snapshot, accounted emission) over a slow
/// sink that drops in every phase: the reported total equals the
/// actual missing bytes.
#[test]
fn terminal_trace_evidence_accounts_every_terminal_drop_byte_exact() {
    let (reader, writer) = pipe_pair();
    // Make every phase encounter real backpressure, independently of
    // the host's default pipe capacity. A 64 KiB pipe can now accept
    // the bounded sink's first exact 64 KiB batch without any drop.
    assert_eq!(
        unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) },
        4096
    );
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(writer)).unwrap();
    let mut stdout_open = true;
    let mut file = Some(Vec::new());
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    // 100KB past a 4KB pipe with no reader yet: the mid-write
    // auto-flush delivers a pipeful and drops the rest.
    emit_pre_terminal_lines(&mut sink, &mut stdout_open, &mut file, 100, 1000);
    let parked = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let reader = spawn_slow_sink_reader(reader, Arc::clone(&parked), Arc::clone(&done));
    // Production order: flush every pre-terminal byte, collect, and
    // only then snapshot.
    flush_stdout(&mut sink, &mut stdout_open).unwrap();
    collect_sink_drops(&mut sink, &mut scheduling, &mut None, Instant::now());
    parked.store(true, Ordering::SeqCst);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut file,
        false,
        // Verbose stdout carries EVIDENCE, and this cell needs the
        // terminal-records drop phase it exercises.
        crate::cli::TextVerbosity::Verbose,
    )
    .unwrap();
    done.store(true, Ordering::SeqCst);
    drop(sink);
    let stdout_bytes = reader.join().unwrap();
    let file = file.unwrap();

    let record = parse_terminal_records(&file);
    let reported = record["scheduling"]["sink_dropped_bytes"].as_u64().unwrap();
    let timeouts = record["scheduling"]["sink_timeouts"].as_u64().unwrap();
    let missing = file.len() as u64 - stdout_bytes;
    assert_eq!(
        reported, missing,
        "EVIDENCE sink_dropped_bytes ({reported}) != actual missing bytes ({missing})"
    );
    assert!(reported > 0, "fixture dropped nothing: test is vacuous");
    assert_eq!(timeouts, 4, "expected a drop in every phase");
    assert_eq!(
        record["scheduling"]["sink_policy"].as_str().unwrap(),
        render::SINK_POLICY_BOUNDED_WAIT_DROP,
    );
}

/// F-4: drops that happen only in the terminal flush land after the
/// terminal verdict was taken. When stdout is the data sink (trace
/// without `-o`), they are lost data, so the production terminal helper
/// must re-judge the evidence it returns on the final accounting.
#[test]
fn terminal_trace_drops_on_the_data_sink_settle_the_returned_verdict() {
    let (reader, writer) = pipe_pair();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(writer)).unwrap();
    let mut stdout_open = true;
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    // 65 KB with no reader: the pipe holds it, so nothing drops before
    // the terminal snapshot, and the terminal records cannot fit.
    emit_pre_terminal_lines(&mut sink, &mut stdout_open, &mut None, 65, 1000);
    flush_stdout(&mut sink, &mut stdout_open).unwrap();
    collect_sink_drops(&mut sink, &mut scheduling, &mut None, Instant::now());
    let snapshot = scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
    assert_eq!(snapshot.sink_dropped_bytes, 0, "fixture dropped too early");
    let mut evidence = terminal_evidence_for(snapshot);
    // What the trace terminal does for a capture with no `-o` file.
    evidence.stdout_data_sink = true;
    evidence.verdict_with_selection(true);
    evidence.mark_terminal_drain_unproven();
    let before = evidence.gap_classes.observation.causes.clone();
    assert!(!before.contains(&"scheduling.sink_dropped_bytes"));

    let (_, _, tracer) = trace_fixture();
    emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut None::<Vec<u8>>,
        false,
        // Verbose stdout carries EVIDENCE, and this cell needs the
        // terminal-flush drop it exercises.
        crate::cli::TextVerbosity::Verbose,
    )
    .unwrap();
    let done = Arc::new(AtomicBool::new(true));
    let reader = spawn_slow_sink_reader(reader, Arc::new(AtomicBool::new(false)), done);
    drop(sink);
    reader.join().unwrap();

    assert!(
        evidence.scheduling.sink_dropped_bytes > 0,
        "fixture dropped nothing in the terminal flush: test is vacuous"
    );
    assert!(
        evidence
            .gap_classes
            .observation
            .causes
            .contains(&"scheduling.sink_dropped_bytes"),
        "terminal data-sink drops must reach the returned verdict: {:?}",
        evidence.gap_classes
    );
    assert_eq!(evidence.verdict_detail, render::VERDICT_CONCRETE_GAP);
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// F-4, profile terminal: the document is judged on the final snapshot.
/// A truncation that only the final snapshot carries is a concrete gap;
/// display-frame drops are stated but are no gap for a profile document.
#[test]
fn profile_terminal_settles_on_the_final_scheduling_snapshot() {
    let mut clean = render::tests::evidence();
    clean.verdict();
    clean.mark_terminal_drain_unproven();
    assert_eq!(clean.verdict_detail, render::VERDICT_CLEAN_BUT_UNPROVEN);

    let mut dropped = clean.clone();
    let mut scheduling = dropped.scheduling.clone();
    scheduling.sink_dropped_bytes = 1;
    scheduling.sink_timeouts = 1;
    settle_terminal_scheduling(&mut dropped, scheduling, true);
    assert_eq!(dropped.scheduling.sink_dropped_bytes, 1);
    assert_eq!(dropped.completeness, "PARTIAL");
    assert_eq!(dropped.verdict_detail, render::VERDICT_CLEAN_BUT_UNPROVEN);

    let mut truncated = clean.clone();
    let mut scheduling = truncated.scheduling.clone();
    scheduling.terminal_drain_truncated = true;
    settle_terminal_scheduling(&mut truncated, scheduling, true);
    assert_eq!(truncated.verdict_detail, render::VERDICT_CONCRETE_GAP);
    assert_eq!(
        truncated.gap_classes.observation.causes,
        ["scheduling.terminal_drain_truncated"]
    );
}

/// Sensitivity guard for the byte-exact test above: the OLD order
/// (snapshot, emit, then flush) strands the final flush's drops
/// outside the emitted EVIDENCE — the F3 defect shape. Production
/// must not do this; uses only pre-existing fns.
#[test]
fn terminal_trace_old_order_strands_terminal_drops_outside_evidence() {
    let (reader, writer) = pipe_pair();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(writer)).unwrap();
    let mut stdout_open = true;
    let mut file = Some(Vec::new());
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    emit_pre_terminal_lines(&mut sink, &mut stdout_open, &mut file, 100, 1000);
    // Old order: snapshot first (the accumulator is still empty —
    // the auto-flush drops sit in the sink, uncollected), emit, and
    // only then flush.
    let evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    emit_trace_terminal(
        &[],
        &tracer,
        &trace::evidence_line(&evidence, CapturePolicy::AggregateOnly),
        &mut sink,
        &mut stdout_open,
        &mut file,
    )
    .unwrap();
    let parked = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let reader = spawn_slow_sink_reader(reader, parked, Arc::clone(&done));
    flush_stdout(&mut sink, &mut stdout_open).unwrap();
    collect_sink_drops(&mut sink, &mut scheduling, &mut None, Instant::now());
    done.store(true, Ordering::SeqCst);
    drop(sink);
    let stdout_bytes = reader.join().unwrap();
    let file = file.unwrap();

    let record = parse_terminal_records(&file);
    let reported = record["scheduling"]["sink_dropped_bytes"].as_u64().unwrap();
    let missing = file.len() as u64 - stdout_bytes;
    assert_eq!(reported, 0, "old order must snapshot before any collect");
    assert!(
        missing - reported > 20_000,
        "fixture strands nothing: sensitivity guard is vacuous"
    );
}

/// The terminal-total fixpoint: the file record's own length feeds
/// back into the total it reports, settling across digit boundaries.
#[test]
fn resolve_terminal_sink_total_crosses_digit_boundaries() {
    // Record length = 90 fixed bytes + decimal digits of the total.
    fn fake_len(total: u64) -> usize {
        90 + total.to_string().len()
    }
    // No width change: the counted total stands.
    assert_eq!(resolve_terminal_sink_total(5, fake_len(5), fake_len), 5);
    assert_eq!(
        resolve_terminal_sink_total(100_005, fake_len(100_000), fake_len),
        100_005
    );
    // Terminal drops cross 99999 -> 100000: the file record grows one
    // byte, which is itself a missing byte.
    assert_eq!(
        resolve_terminal_sink_total(100_000, fake_len(99_999), fake_len),
        100_001
    );
    // Two widths up from the stdout copy: settles after two rounds.
    assert_eq!(
        resolve_terminal_sink_total(99_999, fake_len(9_999), fake_len),
        100_001
    );
}

#[test]
fn terminal_trace_stops_after_either_file_write_failure() {
    let (_, _, tracer) = trace_fixture();
    for allowed_lines in [0, 1] {
        let mut stdout = Vec::new();
        let mut stdout_open = true;
        let mut file = Some(FailAfterLines {
            allowed_lines,
            bytes: Vec::new(),
            attempts: Vec::new(),
        });
        assert!(
            emit_trace_terminal(
                &[],
                &tracer,
                "EVIDENCE {}",
                &mut stdout,
                &mut stdout_open,
                &mut file,
            )
            .is_err()
        );
        let file = file.unwrap();
        assert_eq!(
            file.bytes.iter().filter(|byte| **byte == b'\n').count(),
            allowed_lines
        );
        assert!(
            !String::from_utf8_lossy(&file.bytes)
                .lines()
                .any(|line| line == "EVIDENCE {}")
        );
        assert_eq!(
            file.attempts
                .iter()
                .any(|attempt| attempt.windows(11).any(|bytes| bytes == b"EVIDENCE {}")),
            allowed_lines == 1,
        );
    }
}

/// Both loops take their poll bound from the session — the quantum while
/// the producers are live, the explicit terminal bound once
/// `detach_producers` detached them all — so duration, signal and the
/// line limit are checked between quanta and the terminal drain reads
/// the detached ring within its explicit bound.
#[test]
fn every_events_poll_takes_its_bound_from_the_session() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    for trace in [false, true] {
        let (mut state, mut tracker, mut tracer) = trace_fixture();
        let mut context = (
            false,
            EventDrain::over_test_domain(
                ScriptedRecords::events(
                    (0..LIVE_POLL_QUANTUM + 2).map(|_| call_event()),
                    usize::MAX,
                ),
                1,
            ),
        );
        let selected = std::cell::Cell::new(0);
        for (detached, want) in [(false, 2), (true, 0)] {
            context.0 = detached;
            select_and_drain_events(
                &mut context,
                |context| {
                    selected.set(selected.get() + 1);
                    crate::events::poll_quantum(context.0)
                },
                |context, quantum| {
                    assert_eq!(selected.get(), if detached { 2 } else { 1 });
                    if trace {
                        drain_trace_events_from_with_identities(
                            &mut context.1,
                            (
                                &mut None,
                                &mut state,
                                &mut tracker,
                                &Scope::Pid(7),
                                &mut tracer,
                            ),
                            None,
                            #[cfg(feature = "h6-reexec-diagnostic")]
                            None,
                            (&mut Vec::new(), &mut true, &mut None::<Vec<u8>>),
                            quantum,
                        )
                    } else {
                        drain_profile_events(
                            &mut context.1,
                            &mut state,
                            &mut tracker,
                            &Scope::Pid(7),
                            quantum,
                        )
                    }
                },
            )
            .unwrap();
            assert_eq!(context.1.source().remaining(), want);
        }
        assert_eq!(selected.get(), 2);
    }
}

/// Identity health (RED): both loops record the independent
/// control read result at loop end — success and failure — so an
/// unrelated EVIDENCE-cell failure cannot discard a readable spent
/// COOKIE_CTL and a failed final read cannot yield a stale clean.
/// The loops only run live, so the wiring is pinned statically
/// like the shared finish helpers below.
#[test]
fn both_capture_loops_sync_identity_health_from_the_control_read() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            body.matches("metrics::kernel_control(session)").count(),
            1,
            "{function} must take its final identity sample from the control read"
        );
        assert!(
            body.contains("sync_identity_health_result(metrics::kernel_control(session))"),
            "{function} must record the final control read result (success and failure)"
        );
        assert!(
            !body.contains("sync_identity_health(&kernel.control)"),
            "{function} must not sync identity through the all-or-nothing evidence read"
        );
    }
}

/// Identity health (RED): both loops keep a last-good identity
/// sample on every tick — profile from its snapshot's readable
/// control, trace from an independent control read beside its loss
/// report — so a failed final read retains known findings instead
/// of reporting clean. Pinned statically like the final sync above.
#[test]
fn both_capture_loops_keep_a_last_good_identity_sample_per_tick() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    assert_eq!(
        profile
            .matches("scheduling.sync_identity_evidence(&kernel_evidence)")
            .count(),
        1,
        "capture_profile must feed each tick snapshot's readable control to the detector"
    );
    let tick = trace
        .find("metrics::kernel_control(context.1)")
        .expect("capture_trace must read identity health on every tick");
    assert!(
        trace[tick..]
            .split_once("consumers.scheduling.add_phase(")
            .is_some_and(
                |(before, _)| before.contains("consumers.scheduling.sync_identity_health(")
            ),
        "capture_trace must sync its per-tick control read to the detector"
    );
}

#[test]
fn terminal_capture_modes_wire_shared_finish_and_drain_helpers() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body, consumer_mode) in [
        ("capture_profile", profile, "tracer: None,"),
        ("capture_trace", trace, "tracer: Some(&mut tracer),"),
    ] {
        assert_eq!(
            body.matches("finish_capture_with(").count(),
            1,
            "{function}"
        );
        assert_eq!(
            body.matches("finish_quiesce_error(").count(),
            1,
            "{function} must route quiesce-block failures through owned settlement"
        );
        assert_eq!(
            body.matches("drain_capture_terminal_with(").count(),
            1,
            "{function}"
        );
        let finish = body.find("finish_capture_with(").unwrap();
        let tail = &body[finish..];
        let detach = tail
            .find("detach_producers_driven(")
            .expect("shared detach callback");
        let terminal = tail
            .find("drain_capture_terminal_with(")
            .expect("shared terminal helper");
        assert!(
            tail[..detach].contains("finish_capture_loop("),
            "real finish callback for {function}"
        );
        assert!(
            tail[..detach].contains("|context| context.0.note_capture_loop_failure(),"),
            "{function}: a failed loop files its named gap before the seal"
        );
        // Supply order, not execution order: quiesce-then-publish runs
        // the terminal callback before detach (pinned at runtime by
        // `stop_requests_the_gate_before_any_detach`), while the shared
        // shape still supplies detach first.
        assert!(
            detach < terminal,
            "detach callback must be supplied before terminal callback for {function}"
        );
        assert!(
            tail[detach..terminal].contains(consumer_mode),
            "consumer mode for {function}"
        );
        let terminal = &tail[terminal..];
        let discovery = terminal
            .find("let outcome = match match quiesced {")
            .expect("quiescence-aware terminal discovery");
        let plan = terminal
            .find("Ok(TerminalDiscoveryOutcome {")
            .expect("actual engine plan handoff");
        let discovery = &terminal[discovery..plan];
        let (_, after_match) = discovery.split_once("match match quiesced {").unwrap();
        let (proven, after_none) = after_match.split_once("None =>").unwrap();
        assert!(proven.contains("Some(q) =>"));
        assert!(proven.contains("drain_discovery_terminal_to_position("));
        assert!(!proven.contains("drain_discovery_terminal(context.1)"));
        assert!(after_none.contains("context.0.drain_discovery_terminal(context.1)"));
        assert!(!after_none.contains("to_position"));
        assert!(discovery.contains("note_post_q_record("));
        assert!(discovery.contains("consumers.stop_quiescence.post_q_discovery"));
        // A signalled stop degrades a poisoned terminal batch to a
        // named gap instead of suppressing the report: every arm
        // routes through the shared degradation wrapper, and the
        // gap files unfinished terminal work.
        assert_eq!(
            discovery.matches("seal_terminal_discovery_or_gap(").count(),
            if function == "capture_profile" { 3 } else { 2 },
            "{function}: every terminal discovery arm degrades on a signalled stop"
        );
        // The degradation is unconditional (a signal, the child's own
        // exit and the duration all seal): no arm reads the stop flag,
        // and every arm files the gap through the shared flag. A
        // dropped `|| terminal_gap_due = true` would silently lose it.
        assert!(
            !discovery.contains("signalled_stop"),
            "{function}: the terminal degradation must not depend on a signal"
        );
        assert_eq!(
            discovery.matches("|| terminal_gap_due = true,").count(),
            if function == "capture_profile" { 3 } else { 2 },
            "{function}: every degraded arm files the named gap"
        );
        assert!(
            discovery.contains("if terminal_gap_due {"),
            "{function}: the gap flag reaches the engine"
        );
        assert!(
            discovery.contains("note_terminal_discovery_failure()"),
            "{function}: the gap files unfinished terminal work"
        );
        // A typed fatal takes the same gap path and is named before
        // it propagates: no arm may `?` past the shared consumer.
        assert!(
            discovery.contains("terminal_discovery_fatal_after_gap("),
            "{function}: the fatal arm routes through the shared naming consumer"
        );
        assert!(
            !discovery.contains(")?,"),
            "{function}: no arm propagates past the gap consumer"
        );
        // One sequence: the fatal arm marks the plan changed and
        // falls through to the shared accounting + outcome return
        // instead of returning early — otherwise post-quiescence
        // evidence, scheduling phases, and trace identity would be
        // skipped and the wrapper would sync a stale plan.
        assert!(
            discovery.contains("(true, Some(fatal))"),
            "{function}: the fatal arm marks the committed plan changed"
        );
        let named = discovery
            .find("terminal_discovery_fatal_after_gap(")
            .expect("fatal naming");
        let accounted = discovery
            .find("note_post_q_record(")
            .expect("shared accounting");
        assert!(
            named < accounted,
            "{function}: the fatal is named before shared accounting runs"
        );
        assert!(
            !discovery.contains("return "),
            "{function}: the discovery sequence must fall through to accounting, not return early"
        );
        // The single outcome return carries the computed flag, the
        // live plan, and the fatal: hardcoding any field would
        // silently drop the sync, the plan, or the exit status.
        // Window: 160 for the flat profile shape plus 8 spaces for
        // each of the two lines the trace-sink scoping closure adds
        // ahead of the fatal field; a missing field still fails.
        let returned: String = terminal[plan..].chars().take(176).collect();
        for field in ["plan_changed,", "plan: context.0.plan(),", "fatal,"] {
            assert!(
                returned.contains(field),
                "{function}: the outcome return carries {field:?}"
            );
        }
        // A failed loop behind a quiesce failure also seals, so it
        // must file the same named gap before its publication.
        let quiesce_head: String = body
            .split_once("finish_quiesce_error(")
            .unwrap()
            .1
            .chars()
            .take(300)
            .collect();
        assert!(
            quiesce_head.contains("|context| context.0.note_capture_loop_failure(),"),
            "{function}: a failed loop behind a quiesce failure files its named gap"
        );
    }
    // K0 never closes clean behind a failed capture loop.
    assert!(
        profile.contains("&& end != CaptureEnd::Error,"),
        "the K0 close must not claim a clean window behind an error end"
    );
}

/// Owned-handoff terminal-fatal shape: the seal takes a fatal into
/// `deferred_fatal` and returns it only from the post-publication
/// matches (file commit, then stdout frame). Restoring a `?` on the
/// seal call would reintroduce report suppression with no test
/// failing, so the shape is pinned here.
#[test]
fn owned_handoff_defers_terminal_fatal_past_publication() {
    let body = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn seal_owned_handoff_profile",
    );
    let stored = body
        .find("deferred_fatal = Some(")
        .expect("the seal captures the fatal for deferral");
    let commit = body
        .find("match (commit, deferred_fatal)")
        .expect("the fatal returns after the file commit");
    assert!(
        stored < commit,
        "deferral is captured before, returned after publication"
    );
    assert!(
        body.contains("match (stdout_result, deferred_fatal)"),
        "the stdout frame also returns the deferred fatal"
    );
    assert_eq!(
        body.matches("deferred_fatal").count(),
        4,
        "let + store + file-commit match + stdout match, nothing else"
    );
}

/// I4: the operator-visible line for unproven quiescence names the
/// state with the budget it waited out and the calls still in flight,
/// so a leaked admission is a named line, not an unexplained 5 s stall.
#[test]
fn quiescence_unproven_line_names_waited_and_in_flight() {
    let line = quiescence_unproven_line(Duration::from_secs(5), 3);
    assert!(
        line.contains("quiescence unproven"),
        "the state must be named: {line}"
    );
    assert!(line.contains("5s"), "the waited budget: {line}");
    assert!(line.contains('3'), "the in-flight calls: {line}");
    assert!(
        line.starts_with("p11scope: "),
        "stop-path convention: {line}"
    );
}

/// I4: both quiesce blocks report `QuiescenceUnproven` with the
/// waited budget and the live in-flight count instead of discarding
/// them. The loops only run live, so the wiring is pinned statically
/// like the shared finish helpers above.
#[test]
fn quiesce_blocks_report_unproven_quiescence() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            body.matches("report_quiescence_unproven(waited, session.stop_gate().in_flight())")
                .count(),
            1,
            "{function} must report QuiescenceUnproven with waited and in_flight"
        );
    }
}

/// SG-T7B (owner ruling B): both terminal paths publish the stop-gate
/// outcome from their own `StopState`, route both rings' post-Q flags
/// into it, and derive the latch from it before the seal. The loops
/// only run live, so the wiring is pinned statically like the
/// quiescence report above; the behaviour behind each call is covered
/// by `an_injected_post_q_write_keeps_the_terminal_document_partial`.
#[test]
fn terminal_paths_seal_the_verdict_from_the_stop_gate_outcome() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, body) in [("capture_profile", profile), ("capture_trace", trace)] {
        // Indentation is the formatter's domain (the trace body
        // sits one scope deeper than the profile body): compare
        // structure, not leading whitespace.
        let flat: String = body
            .lines()
            .map(str::trim_start)
            .collect::<Vec<_>>()
            .join("\n");
        let body = flat.as_str();
        let derived = body
            .find("let stop_quiescence = stop_quiescence_for(stop_state);")
            .unwrap_or_else(|| panic!("{function} derives the outcome from its StopState"));
        let handed = body
            .find("stop_quiescence,\n};\nlet sealed = drain_capture_terminal_with(")
            .unwrap_or_else(|| panic!("{function} hands the outcome to the terminal consumers"));
        assert!(derived < handed, "{function}");
        for (field, ring) in [
            ("post_q_discovery", "\"DISCOVERY\""),
            ("post_q_events", "\"EVENTS\""),
        ] {
            let call = format!("&mut consumers.stop_quiescence.{field},");
            let at = body
                .find(&call)
                .unwrap_or_else(|| panic!("{function} routes {field}"));
            assert!(
                body[..at].ends_with("note_post_q_record(\n"),
                "{function}: {field} goes through note_post_q_record"
            );
            assert!(body[at..].starts_with(&format!("{call}\n")), "{function}");
            assert!(
                body[at..at + 200].contains(ring),
                "{function}: {field} names {ring}"
            );
        }
        assert_eq!(
            body.matches("report_post_q_record(").count(),
            0,
            "{function}: every post-Q report also sets its published flag"
        );
        let applied = body
            .find(".apply_stop_quiescence(consumers.stop_quiescence);")
            .unwrap_or_else(|| panic!("{function} derives the latch before the seal"));
        let sealed = body[applied..]
            .find(".settle_terminal(")
            .unwrap_or_else(|| panic!("{function} seals after deriving the latch"));
        assert!(
            !body[applied..applied + sealed].contains("mark_terminal_drain_unproven"),
            "{function}: no seal between the latch and settle_terminal"
        );
        assert!(
            !body.contains("drain_proven = true"),
            "{function}: the latch has one setter"
        );
    }
}

// DR-RETRO-C6-1: the trace terminal hands its truncation to the
// evidence before the seal, so a capped trace's verdict carries the
// `trace_truncated` cause and can never seal COMPLETE.
#[test]
fn the_trace_terminal_seals_its_truncation_into_the_verdict() {
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    // Wrapping is the formatter's domain (the overlong
    // derivation wraps since the scope reindent): compare token
    // order, not line breaks.
    let flat: String = trace.split_whitespace().collect::<Vec<_>>().join(" ");
    let derived = flat
        .find("let trace_truncated = end == CaptureEnd::LimitReached || *context.3 == Some(0);")
        .expect("the trace terminal derives its truncation from the loop end");
    let handed = flat
        .find("evidence.trace_truncated = trace_truncated;")
        .expect("the truncation reaches the evidence");
    let sealed = flat[handed..]
        .find("evidence.settle_terminal(true);")
        .expect("the evidence is sealed after the truncation lands");
    assert!(derived < handed);
    assert!(!flat[handed..handed + sealed].contains("trace_truncated = false"));
}

#[test]
fn stdout_truncation_with_max_events_one_and_bounded_file_trace_is_cumulative() {
    let mut remaining = Some(1);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut file = Some(Vec::new());

    let (emitted, error) = emit_bounded_trace_event(
        &mut remaining,
        || "event-1".to_string(),
        &mut stdout,
        &mut stdout_open,
        &mut file,
    );
    assert!(emitted);
    assert!(error.is_none());
    let (emitted, error) = emit_bounded_trace_event(
        &mut remaining,
        || "event-2".to_string(),
        &mut stdout,
        &mut stdout_open,
        &mut file,
    );
    assert!(!emitted);
    assert!(error.is_none());
    assert_eq!(remaining, Some(0));
    assert_eq!(stdout, b"event-1\n");
    assert_eq!(file.as_deref(), Some(&b"event-1\n"[..]));
}

/// build.rs must embed the real cross-compiled BPF object, never a
/// placeholder byte array — a stub would silently break every attach.
#[test]
fn ebpf_object_is_a_real_bpf_elf() {
    let obj = crate::EBPF_OBJECT;
    assert!(obj.len() > 1000, "expected a real BPF object, not a stub");
    assert_eq!(&obj[..4], b"\x7fELF", "embedded object is not an ELF file");
}

#[test]
fn fmt_rfc3339_matches_a_known_instant() {
    // 2024-01-01T00:00:00Z == 1704067200.
    assert_eq!(
        fmt_rfc3339(UNIX_EPOCH + Duration::from_secs(1_704_067_200)),
        "2024-01-01T00:00:00Z"
    );
    assert_eq!(fmt_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
}

/// M-10: the clear-screen redraw is for a terminal. Under systemd,
/// `nohup`, `> file` or a pipe, a long capture wrote one full ANSI
/// clear-screen frame per drain interval (86,400 a day); now nothing is
/// written per frame there, and the final frame is written once,
/// without the escape.
#[test]
fn live_frames_redraw_only_on_a_terminal() {
    let frame = "p11scope - 3 calls\n";
    let terminal = LiveDisplay { terminal: true };
    for final_frame in [false, true] {
        assert_eq!(
            terminal.frame_bytes(frame, final_frame).as_deref(),
            Some("\x1b[2J\x1b[Hp11scope - 3 calls\n")
        );
    }
    let piped = LiveDisplay { terminal: false };
    assert_eq!(piped.frame_bytes(frame, false), None);
    assert_eq!(piped.frame_bytes(frame, true).as_deref(), Some(frame));
}

/// All three profile frame sites (tick, terminal, owned-handoff
/// partial) go through `LiveDisplay`; nothing else in the capture
/// loops writes the clear-screen escape.
#[test]
fn every_profile_frame_goes_through_the_live_display() {
    let display =
        crate::test_support::split_sources::item_body("src/run.rs", "LiveDisplay::frame_bytes");
    assert_eq!(display.matches("\\x1b[2J").count(), 1);
    absent_elsewhere(
        "\\x1b[2J",
        &["LiveDisplay::frame_bytes"],
        "the clear-screen escape lives in the frame renderer",
    );
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    assert_eq!(profile.matches("live_display.frame_bytes(").count(), 2);
    let seal = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn seal_owned_handoff_profile",
    );
    assert_eq!(seal.matches("live_display.frame_bytes(").count(), 1);
    absent_elsewhere(
        "live_display.frame_bytes(",
        &["fn capture_profile", "fn seal_owned_handoff_profile"],
        "every profile frame goes through the live display",
    );
}

/// Sol-full F3: no production capture/discovery diagnostic may use a
/// blocking stderr write — a full pipe or stalled terminal would park
/// the capture thread while producers remain active. Every emission
/// routes through the bounded `emit_capture_diagnostic` helper, whose
/// transport the sink tests pin (shed-a-stalled-sink, closed-sink);
/// the delivery-independent exit status is covered end to end by
/// `tests/capture_stderr_delivery.rs`. The collection-spawn fallback
/// in `inventory/capture.rs` (whose tests live in another file and
/// cannot pin it) is pinned here too.
#[test]
fn capture_diagnostics_never_use_blocking_stderr_writes() {
    crate::test_support::split_sources::assert_absent_in_run(
        "eprintln!",
        "production run.rs still has blocking stderr writes",
    );
    for (region, item) in [
        ("capture", "fn capture_with_host"),
        ("run_tree_scope_or_exact", "fn run_tree_scope_or_exact"),
        (
            "preflight_uretprobe_hazard",
            "fn preflight_uretprobe_hazard",
        ),
        ("report_attach_failures", "fn report_attach_failures"),
        ("warn_unsafe_policy", "fn warn_unsafe_policy"),
        ("retire_pause_policy", "fn retire_pause_policy"),
        ("capture_profile", "fn capture_profile"),
        ("capture_trace", "fn capture_trace"),
    ] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", item);
        assert!(
            body.contains("emit_capture_diagnostic("),
            "{region} lost its bounded diagnostic emission"
        );
    }
    let inventory = crate::test_support::split_sources::read("src/inventory/capture.rs");
    assert!(
        !inventory.contains("eprintln!"),
        "inventory/capture.rs still has a blocking stderr write"
    );
    // v070-stderr-stall: the shadow macros themselves are the bound —
    // every other production `eprintln!`/`eprint!` (discovery notes,
    // knob notes, fanotify) routes through the no-wait sink, so a
    // stalled stderr sheds instead of parking the capture thread.
    let macros = crate::test_support::split_sources::read("src/lib.rs");
    assert!(
        macros.contains("sink::try_stderr_line(&line)"),
        "the eprintln! shadow must stay on the bounded sink"
    );
    assert!(
        macros.contains("sink::try_stderr_text(&text)"),
        "the eprint! shadow must stay on the bounded sink"
    );
}

#[test]
fn an_interruption_before_attach_is_refused_by_name() {
    let stop = SignalState::new();
    assert!(refuse_if_interrupted_before_attach(&stop).is_ok());
    stop.observe(libc::SIGTERM);
    let error = refuse_if_interrupted_before_attach(&stop).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.contains("interrupted by SIGTERM"), "{text}");
    assert!(text.contains("no report was written"), "{text}");
}

/// Audit test 6: a stop at any slow startup stage before attach
/// ends with the named line and exit 1 — never a silent 130/143.
/// The error is not already-reported (so `main` prints the line)
/// and maps to exit 1 (so no signal code leaks).
#[test]
fn interruption_at_any_startup_stage_is_the_named_exit_1() {
    for stage in [
        StartupStage::Policy,
        StartupStage::Pidns,
        StartupStage::NamedView,
        StartupStage::HostProbe,
        StartupStage::UretprobePreflight,
        StartupStage::Discovery,
    ] {
        for (signal, name) in [(libc::SIGINT, "SIGINT"), (libc::SIGTERM, "SIGTERM")] {
            let stop = SignalState::new();
            assert!(
                refuse_if_interrupted_at_stage(&stop, stage).is_ok(),
                "{stage:?} without a stop"
            );
            stop.observe(signal);
            let error = refuse_if_interrupted_at_stage(&stop, stage).unwrap_err();
            let text = format!("{error:#}");
            assert!(
                text.contains(&format!("interrupted by {name}")),
                "{stage:?}: {text}"
            );
            assert!(text.contains("during startup"), "{stage:?}: {text}");
            assert!(text.contains("no report was written"), "{stage:?}: {text}");
            assert_eq!(failure_exit_code(&error), 1, "{stage:?}: {text}");
            assert!(
                !failure_already_reported(&error),
                "{stage:?}: the named line must print: {text}"
            );
        }
    }
}

/// M-1: `capture` must own Ctrl-C/SIGTERM/SIGHUP on its first
/// line, before the policy checks, the host probe, the `-o` temp
/// file, and discovery (a default disposition there kills the
/// process and leaves `.p11scope.<pid>.*.tmp` behind), and must
/// look at the flag again before attaching. A stop landing
/// before the handler is installed is lost silently when SIGINT
/// is inherited ignored (a backgrounded launch), and the run
/// then runs on until `--duration` ends instead of exiting
/// promptly (without a duration it waits for a provider until
/// one arrives).
#[test]
fn capture_owns_stop_signals_before_output_and_discovery() {
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_with_host");
    let at = |needle: &str| {
        assert_eq!(body.matches(needle).count(), 1, "{needle}");
        body.find(needle).unwrap()
    };
    let install = at("install_stop_flag()");
    let policy = at("capture_policy(");
    let host = at("let _host = host()?;");
    let open = at("OutputSink::open(");
    // The discovery pass threads the stop flag (fix1 F1.2), so the call
    // is `discover_with_cancel`; the M-1 ordering (install < policy <
    // host < open < discover < refuse < attach) is unchanged.
    let discover = at("Engine::discover_with_cancel(");
    let refuse = at("refuse_if_interrupted_before_attach(&stop)");
    let attach = at("start_session(");
    assert!(
        install < policy,
        "stop flag not first: only process start precedes it"
    );
    assert!(
        install < host,
        "stop flag after the host probe: an early stop is lost"
    );
    assert!(install < open, "stop flag after the output sink opened");
    assert!(
        open < discover,
        "output sink must stay a fail-fast preflight"
    );
    assert!(discover < refuse, "no interruption check after discovery");
    assert!(refuse < attach, "interruption checked only after attach");
}

/// Installing the stop flag replaces an inherited SIG_IGN (a
/// backgrounded launch ignores SIGINT): the disposition becomes
/// the observer's handler, and a delivery records. Runs in a
/// subprocess with a fresh signal-hook registry: in-process, an
/// earlier install's registry slot would skip the reinstall and
/// the test could not isolate this install. Deterministic: no
/// timing, the child raises SIGINT to itself.
#[test]
fn installing_the_stop_flag_overrides_inherited_ignore() {
    const TEST: &str = "run::tests::installing_the_stop_flag_overrides_inherited_ignore";
    if !crate::test_support::isolation::enter(TEST, "f11-ignore-override") {
        return;
    }
    // Fresh process, no contention, but the install contract
    // requires the guard all the same.
    let _signal_guard = ActualSignalTestGuard::hold();
    // SAFETY: `signal` with SIG_IGN installs no handler code;
    // `raise` delivers SIGINT to this thread, whose handler
    // the install below provides.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
    assert_eq!(current_disposition(libc::SIGINT), libc::SIG_IGN);
    let state = install_stop_flag().expect("install succeeds");
    let installed = current_disposition(libc::SIGINT);
    assert_ne!(installed, libc::SIG_IGN, "ignore survives install");
    assert_ne!(installed, libc::SIG_DFL, "install leaves default");
    unsafe {
        libc::raise(libc::SIGINT);
    }
    assert_eq!(
        state.first_signal(),
        Some(libc::SIGINT),
        "a delivery records on the installed flag"
    );
}

/// Behavioural twin at the F-11 seam, in a subprocess: with
/// SIGINT inherited ignored, a stop landing in the host probe is
/// recorded (the install precedes it) and refused after
/// discovery with the typed startup interrupt, leaving no orphan
/// temp file. Moving the install below the probe loses the stop
/// and the child takes another path (NB2). Privileged: capture
/// startup runs the BPF self-probe for return-probe admission.
/// The duration bounds even a lost stop (NB3).
#[test]
#[ignore = "privileged: startup stop through real capture startup (needs BPF probe admission)"]
fn startup_stop_in_host_window_refuses_and_leaves_no_temp() {
    const TEST: &str = "run::tests::startup_stop_in_host_window_refuses_and_leaves_no_temp";
    if !crate::test_support::isolation::in_child(TEST, "f11-seam-stop") {
        crate::test_support::isolation::run_child_with_timeout(
            TEST,
            "f11-seam-stop",
            Duration::from_secs(120),
            |command| {
                command.arg("--ignored");
            },
        );
        return;
    }
    // Fresh process, no contention, but the install contract
    // requires the guard all the same.
    let _signal_guard = ActualSignalTestGuard::hold();
    // SAFETY: `signal` installs no handler code; `raise`
    // delivers SIGINT to this thread, whose handler the
    // install below provides.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
    // Under /var/tmp (sticky): the sink refuses group-writable
    // ancestry, and the test TMPDIR may sit under some.
    let dir = tempfile::Builder::new()
        .prefix("p11scope-f11-seam")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut args = capture_args(ScopeArg::Pid(std::process::id()));
    args.out = Some(dir.path().join("report.json"));
    args.duration = Some(Duration::from_secs(1));
    let error = capture_with_host(&args, &|| {
        unsafe {
            libc::raise(libc::SIGINT);
        }
        Ok(crate::attach::MultiCapableHost::for_test())
    })
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<StartupInterrupted>(),
        Some(&StartupInterrupted {
            signal: libc::SIGINT
        }),
        "{error:#}"
    );
    let litter: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| {
            entry.ok().and_then(|entry| {
                entry
                    .file_name()
                    .into_string()
                    .ok()
                    .filter(|name| name.starts_with(".p11scope.") && name.ends_with(".tmp"))
            })
        })
        .collect();
    assert_eq!(litter, Vec::<String>::new(), "no orphan temp left");
}

/// `run` owns its stop signals before it forks: the flag install is
/// the first statement of `run_owned`, so a signal during the owned
/// startup below is observed at the first poll instead of hitting
/// the default disposition. Install-before-inner is also enforced
/// by construction — `run_owned` is the only caller of
/// `run_owned_inner`, which takes the installed flag as a
/// parameter — so this tripwire guards only against a slow step
/// being added ahead of the install.
#[test]
fn run_owns_stop_signals_before_fork() {
    let item = crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned");
    let body = item
        .split_once("pub fn run_owned(args: &RunArgs) -> Result<OwnedRunOutcome> {")
        .unwrap()
        .1;
    let first = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("//"))
        .unwrap();
    assert!(
        first.contains("install_stop_flag()"),
        "run must own stop signals before its first step: {first}"
    );
    // Install-before-inner is by construction: the only production
    // caller passes the installed flag in, so no caller can reach
    // the fork without it.
    let _ = crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner");
    assert_eq!(
        item.matches("run_owned_inner(").count(),
        1,
        "run_owned must stay the only caller of run_owned_inner (def + call)"
    );
    absent_elsewhere(
        "run_owned_inner(",
        &["fn run_owned"],
        "run_owned must stay the only caller of run_owned_inner (def + call)",
    );
}

/// The stop flag is installed before the first slow startup step
/// and every stage checks it before attach: a signal in the
/// policy/pidns/view/host/preflight/discovery window ends startup
/// with the named error, never the default disposition.
#[test]
fn capture_checks_each_startup_stage_before_attach() {
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_with_host");
    let at = |needle: &str| {
        assert_eq!(body.matches(needle).count(), 1, "{needle}");
        body.find(needle).unwrap()
    };
    let install = at("install_stop_flag()");
    let policy = at("capture_policy(");
    assert!(
        install < policy,
        "stop flag installed after the first startup step"
    );
    let attach = at("start_session(");
    for stage in [
        "Policy",
        "Pidns",
        "NamedView",
        "HostProbe",
        "UretprobePreflight",
        "Discovery",
    ] {
        let check = at(&format!(
            "refuse_if_interrupted_at_stage(&stop, StartupStage::{stage})"
        ));
        assert!(install < check, "{stage} checked before the flag exists");
        assert!(check < attach, "{stage} checked only after attach");
    }
}

/// Exercises the interrupt path directly, with no real signal sent:
/// once the flag `signal_hook::flag::register` would set is set, a
/// capture loop must stop on the very next tick regardless of
/// `--duration` — the same "stop, then finalize" branch a real
/// SIGINT drives.
#[test]
fn should_stop_on_interrupt_regardless_of_duration() {
    let interrupted = SignalState::new();
    assert!(!should_stop(&interrupted, Duration::from_secs(0), None));
    assert!(!should_stop(
        &interrupted,
        Duration::from_secs(0),
        Some(Duration::from_secs(3600))
    ));

    interrupted.observe(libc::SIGINT);
    assert!(
        should_stop(&interrupted, Duration::from_secs(0), None),
        "no --duration set at all"
    );
    assert!(
        should_stop(
            &interrupted,
            Duration::from_secs(0),
            Some(Duration::from_secs(3600))
        ),
        "must stop immediately even mid-way through a long --duration"
    );
}

#[test]
fn should_stop_still_honors_duration_elapsing_without_an_interrupt() {
    let interrupted = SignalState::new();
    assert!(should_stop(
        &interrupted,
        Duration::from_secs(10),
        Some(Duration::from_secs(5))
    ));
    // The boundary itself ends the loop: at exactly the duration
    // the interval has elapsed.
    assert!(should_stop(
        &interrupted,
        Duration::from_secs(5),
        Some(Duration::from_secs(5))
    ));
    assert!(!should_stop(
        &interrupted,
        Duration::from_secs(4),
        Some(Duration::from_secs(5))
    ));
}

/// Stall notes fire on drops, then stay quiet for five seconds so a
/// sustained stall does not flood stderr.
#[test]
fn sink_notes_fire_once_per_quiet_window() {
    let drops = crate::sink::SinkDrops {
        timeouts: 1,
        dropped_bytes: 10,
        stall_ms: 250,
        cancelled_sheds: 0,
    };
    let idle = crate::sink::SinkDrops::default();
    let noted = Instant::now();
    assert!(sink_note_due(&drops, None, noted));
    assert!(!sink_note_due(&idle, None, noted));
    assert!(!sink_note_due(
        &drops,
        Some(noted),
        noted + Duration::from_secs(1)
    ));
    assert!(sink_note_due(
        &drops,
        Some(noted),
        noted + Duration::from_secs(5)
    ));
}

/// Buffering is transparent: bytes through a buffered sink flush out
/// verbatim, so batching trace writes cannot garble the stream.
#[test]
fn buffered_sink_preserves_bytes_verbatim() {
    let mut direct = Vec::new();
    let mut buffered = buffered_sink(Vec::new());
    for line in ["CAPTURE privacy=allowlisted\n", "LOST 3 events\n"] {
        direct.write_all(line.as_bytes()).unwrap();
        buffered.write_all(line.as_bytes()).unwrap();
    }
    buffered.flush().unwrap();
    assert_eq!(buffered.into_inner().unwrap(), direct);
}

/// A real SIGTERM (raised in-process after the handler is installed) sets
/// the same stop flag Ctrl-C sets, so `should_stop` returns true on the
/// next tick instead of the default disposition killing the capture
/// mid-write.
#[test]
fn sigterm_sets_the_stop_flag() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let stop = install_stop_flag().unwrap();
    assert!(!should_stop(&stop, Duration::ZERO, None));
    // SAFETY: raise() with a handled signal; the handler only sets atomics.
    assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
    assert!(should_stop(&stop, Duration::ZERO, None));
    assert_eq!(stop.first_signal(), Some(libc::SIGTERM));
    assert_eq!(stop.sigint_deliveries(), 0);
}

/// The pause coordinator's cancellation reads the same stop flag
/// the loops poll: an accepted stop cancels a bounded pause cycle
/// instead of sleeping through it.
#[test]
fn pause_cancellation_follows_the_stop_flag() {
    let quiet = SignalState::new();
    assert_eq!(cancelled_by(&quiet)(), Ok(false));
    let interrupted = SignalState::new();
    interrupted.observe(libc::SIGTERM);
    assert_eq!(cancelled_by(&interrupted)(), Ok(true));
}

/// S5/S9 twin: the final stdout report after the stop that ended
/// capture. The observed stop raises the shared cancel flag, so a
/// stalled reader gets a prompt bounded shed — whatever fits is
/// delivered first, the rest drops with counters — instead of a
/// waited-out flush. The shed never fails the flush itself: drops
/// surface through counters, not errors.
#[test]
fn final_stdout_after_a_stop_sheds_a_stalled_reader_with_counters() {
    use crate::sink::SinkWriter;
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    // The loop-ending stop, observed before the final publish.
    let interrupted = SignalState::new();
    interrupted.observe(libc::SIGINT);
    // A stalled reader: fill the pipe, then hold it.
    let (writer, reader) = UnixStream::pair().unwrap();
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    drop(filler);
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.watch_stop(interrupted.stop_token());
    sink.begin_tick(Duration::from_millis(250));
    let payload = vec![8u8; 4096];
    sink.write_all(&payload).unwrap();
    sink.flush().unwrap();
    let drops = sink.take_drops();
    assert_eq!(drops.timeouts, 1);
    assert_eq!(drops.dropped_bytes, payload.len() as u64);
    assert_eq!(
        drops.cancelled_sheds, 1,
        "a stopped final flush must take the cancel path, not the budget path"
    );
    drop(reader);
}

/// Capture stdout construction stays centralized: every production
/// capture sink is built by a watched constructor (wired inside,
/// pinned behaviorally), the capture opener wires what `open`
/// returns, and no raw sink construction remains in this file's
/// production code — a new unwired sink fails these counts. The
/// discovery engine keeps its single direct wiring (it defers
/// remaining frame work on stop; shedding is the sinks' job).
/// Stop tokens flow only from the single stop state: the token
/// type is minted in one place and the state itself is built
/// once. Comment lines are discounted like the architecture
/// guards, so commenting out a call fails instead of passing.
#[test]
fn capture_stdout_construction_stays_watched_and_counted() {
    use crate::test_support::split_sources as ss;
    let count_in = |item: &str, needle: &str| {
        code_lines(ss::item_body("src/run.rs", item))
            .iter()
            .filter(|line| line.contains(needle))
            .count()
    };
    // The two handoff seals build watched stdout sinks; the opener
    // and the trace fallback build watched null sinks.
    for item in [
        "fn seal_owned_handoff_profile",
        "fn seal_owned_handoff_trace",
    ] {
        assert_eq!(
            count_in(item, "watched_stdout_sink("),
            1,
            "seal constructions"
        );
    }
    for item in ["fn open_capture_stdout", "fn seal_owned_handoff_trace"] {
        assert_eq!(
            count_in(item, "watched_null_sink("),
            1,
            "null-fallback constructions"
        );
    }
    absent_elsewhere(
        "watched_stdout_sink(",
        &[
            "fn seal_owned_handoff_profile",
            "fn seal_owned_handoff_trace",
        ],
        "seal constructions",
    );
    absent_elsewhere(
        "watched_null_sink(",
        &["fn open_capture_stdout", "fn seal_owned_handoff_trace"],
        "null-fallback constructions",
    );
    // No raw sink construction survives in production: a bypass
    // mutant adding any of these fails here.
    // No bare sink calls: every `stdout_sink(`/`null_sink(` occurrence
    // sits inside a `watched_` one, so the two totals pin the zero bare
    // remainder (each watched call contributes exactly one raw match).
    ss::assert_count_in_run("stdout_sink(", 2, "watched stdout sinks");
    ss::assert_count_in_run("watched_stdout_sink(", 2, "watched stdout sinks");
    ss::assert_count_in_run("null_sink(", 2, "watched null sinks");
    ss::assert_count_in_run("watched_null_sink(", 2, "watched null sinks");
    ss::assert_absent_in_run("SinkWriter::new(", "raw SinkWriter::new(");
    ss::assert_absent_in_run("sink_on_fd(", "dashboard-only sink_on_fd(");
    ss::assert_absent_in_run("without_flag_change(", "raw without_flag_change(");
    // The opener wires whatever `open` returns with the token it
    // was passed (never unwrapped: sinks hold the token opaquely),
    // and the engine keeps its single direct wiring with the exact
    // shared token. The engine call is a bare statement, so only an
    // exact full line matches it: a dead branch reindents, a comment
    // prefixes, and a fresh flag rewords — all fail. (Every other
    // wiring is a `let` binding whose removal or commenting breaks
    // compilation, or a watched constructor pinned behaviorally.)
    assert_eq!(
        count_in("fn run_loop", "set_cancel_flag("),
        1,
        "direct wirings"
    );
    assert_eq!(
        count_in("fn open_capture_stdout", "watch_stop("),
        1,
        "opener token wiring"
    );
    assert_eq!(
        code_lines(ss::item_body("src/run.rs", "fn run_loop"))
            .iter()
            .filter(|line| {
                line.len() - line.trim_start().len() == 4
                    && line.trim() == "engine.set_cancel_flag(interrupted.stop_token());"
            })
            .count(),
        1,
        "engine wiring as one live statement with the exact shared token"
    );
    absent_elsewhere("set_cancel_flag(", &["fn run_loop"], "direct wirings");
    absent_elsewhere(
        "watch_stop(",
        &["fn open_capture_stdout"],
        "opener token wiring",
    );
    // Tokens originate only in `stop_token` (the struct definition
    // plus its single construction): fabricating one anywhere else
    // in this file fails here, and other modules cannot name the
    // private field at all.
    let _ = ss::item_body("src/run.rs", "struct StopToken");
    assert_eq!(
        count_in("SignalState::stop_token", "StopToken("),
        1,
        "token mint sites"
    );
    absent_elsewhere(
        "StopToken(",
        &["SignalState::stop_token"],
        "token mint sites",
    );
    // Exactly one production stop state exists (the install in
    // `install_stop_flag_for`); the other three constructions are
    // the cfg(test) loop helper and the two cfg(test) token
    // minters, which a production decoy state would push to five.
    for item in [
        "fn install_stop_flag_for",
        "fn run_profile_loop_for_test",
        "fn mint_test_stop_token",
        "fn mint_observable_test_stop",
    ] {
        assert_eq!(
            count_in(item, "SignalState::new()"),
            1,
            "stop-state constructions"
        );
    }
    absent_elsewhere(
        "SignalState::new()",
        &[
            "fn install_stop_flag_for",
            "fn run_profile_loop_for_test",
            "fn mint_test_stop_token",
            "fn mint_observable_test_stop",
        ],
        "stop-state constructions",
    );
}

/// The engine takes the shared stop flag before the capture
/// dispatch, so discovery can see a stop while the capture runs.
/// Wiring moved after the dispatch fails here (moved-late mutant).
#[test]
fn engine_takes_the_stop_flag_before_the_capture_dispatch() {
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn run_loop");
    let wire = body
        .find("engine.set_cancel_flag(interrupted.stop_token());")
        .expect("engine wiring exists");
    let dispatch = body
        .find("let evidence = match kind {")
        .expect("capture dispatch exists");
    assert!(
        wire < dispatch,
        "engine wiring moved after the capture dispatch"
    );
}

/// A stop observed on a capture tick ends the loop by signal —
/// over an already-elapsed duration too — so the terminal path
/// below seals the report for a signal end. No stop, no end.
#[test]
fn capture_end_maps_an_observed_stop_to_a_signal_end() {
    let engine = Engine::empty_for_test();
    let duration = Some(Duration::from_secs(1));
    let interrupted = SignalState::new();
    interrupted.observe(libc::SIGINT);
    for elapsed in [Duration::ZERO, Duration::from_secs(5)] {
        assert!(
            matches!(
                capture_end(&engine, None, &interrupted, elapsed, duration).unwrap(),
                Some(CaptureEnd::Signal)
            ),
            "a stop at elapsed {elapsed:?} must end by signal"
        );
    }
    let quiet = SignalState::new();
    assert!(
        capture_end(&engine, None, &quiet, Duration::ZERO, duration)
            .unwrap()
            .is_none(),
        "no stop and no elapsed duration must not end the loop"
    );
}

/// Reads one signal's current disposition without changing it.
fn signal_disposition(signal: libc::c_int) -> libc::sighandler_t {
    // SAFETY: zeroed sigaction is the documented output buffer, and a
    // null new action reads the current disposition without installing.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    let read = unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) };
    assert_eq!(read, 0, "reading the disposition of signal {signal}");
    current.sa_sigaction
}

/// Sets one signal's disposition to `SIG_DFL` or `SIG_IGN` only.
fn set_disposition(signal: libc::c_int, disposition: libc::sighandler_t) {
    // SAFETY: zeroed sigaction with an empty mask and no flags, naming
    // only the default or ignore disposition for a valid signal.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = disposition;
    let installed = unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) };
    assert_eq!(installed, 0, "setting signal {signal} to {disposition}");
}

/// Restores a saved disposition when the scope ends, even on failure,
/// so one signal test cannot poison the next. The whole `sigaction` is
/// saved — handler, mask and flags — so the restore is exact
/// (PD-T7-M5). Best effort: a restore failure must not panic from
/// `Drop`.
struct RestoreDisposition {
    signal: libc::c_int,
    previous: libc::sigaction,
}

impl RestoreDisposition {
    fn save(signal: libc::c_int) -> Self {
        Self {
            signal,
            previous: full_sigaction(signal),
        }
    }
}

impl Drop for RestoreDisposition {
    fn drop(&mut self) {
        // SAFETY: the saved action came from a live `sigaction` read of
        // the same signal.
        unsafe {
            libc::sigaction(self.signal, &self.previous, std::ptr::null_mut());
        }
    }
}

fn full_sigaction(signal: libc::c_int) -> libc::sigaction {
    // SAFETY: as in `signal_disposition`: a read-only query.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    let read = unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) };
    assert_eq!(read, 0, "reading the disposition of signal {signal}");
    current
}

/// PD-T7-M5: the guard restores the whole saved `sigaction` — handler,
/// mask and flags — not the handler alone with a zeroed mask/flags.
#[test]
fn restore_disposition_restores_the_whole_saved_sigaction() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // SIGUSR2: no p11scope path installs or reads it.
    let signal = libc::SIGUSR2;
    let original = full_sigaction(signal);
    // SAFETY: a valid ignore action with one mask bit and SA_RESTART.
    let mut custom: libc::sigaction = unsafe { std::mem::zeroed() };
    custom.sa_sigaction = libc::SIG_IGN;
    custom.sa_flags = libc::SA_RESTART;
    unsafe {
        libc::sigemptyset(&mut custom.sa_mask);
        libc::sigaddset(&mut custom.sa_mask, libc::SIGUSR1);
        assert_eq!(libc::sigaction(signal, &custom, std::ptr::null_mut()), 0);
    }
    {
        let _restore = RestoreDisposition::save(signal);
        set_disposition(signal, libc::SIG_DFL);
    }
    let restored = full_sigaction(signal);
    // SAFETY: put the test process back exactly as it was.
    unsafe {
        libc::sigaction(signal, &original, std::ptr::null_mut());
    }
    assert_eq!(restored.sa_sigaction, libc::SIG_IGN);
    assert_ne!(restored.sa_flags & libc::SA_RESTART, 0, "flags dropped");
    assert_eq!(
        unsafe { libc::sigismember(&restored.sa_mask, libc::SIGUSR1) },
        1,
        "mask dropped"
    );
}

/// One full `/proc/<pid>/status` signal mask (`SigCgt`, `SigIgn`).
fn signal_mask(pid: &str, field: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .unwrap_or_else(|| panic!("/proc/{pid}/status has no {field}"));
    u64::from_str_radix(mask.trim(), 16).unwrap()
}

/// Whether this process currently ignores SIGHUP, via `/proc`.
fn sighup_ignored_in_own_status() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .expect("/proc/self/status has no SigIgn");
    u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << (libc::SIGHUP - 1)) != 0
}

/// F-T4-4: a real SIGHUP (raised in-process after the handler is
/// installed) stops a capture through exactly the SIGTERM path: the
/// same recorded identity, the same forwarded signal, the same exit
/// status — and a child the pause holds stopped is resumed first, so
/// it dies by the forwarded SIGTERM (143) instead of stranding in T
/// or burning grace into SIGKILL (137).
#[test]
fn sighup_stops_the_capture_like_sigterm_and_resumes_a_held_child() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // Never depend on the runner's inherited dispositions: the suite
    // itself may run under a SIGHUP-ignoring parent. Only an ignore is
    // reset — signal_hook installs its OS handler once per process, so
    // a raw reset to default after another test installed would
    // silently disarm the hangup while the registry still claims it.
    if signal_disposition(libc::SIGHUP) == libc::SIG_IGN {
        set_disposition(libc::SIGHUP, libc::SIG_DFL);
    }
    let stop = install_stop_flag().unwrap();
    let caught = signal_disposition(libc::SIGHUP);
    assert!(
        caught != libc::SIG_DFL && caught != libc::SIG_IGN,
        "SIGHUP must be caught before a real hangup is raised at this process"
    );
    assert!(!should_stop(&stop, Duration::ZERO, None));
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut child = spawn(sleeper, &[]);
    child.release().unwrap();
    // SAFETY: signals the exact owned child only, never this process
    // group; the hangup below goes to this thread via raise().
    unsafe { libc::kill(child.pid() as libc::pid_t, libc::SIGSTOP) };
    wait_until(
        || child_is_stopped(child.pid()),
        "the fixture child never entered the stopped state",
    );
    // SAFETY: raise() with a handled signal; the handler only sets atomics.
    assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
    assert!(should_stop(&stop, Duration::ZERO, None));
    assert_eq!(stop.first_signal(), Some(libc::SIGTERM));
    assert_eq!(stop.sigint_deliveries(), 0);
    assert!(stop.cancel_flag().load(Ordering::SeqCst));
    assert_eq!(
        settle_after_signal_with_grace(&mut child, &stop, Duration::from_millis(300)).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
    assert!(child.is_reaped());
}

/// F-T4-4: the hangup-install decision installs over the default
/// disposition and preserves an inherited ignore. Pure, so no real
/// hangup is needed.
#[test]
fn hangup_handler_installs_over_the_default_disposition_only() {
    assert!(should_install_hangup_handler(libc::SIG_DFL));
    assert!(!should_install_hangup_handler(libc::SIG_IGN));
}

/// F-T4-4: an inherited SIGHUP ignore (`nohup`) survives the stop-flag
/// install: the hangup handler is installed only over the default
/// disposition, so the capture keeps running after logout. No real
/// hangup is sent; the disposition is read back directly.
#[test]
fn inherited_sighup_ignore_survives_stop_flag_install() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let _restore = RestoreDisposition::save(libc::SIGHUP);
    set_disposition(libc::SIGHUP, libc::SIG_IGN);
    let _stop = install_stop_flag().unwrap();
    assert_eq!(
        signal_disposition(libc::SIGHUP),
        libc::SIG_IGN,
        "installing the stop flag must not replace an inherited SIGHUP ignore"
    );
    assert!(
        sighup_ignored_in_own_status(),
        "SigIgn lost the SIGHUP bit across the stop-flag install"
    );
}

/// The capture twin of the inventory #11 test: a failed
/// stop-handler registration fails startup with a named error,
/// never a silent drop. An invalid signal stands in for an
/// uninstallable one.
#[test]
fn install_stop_flag_names_a_failed_handler_registration() {
    let error = match install_stop_flag_for(&[-1]) {
        Ok(_) => panic!("installing a handler for an invalid signal must fail"),
        Err(error) => error,
    };
    let text = format!("{error:#}");
    assert!(text.contains("installing handler for signal -1"), "{text}");
}

/// Audit test 4: the inventory twin — an inherited SIGHUP ignore
/// survives the inventory stop-flag install, so `nohup p11scope
/// inventory ... &` keeps going after logout. A real hangup is
/// then ignored by the kernel and the run is not stopped.
#[test]
fn inventory_stop_flag_preserves_an_inherited_sighup_ignore() {
    let _signal_guard = ACTUAL_SIGNAL_TEST.lock().unwrap();
    let _restore = RestoreDisposition::save(libc::SIGHUP);
    set_disposition(libc::SIGHUP, libc::SIG_IGN);
    let flag = crate::inventory_dashboard::StopFlag::install().unwrap();
    assert_eq!(
        signal_disposition(libc::SIGHUP),
        libc::SIG_IGN,
        "installing the inventory stop flag must not replace an inherited SIGHUP ignore"
    );
    assert!(
        sighup_ignored_in_own_status(),
        "SigIgn lost the SIGHUP bit across the inventory stop-flag install"
    );
    // SAFETY: SIGHUP is ignored; the delivery is a no-op.
    assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
    assert!(
        !flag.stopped(),
        "an ignored hangup must not stop the inventory run"
    );
}

/// #6: `note_outputs_attempted` answers whether a stop was already
/// counted — the detach hint reads `again` after a counted stop
/// and `twice` after a `--duration` end. The whole body runs in an
/// isolated child through the shared helper: an armed, counted
/// flag must never linger in the suite process, where a stray
/// hangup would exit it at once.
#[test]
fn note_outputs_attempted_reports_a_previously_counted_stop() {
    const TEST: &str = "run::tests::note_outputs_attempted_reports_a_previously_counted_stop";
    if !crate::test_support::isolation::enter(TEST, "note-counted-stop") {
        return;
    }
    // A duration end counts no stop: the hint reads `twice`. No
    // handlers installed, no signals raised.
    let fresh = crate::inventory_dashboard::StopFlag::test_without_handlers();
    assert!(!fresh.note_outputs_attempted());
    // A counted stop reads `again`.
    let flag = crate::inventory_dashboard::StopFlag::install().unwrap();
    // SAFETY: raising a signal whose handler is installed.
    unsafe { libc::raise(libc::SIGINT) };
    assert!(flag.stopped());
    assert!(flag.note_outputs_attempted());
}

/// F-T4-5: the owned command starts with SIGPIPE at its default. The
/// Rust runtime ignores SIGPIPE and an ignored disposition survives
/// `execve`, so without the reset the observed program sees EPIPE
/// errors instead of dying by SIGPIPE (and a shell cannot un-ignore
/// it) — unlike the same command under `std::process::Command`.
#[test]
fn owned_command_starts_with_default_sigpipe() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut child = spawn(sleeper, &[]);
    child.release().unwrap();
    assert_eq!(
        signal_mask(&child.pid().to_string(), "SigIgn") & (1 << (libc::SIGPIPE - 1)),
        0,
        "the owned command inherited the observer's ignored SIGPIPE"
    );
    child.terminate_and_reap().unwrap();
}

/// Clears the captured startup dispositions when the scope ends, even
/// on failure, so one fidelity test cannot poison the next.
struct ClearStartupDispositions;

impl Drop for ClearStartupDispositions {
    fn drop(&mut self) {
        clear_startup_signal_dispositions_for_test();
    }
}

/// Fidelity rule: the owned command inherits exactly the dispositions
/// p11scope itself inherited for every signal p11scope changes. Under
/// an observer started with SIGHUP and SIGINT ignored, both stay
/// ignored in the child; started normally, none are. SIGPIPE is the
/// exception: it always resets to the default, matching
/// `std::process::Command`. The stop-flag install itself is not run
/// here: the child reads only the captured startup state.
#[test]
fn owned_command_inherits_ignored_stop_dispositions() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let _restore_int = RestoreDisposition::save(libc::SIGINT);
    let _restore_hup = RestoreDisposition::save(libc::SIGHUP);
    let _clear_store = ClearStartupDispositions;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();

    // An observer started with SIGHUP and SIGINT ignored.
    set_disposition(libc::SIGINT, libc::SIG_IGN);
    set_disposition(libc::SIGHUP, libc::SIG_IGN);
    capture_startup_signal_dispositions();
    let mut ignored = spawn(sleeper, &[]);
    ignored.release().unwrap();
    let ignored_mask = signal_mask(&ignored.pid().to_string(), "SigIgn");
    assert_eq!(
        ignored_mask & (1 << (libc::SIGINT - 1)),
        1 << (libc::SIGINT - 1),
        "the owned command lost the observer's inherited SIGINT ignore"
    );
    assert_eq!(
        ignored_mask & (1 << (libc::SIGHUP - 1)),
        1 << (libc::SIGHUP - 1),
        "the owned command lost the observer's inherited SIGHUP ignore"
    );
    assert_eq!(
        ignored_mask & (1 << (libc::SIGTERM - 1)),
        0,
        "the owned command ignores SIGTERM it did not inherit ignored"
    );
    assert_eq!(
        ignored_mask & (1 << (libc::SIGPIPE - 1)),
        0,
        "SIGPIPE must reset to default even under an ignoring observer"
    );
    ignored.terminate_and_reap().unwrap();

    // The same child started normally: nothing ignored.
    set_disposition(libc::SIGINT, libc::SIG_DFL);
    set_disposition(libc::SIGHUP, libc::SIG_DFL);
    capture_startup_signal_dispositions();
    let mut normal = spawn(sleeper, &[]);
    normal.release().unwrap();
    let normal_mask = signal_mask(&normal.pid().to_string(), "SigIgn");
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGPIPE] {
        assert_eq!(
            normal_mask & (1 << (signal - 1)),
            0,
            "the normally started command ignores signal {signal}"
        );
    }
    normal.terminate_and_reap().unwrap();
}

/// Raw `sigaction` write for the forked fidelity observer, which must
/// not panic: sets one signal to `SIG_DFL` or `SIG_IGN`, reporting
/// success.
fn try_set_disposition(signal: libc::c_int, disposition: libc::sighandler_t) -> bool {
    // SAFETY: zeroed sigaction with an empty mask and no flags, naming
    // only the default or ignore disposition for a valid signal.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = disposition;
    unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) == 0 }
}

/// Raw `sigaction` read for the forked fidelity observer: one signal's
/// current disposition, or `None` when unreadable.
fn try_signal_disposition(signal: libc::c_int) -> Option<libc::sighandler_t> {
    // SAFETY: zeroed sigaction is the documented output buffer, and a
    // null new action reads the current disposition without installing.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) } != 0 {
        return None;
    }
    Some(current.sa_sigaction)
}

/// One `/proc/<pid>/status` signal mask for the forked fidelity
/// observer, or `None` when the process is gone or the field is
/// unreadable.
fn try_signal_mask(pid: u32, field: &str) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))?;
    u64::from_str_radix(mask.trim(), 16).ok()
}

/// Best-effort pipe write for the forked fidelity observer: raw `write`
/// on the borrowed descriptor, so no `File` borrow crosses the exit
/// closures. Short writes and errors are ignored — the exit code alone
/// fails the test; the report only carries diagnostics.
fn observer_write(fd: libc::c_int, bytes: &[u8]) {
    let mut written = 0;
    while written < bytes.len() {
        // SAFETY: fd is the live pipe writer; the slice pointer and
        // length name the unwritten tail.
        let done =
            unsafe { libc::write(fd, bytes[written..].as_ptr().cast(), bytes.len() - written) };
        if done <= 0 {
            break;
        }
        written += done as usize;
    }
}

/// Session-leader wait for the forked fidelity observer: true once the
/// pre-exec child has run `setsid` (after restoring its dispositions),
/// false on a 2 s deadline.
fn try_wait_for_session_leader(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    // SAFETY: getsid with a pid only.
    while unsafe { libc::getsid(pid as libc::pid_t) } != pid as libc::pid_t {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

/// The isolated observer's stand-in caught handler. `signal_hook`
/// installs its trampoline once per signal per process: when the test
/// binary already owns a signal, the fork child's `install_stop_flag`
/// only appends a registry action and the OS disposition stays as the
/// child set it. The child then pins this empty handler instead, so the
/// observer's spawn-time dispositions are deterministic (caught) in
/// every suite order. Nothing is ever delivered to it.
extern "C" fn isolated_observer_caught_shim(_signal: libc::c_int) {}

/// Pins the caught shim above on one signal for the forked fidelity
/// observer, reporting success.
fn pin_caught_shim(signal: libc::c_int) -> bool {
    // SAFETY: zeroed sigaction with an empty mask and no flags, naming
    // the empty shim for a valid signal.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = isolated_observer_caught_shim as *const () as libc::sighandler_t;
    unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) == 0 }
}

/// Close every descriptor a raw fork of this multi-threaded test binary
/// inherited but stdio and the report pipe (DR-RUN-FD): a sibling test's
/// descriptors, an OwnedChild handoff pipe in flight included, would
/// otherwise stay open for as long as the fork child runs.
fn close_inherited_in_test_fork(writer: &File) {
    // SAFETY: called first in the fork child; raw syscalls on stack data.
    if let Err(errno) = unsafe { close_inherited_descriptors([writer.as_raw_fd()], true) } {
        // SAFETY: _exit runs no destructors and flushes nothing.
        unsafe { libc::_exit(100 + errno.clamp(0, 27)) };
    }
}

/// One isolated fidelity observer (G7): `phase` 1 plays an observer
/// started with every stop signal ignored, `phase` 2 one started
/// normally. Panic-free by construction like
/// `sigkill_probe_intermediate`: this runs in a fork child that shares
/// the test binary's address space, so every failure writes one
/// diagnostic line and exits with a distinct code instead of unwinding
/// into the harness. Exit 0 with the `OK` line on success; 11-19 fail
/// phase 1, 21-29 phase 2.
fn isolated_fidelity_observer(writer: File, sleeper: &Path, phase: u8) -> ! {
    use std::os::fd::AsRawFd as _;

    let fd = writer.as_raw_fd();
    let exit = |code: i32| -> ! {
        // SAFETY: _exit runs no destructors and flushes nothing.
        unsafe { libc::_exit(code) };
    };
    let fail = |code: i32, message: String| -> ! {
        observer_write(fd, message.as_bytes());
        exit(code);
    };
    // Each phase runs in its own fork child, which installs exactly
    // once: a caught disposition at entry means the test binary's
    // registry already owns that signal (only `signal_hook` installs
    // caught handlers in the test binary), so this child's install is
    // an OS no-op there by registry design and the shim below stands
    // in. Otherwise the install must take visibly — that strict check
    // is what would catch an install regression.
    let entry_caught = |signal: libc::c_int| {
        try_signal_disposition(signal)
            .is_some_and(|disposition| disposition != libc::SIG_DFL && disposition != libc::SIG_IGN)
    };
    let inherited = [
        entry_caught(libc::SIGINT),
        entry_caught(libc::SIGTERM),
        entry_caught(libc::SIGHUP),
    ];
    let stop_bits =
        (1u64 << (libc::SIGINT - 1)) | (1u64 << (libc::SIGTERM - 1)) | (1u64 << (libc::SIGHUP - 1));
    // Phase setup: the startup dispositions to capture, and whether the
    // spawned child must restore them ignored (phase 1) or all-default
    // (phase 2).
    let ignored = phase == 1;
    let (setup, base) = if ignored {
        (libc::SIG_IGN, 10)
    } else {
        (libc::SIG_DFL, 20)
    };
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        if !try_set_disposition(signal, setup) {
            fail(
                base + 1,
                format!("phase{phase}: cannot set signal {signal}\n"),
            );
        }
    }
    capture_startup_signal_dispositions();
    if install_stop_flag().is_err() {
        fail(
            base + 2,
            format!("phase{phase}: installing the stop flag failed\n"),
        );
    }
    // The test's premise: current dispositions at spawn differ from the
    // captured startup state (caught vs ignored in phase 1, caught vs
    // default in phase 2), so the spawn below tells restoring the
    // capture from rereading current state. HUP in phase 1 is the
    // exception the install guarantees: it always skips an ignore.
    let mut shimmed = Vec::new();
    for (index, signal) in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP]
        .into_iter()
        .enumerate()
    {
        if ignored && signal == libc::SIGHUP {
            if try_signal_disposition(signal) != Some(libc::SIG_IGN) {
                fail(
                    base + 3,
                    format!("phase{phase}: the install replaced the HUP ignore\n"),
                );
            }
            continue;
        }
        if !inherited[index] {
            let current = try_signal_disposition(signal);
            let caught = current.is_some_and(|disposition| {
                disposition != libc::SIG_DFL && disposition != libc::SIG_IGN
            });
            if !caught {
                fail(
                    base + 3,
                    format!("phase{phase}: premise broken for signal {signal}: {current:?}\n"),
                );
            }
        } else if !pin_caught_shim(signal) {
            fail(
                base + 3,
                format!("phase{phase}: cannot shim signal {signal}\n"),
            );
        } else {
            shimmed.push(signal.to_string());
        }
    }
    if !shimmed.is_empty() {
        observer_write(
            fd,
            format!(
                "phase{phase}: shimmed signals {} (test binary owns them)\n",
                shimmed.join(",")
            )
            .as_bytes(),
        );
    }
    let mut child = match OwnedChild::spawn(OsString::from(sleeper.as_os_str()), Vec::new()) {
        Ok(child) => child,
        Err(error) => fail(base + 4, format!("phase{phase}: spawn failed: {error}\n")),
    };
    if !try_wait_for_session_leader(child.pid()) {
        fail(
            base + 5,
            format!("phase{phase}: the pre-exec child never led its session\n"),
        );
    }
    // Pre-exec the child has restored the capture but not exec'd: the
    // stop bits are ignored (phase 1) or clear (phase 2), and no stop
    // handler may be caught in either phase.
    let pre_ign = try_signal_mask(child.pid(), "SigIgn");
    let pre_cgt = try_signal_mask(child.pid(), "SigCgt");
    let pre_ok = match (pre_ign, pre_cgt) {
        (Some(ign), Some(cgt)) if cgt & stop_bits == 0 => {
            if ignored {
                ign & stop_bits == stop_bits
            } else {
                ign & stop_bits == 0
            }
        }
        _ => false,
    };
    if !pre_ok {
        fail(
            base + 6,
            format!("phase{phase}: pre-exec SigIgn={pre_ign:?} SigCgt={pre_cgt:?}\n"),
        );
    }
    if child.release().is_err() {
        fail(
            base + 7,
            format!("phase{phase}: releasing the child failed\n"),
        );
    }
    let post_ign = try_signal_mask(child.pid(), "SigIgn");
    let post_cgt = try_signal_mask(child.pid(), "SigCgt");
    let post_ok = match (post_ign, post_cgt) {
        (Some(ign), Some(cgt)) if cgt & stop_bits == 0 => {
            if ignored {
                ign & stop_bits == stop_bits
            } else {
                ign & stop_bits == 0
            }
        }
        _ => false,
    };
    if !post_ok {
        fail(
            base + 8,
            format!("phase{phase}: post-exec SigIgn={post_ign:?} SigCgt={post_cgt:?}\n"),
        );
    }
    if ignored {
        // This sleeper ignores SIGTERM by design under test: SIGKILL it
        // rather than burning the 5 s SIGTERM grace in cleanup.
        if child.pin().send_signal(libc::SIGKILL).is_err() || child.terminate_and_reap().is_err() {
            fail(
                base + 9,
                format!("phase{phase}: reaping the child failed\n"),
            );
        }
        observer_write(
            fd,
            b"OK phase1: ignored stops restored pre-exec and post-exec\n",
        );
    } else {
        if child.terminate_and_reap().is_err() {
            fail(
                base + 9,
                format!("phase{phase}: reaping the child failed\n"),
            );
        }
        observer_write(
            fd,
            b"OK phase2: normal dispositions all clear pre-exec and post-exec\n",
        );
    }
    exit(0)
}

/// G7: the owned command restores the captured startup ignores through
/// the stop-flag install. The in-process fidelity test omits the install
/// and never sets SIGTERM-ignore, so it cannot distinguish restoring
/// captured startup state from rereading unchanged current dispositions.
/// One fork child per phase plays the observer in isolation — ignored
/// stops (phase 1) or normal dispositions (phase 2), capture, install,
/// spawn — while this process only reaps and reports, so the test
/// binary's dispositions and the `signal_hook` registry are never
/// disturbed (pinned by the unchanged-disposition assertions).
#[test]
fn owned_command_restores_captured_ignores_through_the_stop_flag_install() {
    use std::io::Read as _;

    let _signal_guard = ActualSignalTestGuard::hold();
    let own_before = [
        signal_disposition(libc::SIGINT),
        signal_disposition(libc::SIGTERM),
        signal_disposition(libc::SIGHUP),
    ];
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut reports = String::new();
    for phase in [1u8, 2u8] {
        let (mut reader, writer) = pipe_pair();
        // SAFETY: fork in a test thread holding the signal-test mutex,
        // so no other thread is inside the `signal_hook` registry the
        // child re-registers with; the child never touches a
        // test-harness lock and exits via _exit on every path.
        let observer = unsafe { libc::fork() };
        assert!(observer >= 0, "forking the isolated observer");
        if observer == 0 {
            drop(reader);
            close_inherited_in_test_fork(&writer);
            isolated_fidelity_observer(writer, &sleeper, phase);
        }
        drop(writer);
        // Bounded reap: a wedged observer fails the test instead of
        // hanging the suite.
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            let mut status = 0;
            // SAFETY: observer names the direct fork child; status is a
            // live out-param; WNOWAIT-free WNOHANG only polls.
            let waited = unsafe { libc::waitpid(observer, &mut status, libc::WNOHANG) };
            assert!(
                waited >= 0,
                "reaping the isolated observer: {}",
                io::Error::last_os_error()
            );
            if waited == observer {
                break status;
            }
            if Instant::now() >= deadline {
                // SAFETY: signaling the exact observer only, then reaping it.
                unsafe {
                    libc::kill(observer, libc::SIGKILL);
                }
                reap_blocking(observer);
                panic!("the isolated observer wedged; SIGKILLed after 60 s");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let mut report = Vec::new();
        reader
            .read_to_end(&mut report)
            .expect("reading the observer report");
        let report = String::from_utf8_lossy(&report);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the phase{phase} observer failed with status {status:#x}: {report}"
        );
        reports.push_str(&report);
    }
    assert!(
        reports.contains("OK phase1") && reports.contains("OK phase2"),
        "the isolated observers exited 0 without both phase reports: {reports:?}"
    );
    let own_after = [
        signal_disposition(libc::SIGINT),
        signal_disposition(libc::SIGTERM),
        signal_disposition(libc::SIGHUP),
    ];
    assert_eq!(
        own_after, own_before,
        "the isolated observers disturbed the test binary's dispositions"
    );
}

/// Env plumbing for the fresh-registry G7 pin (C2): the parent test
/// below re-execs the test binary with the observer entry filter plus
/// these variables, one run per phase.
const G7_OBSERVER_PHASE_ENV: &str = "P11SCOPE_G7_OBSERVER_PHASE";
const G7_SLEEPER_ENV: &str = "P11SCOPE_G7_SLEEPER";

/// Hidden entry point for the fresh-registry observer (C2): a no-op
/// pass in the normal suite, and one isolated observer run — the shared
/// `isolated_fidelity_observer` flow — when the parent test below
/// re-execs this binary with `P11SCOPE_G7_OBSERVER_PHASE` set. The
/// re-exec is the pin: the new process starts with an empty
/// `signal_hook` registry no suite order can pollute, so the install
/// always takes visibly and a recapture-after-registration regression
/// misreads caught dispositions here in every order. The inherited OS
/// dispositions are reset first so the observer takes its strict path
/// (no shim); the observer itself still sets every phase disposition.
#[test]
fn g7_fresh_registry_observer_entry() {
    use std::io::Read as _;

    let Ok(phase_text) = std::env::var(G7_OBSERVER_PHASE_ENV) else {
        return;
    };
    let phase: u8 = phase_text
        .parse()
        .expect("P11SCOPE_G7_OBSERVER_PHASE names phase 1 or 2");
    assert!(
        phase == 1 || phase == 2,
        "P11SCOPE_G7_OBSERVER_PHASE names phase 1 or 2, got {phase_text:?}"
    );
    let sleeper =
        std::env::var(G7_SLEEPER_ENV).expect("P11SCOPE_G7_SLEEPER names the sleeper binary");
    let _signal_guard = ActualSignalTestGuard::hold();
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        set_disposition(signal, libc::SIG_DFL);
    }
    let (mut reader, writer) = pipe_pair();
    // SAFETY: fork in a process running only this test, holding the
    // signal-test mutex; the child never touches a harness lock and
    // exits via _exit on every path.
    let observer = unsafe { libc::fork() };
    assert!(observer >= 0, "forking the fresh-registry observer");
    if observer == 0 {
        drop(reader);
        close_inherited_in_test_fork(&writer);
        isolated_fidelity_observer(writer, std::path::Path::new(&sleeper), phase);
    }
    drop(writer);
    // Blocking reap: the parent bounds THIS process (60 s, then kill),
    // so a wedged grandchild still fails the suite instead of hanging
    // it — one bound, at the outermost layer.
    let mut status = 0;
    // SAFETY: observer names the direct fork child; status is a live
    // out-param.
    let waited = unsafe { libc::waitpid(observer, &mut status, 0) };
    assert_eq!(waited, observer, "reaping the fresh-registry observer");
    let mut report = Vec::new();
    reader
        .read_to_end(&mut report)
        .expect("reading the observer report");
    let report = String::from_utf8_lossy(&report);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "the phase{phase} observer failed with status {status:#x}: {report}"
    );
    assert!(
        report.contains("OK phase"),
        "the phase{phase} observer exited 0 without its phase report: {report:?}"
    );
    println!("FRESH-REGISTRY OK phase{phase}: {}", report.trim());
}

/// C2: install-through-capture pinned in a fresh registry. The
/// fork-child G7 test above cannot pin this in a polluted suite order:
/// when the test binary already owns the signals, the child's install
/// is an OS no-op against the inherited registry, so a regression that
/// recaptures startup dispositions after registration still reads the
/// IGN dispositions the test set and passes. This test instead re-execs
/// the test binary once per phase — capture, install, spawn, both mask
/// windows — in a process whose registry is empty by construction, and
/// the strict "1 passed" assertion proves each run executed exactly the
/// observer entry (a filter collision would run extra tests and fail
/// loudly rather than silently pollute the registry).
#[test]
fn install_through_capture_pins_in_a_fresh_registry() {
    use std::process::Stdio;

    let _signal_guard = ActualSignalTestGuard::hold();
    let own_before = [
        signal_disposition(libc::SIGINT),
        signal_disposition(libc::SIGTERM),
        signal_disposition(libc::SIGHUP),
    ];
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let test_binary = std::env::current_exe().expect("locating the test binary");
    for phase in [1u8, 2u8] {
        let mut child = std::process::Command::new(&test_binary)
            .arg("--nocapture")
            .arg("g7_fresh_registry_observer_entry")
            .env(G7_OBSERVER_PHASE_ENV, phase.to_string())
            .env(G7_SLEEPER_ENV, &sleeper)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .die_with_parent()
            .spawn()
            .expect("spawning the fresh-registry observer run");
        // Bounded wait mirroring the fork-child reap: a wedged run
        // fails the test instead of hanging the suite.
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().expect("polling the observer run") {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().expect("killing the wedged observer run");
                child.wait().expect("reaping the wedged observer run");
                panic!("the phase{phase} observer run wedged; SIGKILLed after 60 s");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let output = child.wait_with_output().expect("reading the observer run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            status.success(),
            "the phase{phase} observer run failed with status {status}: {stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("test result: ok. 1 passed"),
            "the phase{phase} run must execute exactly the observer entry: {stdout}\n{stderr}"
        );
        assert!(
            stdout.contains(&format!("FRESH-REGISTRY OK phase{phase}")),
            "the phase{phase} run exited 0 without its observer report: {stdout}\n{stderr}"
        );
    }
    let own_after = [
        signal_disposition(libc::SIGINT),
        signal_disposition(libc::SIGTERM),
        signal_disposition(libc::SIGHUP),
    ];
    assert_eq!(
        own_after, own_before,
        "the fresh-registry observer runs disturbed the test binary's dispositions"
    );
}

/// The fork child drops the observer's hangup handler before it becomes
/// a session leader: until it execs it must neither run the handler nor
/// swallow a hangup meant to end it. The command then starts with
/// SIGHUP at its default, like every other stop signal.
#[test]
fn the_pre_exec_child_does_not_inherit_the_observer_hangup_handler() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // As in the hangup stop test: reset only an ignore, never disarm
    // an already-installed handler behind the registry's back.
    if signal_disposition(libc::SIGHUP) == libc::SIG_IGN {
        set_disposition(libc::SIGHUP, libc::SIG_DFL);
    }
    let _stop = install_stop_flag().unwrap();
    let caught = signal_disposition(libc::SIGHUP);
    assert!(
        caught != libc::SIG_DFL && caught != libc::SIG_IGN,
        "the observer must catch SIGHUP for this fixture"
    );
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut child = spawn(sleeper.to_str().unwrap(), &[]);
    wait_for_session_leader(&child);
    let pid = child.pid().to_string();
    assert_eq!(
        signal_mask(&pid, "SigCgt") & (1 << (libc::SIGHUP - 1)),
        0,
        "the pre-exec child still runs the observer's hangup handler"
    );
    child.release().unwrap();
    assert_eq!(
        signal_mask(&pid, "SigCgt") & (1 << (libc::SIGHUP - 1)),
        0,
        "the command catches SIGHUP"
    );
    assert_eq!(
        signal_mask(&pid, "SigIgn") & (1 << (libc::SIGHUP - 1)),
        0,
        "the command ignores SIGHUP"
    );
    assert_eq!(child.terminate_and_reap().unwrap(), 128 + libc::SIGTERM);
}

/// Best-effort restore of the child-subreaper flag. Only the SIGKILL
/// probe below sets it, and only while holding the signal-test mutex.
struct SubreaperGuard;

/// Kills and reaps one test-owned process on drop unless disarmed,
/// so a failing assertion (a panic) can never leave a fixture behind.
/// The reap is bounded: a pid that is not (or no longer) this
/// process's child is still killed, then left to its own parent.
struct ChildKillGuard {
    pid: Option<libc::pid_t>,
}

impl ChildKillGuard {
    fn new(pid: libc::pid_t) -> Self {
        Self { pid: Some(pid) }
    }

    fn disarm(&mut self) {
        self.pid = None;
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let Some(pid) = self.pid.take() else {
            return;
        };
        // SAFETY: signals and waits on the exact guarded pid only.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut status = 0;
            // SAFETY: status is a live out-param.
            let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if waited == pid
                || (waited < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR))
            {
                return;
            }
            if Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn child_kill_guard_kills_and_reaps_on_panic() {
    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = ChildKillGuard::new(pid);
        panic!("a failing probe assertion");
    }));
    assert!(unwound.is_err());
    let mut status = 0;
    // SAFETY: status is a live out-param.
    let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1, "the guard must have reaped the child");
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
    drop(child);
}

#[test]
fn child_kill_guard_leaves_a_disarmed_child_alone() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    let mut guard = ChildKillGuard::new(pid);
    guard.disarm();
    drop(guard);
    assert!(
        child.try_wait().unwrap().is_none(),
        "a disarmed guard kills nothing"
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

impl Drop for SubreaperGuard {
    fn drop(&mut self) {
        // SAFETY: prctl with only integer arguments.
        unsafe {
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0);
        }
    }
}

/// One `/proc/<pid>/stat` state letter, or `None` once the pid is gone.
fn child_stat_state(pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.split(' ').nth(2)?.chars().next()
}

/// Reaps a direct child, blocking. The caller guarantees the child is
/// already dead or has an unstoppable signal pending.
fn reap_blocking(pid: libc::pid_t) -> i32 {
    let mut status = 0;
    loop {
        // SAFETY: pid names a direct child; status is a live out-param.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited == pid {
            return status;
        }
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EINTR),
            "reaping pid {pid} failed"
        );
    }
}

/// The SIGKILL probe's intermediate parent. Panic-free by construction:
/// this runs in a fork child that shares the test binary's address
/// space, so every failure exits with a distinct code instead of
/// unwinding into the harness. Diverges (until SIGKILLed) on success.
fn sigkill_probe_intermediate(mut writer: File, sleeper: &Path, test_pid: libc::pid_t) -> ! {
    let exit = |code: i32| -> ! {
        // SAFETY: _exit runs no destructors and flushes nothing.
        unsafe { libc::_exit(code) };
    };
    // Die with the test: a killed test binary must not leave this
    // intermediate paused forever, holding the sleeper stopped where
    // its alarm can never fire. The getppid check closes the race
    // with a test that died before the prctl.
    // SAFETY: prctl and getppid with only integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) } != 0 {
        exit(10);
    }
    if unsafe { libc::getppid() } != test_pid {
        exit(10);
    }
    // As a release build spawns: this probe observes production
    // parent-death behaviour, which the test-only signal would change.
    let mut child = match super::spawn_with_production_parent_death(
        OsString::from(sleeper.as_os_str()),
        Vec::new(),
    ) {
        Ok(child) => child,
        Err(_) => exit(11),
    };
    if child.release().is_err() {
        exit(12);
    }
    if child.pin().send_signal(libc::SIGSTOP).is_err() {
        exit(13);
    }
    let pidfd = match child.pin().pidfd() {
        Ok(pidfd) => pidfd,
        Err(_) => exit(14),
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while !original_child_is_stopped(pidfd) {
        if Instant::now() >= deadline {
            exit(15);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let pid = child.pid().to_ne_bytes();
    if writer.write_all(&pid).is_err() {
        exit(16);
    }
    loop {
        // SAFETY: pause waits for a signal; the parent SIGKILLs us.
        unsafe { libc::pause() };
    }
}

/// F-T4-4 observation: what happens to a stopped owned child when the
/// observer dies by SIGKILL. A forked intermediate plays the observer —
/// it spawns, releases, and stops a sleeper in its own session, reports
/// its pid, then waits to be SIGKILLed — while this process, briefly a
/// subreaper, reaps the orphan and records that the SIGCONT
/// parent-death signal resumes it instead of stranding it in T.
#[test]
fn sigkill_of_the_observer_resumes_a_stopped_owned_child() {
    use std::io::Read as _;

    let _signal_guard = ActualSignalTestGuard::hold();
    // SAFETY: prctl with only integer arguments.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        0,
        "this probe needs the subreaper flag to reap the orphan"
    );
    let _subreaper = SubreaperGuard;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_bounded_sleeper(fixture_dir.path(), 120);
    let (reader, writer) = pipe_pair();
    // SAFETY: getpid has no arguments.
    let test_pid = unsafe { libc::getpid() };
    // SAFETY: fork in a test thread; the child never touches a lock
    // (spawn takes none) and exits via _exit on every failure path.
    let parent = unsafe { libc::fork() };
    assert!(parent >= 0, "forking the probe intermediate");
    if parent == 0 {
        drop(reader);
        close_inherited_in_test_fork(&writer);
        sigkill_probe_intermediate(writer, &sleeper, test_pid);
    }
    // Every failure below unwinds through these guards: the paused
    // intermediate and the orphan are killed and reaped, never left.
    let parent_guard = ChildKillGuard::new(parent);
    drop(writer);
    let mut pid = [0u8; 4];
    let mut reader = reader;
    reader
        .read_exact(&mut pid)
        .expect("the probe intermediate died before reporting its stopped child");
    let orphan = u32::from_ne_bytes(pid);
    let mut orphan_guard = ChildKillGuard::new(orphan as libc::pid_t);
    // Rebind after the orphan's guard so an unwind drops (kills and
    // reaps) the intermediate first: the orphan is then this
    // subreaper's child, and its own guard can reap it too.
    let mut parent_guard = parent_guard;
    // SAFETY: signaling the exact intermediate only, then reaping it.
    assert_eq!(unsafe { libc::kill(parent, libc::SIGKILL) }, 0);
    let parent_status = reap_blocking(parent);
    parent_guard.disarm();
    assert!(
        libc::WIFSIGNALED(parent_status) && libc::WTERMSIG(parent_status) == libc::SIGKILL,
        "the probe intermediate was not SIGKILLed: status {parent_status:#x}"
    );

    // The orphaned-process-group rule, if it fires, delivers SIGHUP and
    // SIGCONT promptly at orphaning; the SIGCONT parent-death signal
    // lands with the death itself. Anything still stopped after this
    // window was stranded, not hung up.
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut seen = Vec::new();
    let resumed = loop {
        match child_stat_state(orphan) {
            None => break false,
            Some(state) => {
                if seen.last() != Some(&state) {
                    seen.push(state);
                }
                if state != 'T' {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    };
    assert!(
        resumed,
        "the orphaned stopped child stayed stopped (states seen: {seen:?})"
    );

    // Cleanup, and the resume proof: the orphan must be alive until
    // this SIGKILL lands, then reaped without residue.
    // SAFETY: signaling the exact orphan only.
    assert_eq!(
        unsafe { libc::kill(orphan as libc::pid_t, libc::SIGKILL) },
        0,
        "the resumed orphan died before cleanup"
    );
    let orphan_status = reap_blocking(orphan as libc::pid_t);
    orphan_guard.disarm();
    assert!(
        libc::WIFSIGNALED(orphan_status) && libc::WTERMSIG(orphan_status) == libc::SIGKILL,
        "the resumed orphan did not die by the cleanup SIGKILL: status {orphan_status:#x}"
    );
}

#[test]
fn capture_end_only_allows_handoff_for_clean_duration_expiry() {
    assert!(CaptureEnd::DurationExpired.allows_handoff(false));
    assert!(!CaptureEnd::DurationExpired.allows_handoff(true));
    assert!(!CaptureEnd::LimitReached.allows_handoff(false));
    assert!(!CaptureEnd::TargetExit.allows_handoff(false));
    assert!(!CaptureEnd::Signal.allows_handoff(false));
    assert!(!CaptureEnd::Error.allows_handoff(false));
}

#[test]
fn default_trace_bound_resolver_none_is_10m() {
    assert_eq!(resolve_trace_max_events(None), 10_000_000);
}

#[test]
fn drain_cadence_defaults_to_the_mode_constant() {
    assert_eq!(resolve_drain_cadence(Kind::Profile, None), PROFILE_CADENCE);
    assert_eq!(resolve_drain_cadence(Kind::Trace, None), TRACE_CADENCE);
}

#[test]
fn drain_cadence_override_wins_on_both_modes() {
    let custom = Duration::from_millis(50);
    assert_eq!(resolve_drain_cadence(Kind::Profile, Some(custom)), custom);
    assert_eq!(resolve_drain_cadence(Kind::Trace, Some(custom)), custom);
}

#[test]
fn ring_bytes_default_is_the_bpf_constant() {
    assert_eq!(resolve_ring_bytes(None), p11scope_ebpf_common::RING_BYTES);
    assert_eq!(resolve_ring_bytes(Some(1 << 20)), 1 << 20);
    assert_eq!(
        resolve_journal_ring_bytes(None),
        p11scope_ebpf_common::JOINT_RING_BYTES
    );
    assert_eq!(resolve_journal_ring_bytes(Some(1 << 20)), 1 << 20);
}

/// The loader (`prepare_inner_unlinked_with_object`) and the
/// `capture_profile` disclosure share `resolve_capture_ring_bytes`, so a
/// per-policy default cannot misreport the loaded ring. Pins the table:
/// explicit wins, journal takes the joint ring, aggregate policies keep
/// 4 MiB, per-call policies take the 32 MiB default.
#[test]
fn capture_ring_bytes_resolve_per_policy() {
    let joint = p11scope_ebpf_common::JOINT_RING_BYTES;
    let default = p11scope_ebpf_common::RING_BYTES;
    assert_eq!(AGGREGATE_RING_BYTES, 4 * 1024 * 1024);
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        assert_eq!(resolve_capture_ring_bytes(policy, false, None), default);
        assert_eq!(resolve_capture_ring_bytes(policy, true, None), joint);
    }
    for policy in [
        CapturePolicy::AggregateOnly,
        CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Counts),
        CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Timestamps),
        CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Latency),
    ] {
        assert_eq!(
            policy.config_bit(),
            p11scope_ebpf_common::FLAG_POLICY_AGGREGATE
        );
        assert_eq!(
            resolve_capture_ring_bytes(policy, false, None),
            AGGREGATE_RING_BYTES
        );
        assert_eq!(resolve_capture_ring_bytes(policy, true, None), joint);
        assert_eq!(
            resolve_capture_ring_bytes(policy, false, Some(1 << 26)),
            1 << 26
        );
    }
    assert_eq!(
        resolve_capture_ring_bytes(CapturePolicy::Allowlisted, true, Some(4096)),
        4096
    );
    assert_eq!(
        CapturePolicy::from_cli("metrics", false, false).unwrap(),
        CapturePolicy::AggregateOnly
    );
}

/// The `capture_profile` disclosure stays on the loader's resolver: a
/// return to `resolve_ring_bytes` would disclose 32 MiB while a metrics
/// capture loads 4 MiB. The loader call is pinned by
/// `the_self_probe_and_the_capture_share_one_object_loader`.
#[test]
fn capture_profile_discloses_the_loader_ring_resolver() {
    let disclosure = concat!(
        "ring_bytes: resolve_capture_",
        "ring_bytes(policy, false, ring_bytes),"
    );
    crate::test_support::split_sources::assert_count_in_run(disclosure, 1, "one disclosure");
    crate::test_support::split_sources::assert_absent_in_run(
        concat!("ring_bytes: resolve_", "ring_bytes("),
        "no disclosure through the per-call default",
    );
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    assert!(
        profile.contains(disclosure),
        "the disclosure sits in capture_profile"
    );
}

/// DR-CLASSIC-PID0: an `auto` fallback is disclosed on stderr before the
/// readiness line (which stays byte-identical); none without one.
#[test]
fn an_attach_fallback_is_disclosed_before_the_readiness_line() {
    assert_eq!(attach_fallback_line(None), None);
    assert_eq!(
        attach_fallback_line(Some("the uprobe-multi functional probe failed: EINVAL")),
        Some(
            "p11scope: attach backend: per-offset links (the uprobe-multi functional \
                 probe failed: EINVAL)"
                .to_string()
        )
    );
}

#[test]
fn task_8d_attach_mechanism_requires_a_successfully_owned_link() {
    assert!(attach_mechanisms(0, false, false).is_empty());
    assert_eq!(attach_mechanisms(0, true, false), ["per-offset"]);
    assert_eq!(attach_mechanisms(2, false, false), ["per-offset"]);
}

#[test]
fn attach_mechanism_reports_multi_for_group_links_sorted_with_dynamic() {
    assert_eq!(attach_mechanisms(2, false, true), ["uprobe-multi"]);
    assert_eq!(
        attach_mechanisms(2, true, true),
        ["per-offset", "uprobe-multi"]
    );
    assert_eq!(attach_mechanisms(2, true, false), ["per-offset"]);
}

#[test]
fn evidence_for_appends_table_gap_backstop_row() {
    let (_dir, engine) = crate::discovery::engine::tests::table_gap_backstop_engine(
        true,
        false,
        true,
        false,
        vec![],
    );
    let state = semantics::State::new(engine.plan());
    let ev = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    );
    assert_eq!(
        ev.skipped,
        vec![render::SkippedOut {
            name: "discovery subject".into(),
            reason: "function table unavailable in file-backed data".into(),
        }],
        "the silent empty decode renders its named gap"
    );
}

#[test]
fn evidence_for_metrics_excludes_hidden_selection_at_the_call_boundary() {
    let (clean, truncated) = crate::discovery::engine::tests::selection_output_engines();
    let clean_state = semantics::State::new(clean.plan());
    let truncated_state = semantics::State::new(truncated.plan());
    let build = |engine: &Engine, state: &semantics::State, include_selection| {
        evidence_for(
            engine,
            engine.capture_facts(),
            0,
            false,
            false,
            Default::default(),
            render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
            &[],
            &[],
            metrics::KernelEvidence::default(),
            process::TrackingEvidence::default(),
            0,
            state,
            false,
            include_selection,
            Default::default(),
            0,
            None,
            None,
            false,
            render::SchedulingEvidence::default(),
            None,
            None,
            None,
            0,
        )
    };

    let clean_metrics = build(&clean, &clean_state, false);
    let truncated_metrics = build(&truncated, &truncated_state, false);
    assert_eq!(truncated_metrics.completeness, clean_metrics.completeness);
    assert_eq!(
        truncated_metrics.interface_selection,
        render::InterfaceSelection::default()
    );
    let capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::AggregateOnly,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let document = render::json(&[], &truncated_metrics, &capture);
    // v0.7.2 metrics disclosure (controller ruling, option B):
    // only selection state stays profile-only; the gap and
    // learned counts ride the metrics evidence too.
    for field in ["interface_selection", "attach_mechanisms"] {
        assert!(document["evidence"].get(field).is_none(), "{field}");
    }
    for field in [
        "pid_descendant_gaps",
        "pid_descendant_gaps_admitted",
        "member_stop_attached",
        "member_stop_unattached",
        "multi_rebuild_gaps",
        "learned_staged_files",
        "learned_event_loss",
        "learned_cap_skipped",
    ] {
        assert_eq!(document["evidence"][field], 0, "{field}");
    }

    let profile = build(&truncated, &truncated_state, true);
    assert!(profile.interface_selection.selection_truncated);
    assert_eq!(profile.completeness, "PARTIAL");

    assert_eq!(
        clean.interface_selection().providers[0].coverage,
        "absent_covered"
    );
    let gap_profile = build(&clean, &clean_state, true);
    assert_eq!(
        gap_profile.interface_selection.providers[0].coverage,
        "absent_covered"
    );
    assert_eq!(gap_profile.pid_descendant_gaps, 0);
    assert_eq!(gap_profile.multi_rebuild_gaps, 0);
}

/// v0.7.2 metrics disclosure: `evidence_for` files one typed
/// metrics short-lived scope row for a metrics-lane capture
/// that lost short-lived processes — and only then. Profile
/// captures learn (with their own rows), owned runs learn from
/// their own tree, and a metrics capture that scanned every
/// short-lived mapper attached its providers through the scan,
/// so none of those owe the row. The gap count gates the
/// metrics verdict in every lane, owned runs included.
#[test]
fn evidence_for_files_metrics_short_lived_scope_row() {
    let (gapped, owned, quiet) = crate::discovery::engine::tests::metrics_scope_gap_engines();
    let build = |engine: &Engine, include_selection| {
        let state = semantics::State::new(engine.plan());
        evidence_for(
            engine,
            engine.capture_facts(),
            0,
            false,
            false,
            Default::default(),
            render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
            &[],
            &[],
            metrics::KernelEvidence::default(),
            process::TrackingEvidence::default(),
            0,
            &state,
            false,
            include_selection,
            Default::default(),
            0,
            None,
            None,
            false,
            render::SchedulingEvidence::default(),
            None,
            None,
            None,
            0,
        )
    };
    let subject = render::METRICS_SHORT_LIVED_SUBJECT;
    let reason = render::METRICS_SHORT_LIVED_REASON;
    fn rows<'a>(ev: &'a render::Evidence, subject: &str) -> Vec<&'a render::SkippedOut> {
        ev.skipped
            .iter()
            .filter(|skip| skip.name == subject)
            .collect()
    }

    let metrics = build(&gapped, false);
    assert_eq!(metrics.pid_descendant_gaps, 3);
    assert_eq!(metrics.pid_descendant_gaps_admitted, 1);
    let found = rows(&metrics, subject);
    assert_eq!(found.len(), 1, "{:?}", metrics.skipped);
    assert_eq!(found[0].reason, reason);
    assert_eq!(metrics.completeness, "PARTIAL");
    for cause in ["skipped", "pid_descendant_gaps"] {
        assert!(
            metrics.gap_classes.observation.causes.contains(&cause),
            "{:?}",
            metrics.gap_classes.observation.causes
        );
    }
    let capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::AggregateOnly,
        scope: "system",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let document = render::json(&[], &metrics, &capture);
    assert_eq!(document["evidence"]["pid_descendant_gaps"], 3);
    assert_eq!(document["evidence"]["pid_descendant_gaps_admitted"], 1);
    assert_eq!(document["evidence"]["learned_staged_files"], 0);
    let json_rows = document["evidence"]["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|skip| skip["name"] == subject)
        .collect::<Vec<_>>();
    assert_eq!(json_rows.len(), 1);
    assert_eq!(json_rows[0]["reason"], reason);

    let owned_metrics = build(&owned, false);
    assert_eq!(owned_metrics.pid_descendant_gaps, 3);
    assert!(
        rows(&owned_metrics, subject).is_empty(),
        "{:?}",
        owned_metrics.skipped
    );
    assert!(
        owned_metrics
            .gap_classes
            .observation
            .causes
            .contains(&"pid_descendant_gaps"),
        "{:?}",
        owned_metrics.gap_classes.observation.causes
    );
    assert_eq!(owned_metrics.completeness, "PARTIAL");

    let quiet_metrics = build(&quiet, false);
    assert_eq!(quiet_metrics.pid_descendant_gaps, 0);
    assert!(
        rows(&quiet_metrics, subject).is_empty(),
        "{:?}",
        quiet_metrics.skipped
    );
    assert!(
        !quiet_metrics
            .gap_classes
            .observation
            .causes
            .contains(&"pid_descendant_gaps"),
        "{:?}",
        quiet_metrics.gap_classes.observation.causes
    );

    let profile = build(&gapped, true);
    assert_eq!(profile.pid_descendant_gaps, 3);
    assert!(rows(&profile, subject).is_empty(), "{:?}", profile.skipped);

    // Twin: every gap admitted (and scanned) mid-run files no
    // scope row — no short-lived mapper went unobserved — while
    // the verdict still reads PARTIAL through the gap cause
    // (pre-admission life is unobserved).
    let all_admitted = crate::discovery::engine::tests::metrics_scope_all_admitted_engine();
    let admitted_metrics = build(&all_admitted, false);
    assert_eq!(admitted_metrics.pid_descendant_gaps, 2);
    assert_eq!(admitted_metrics.pid_descendant_gaps_admitted, 2);
    assert!(
        rows(&admitted_metrics, subject).is_empty(),
        "{:?}",
        admitted_metrics.skipped
    );
    assert_eq!(admitted_metrics.completeness, "PARTIAL");
    assert!(
        admitted_metrics
            .gap_classes
            .observation
            .causes
            .contains(&"pid_descendant_gaps"),
        "{:?}",
        admitted_metrics.gap_classes.observation.causes
    );
}

#[test]
fn evidence_for_projects_finite_pause_and_child_disposition_across_renderers() {
    use crate::discovery::pause::PauseCounters;

    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut facts = engine.capture_facts();
    facts.loader_discovery.hits = 17;
    for (pause, status, unprotected, retirements) in [
        (PauseCounters::default(), "none", 1, 0),
        (
            PauseCounters {
                attempts: 5,
                confirmed: 5,
                partial: 0,
                unavailable: 0,
            },
            "sigstop",
            0,
            0,
        ),
        (
            PauseCounters {
                attempts: 5,
                confirmed: 2,
                partial: 3,
                unavailable: 0,
            },
            "partial",
            1,
            1,
        ),
    ] {
        for child_still_running in [None, Some(false), Some(true)] {
            let evidence = evidence_for(
                &engine,
                facts.clone(),
                0,
                false,
                false,
                Default::default(),
                render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
                &[],
                &[],
                metrics::KernelEvidence::default(),
                process::TrackingEvidence::default(),
                0,
                &state,
                false,
                true,
                pause,
                retirements,
                None,
                child_still_running,
                false,
                render::SchedulingEvidence::default(),
                None,
                None,
                None,
                0,
            );
            assert_eq!(evidence.pause, status);
            assert_eq!(evidence.unprotected_live_windows, unprotected);
            assert_eq!(evidence.child_still_running, child_still_running);
            let profile = render::versioned_evidence(&evidence);
            let metrics = render::json(
                &[],
                &evidence,
                &render::CaptureMeta {
                    started: "t0",
                    ended: "t1",
                    kernel: "test",
                    policy: CapturePolicy::AggregateOnly,
                    scope: "pid",
                    caller: None,
                    ring_bytes: p11scope_ebpf_common::RING_BYTES,
                    drain_interval_ms: 1000,
                },
            )["evidence"]
                .clone();
            let terminal: serde_json::Value = serde_json::from_str(
                trace::evidence_line(&evidence, CapturePolicy::Allowlisted)
                    .strip_prefix("EVIDENCE ")
                    .unwrap(),
            )
            .unwrap();
            for document in [&profile, &metrics, &terminal] {
                assert_eq!(document["pause"], status);
                assert_eq!(document["pause_attempts"], pause.attempts);
                assert_eq!(document["pause_confirmed"], pause.confirmed);
                assert_eq!(document["pause_partial"], pause.partial);
                assert_eq!(document["pause_engine_incomplete_retirements"], retirements);
                match child_still_running {
                    Some(running) => {
                        assert_eq!(document["child_still_running"], running);
                    }
                    None => assert!(document.get("child_still_running").is_none()),
                }
            }
        }
    }
}

#[test]
fn evidence_for_exonerates_benign_loader_hits_from_unprotected_windows() {
    use crate::discovery::pause::PauseCounters;

    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    for (hits, benign_hits, unprotected) in [(1, 1, 0), (2, 1, 1), (2, 0, 1)] {
        let mut facts = engine.capture_facts();
        facts.loader_discovery.hits = hits;
        facts.loader_discovery.benign_hits = benign_hits;
        let evidence = evidence_for(
            &engine,
            facts,
            0,
            false,
            false,
            Default::default(),
            render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
            &[],
            &[],
            metrics::KernelEvidence::default(),
            process::TrackingEvidence::default(),
            0,
            &state,
            false,
            true,
            PauseCounters::default(),
            0,
            None,
            None,
            false,
            render::SchedulingEvidence::default(),
            None,
            None,
            None,
            0,
        );
        assert_eq!(
            evidence.unprotected_live_windows, unprotected,
            "hits={hits} benign={benign_hits}"
        );
    }
}

/// An accepted manifest that names a getter always names the attach
/// window, with no loader hit at all (twin: the same engine without
/// it names none).
#[test]
fn evidence_for_names_the_window_of_every_accepted_manifest_getter() {
    use crate::discovery::pause::PauseCounters;

    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut windows = Vec::new();
    for accepted in [false, true] {
        if accepted {
            crate::discovery::engine::tests::accept_a_manifest_getter(&mut engine);
        }
        let evidence = evidence_for(
            &engine,
            engine.capture_facts(),
            0,
            false,
            false,
            Default::default(),
            render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
            &[],
            &[],
            metrics::KernelEvidence::default(),
            process::TrackingEvidence::default(),
            0,
            &state,
            false,
            true,
            PauseCounters::default(),
            0,
            None,
            None,
            false,
            render::SchedulingEvidence::default(),
            None,
            None,
            None,
            0,
        );
        windows.push(evidence.unprotected_live_windows);
    }
    assert_eq!(windows, [0, 1]);
}

#[test]
fn evidence_for_keeps_distinct_discovery_losses_across_all_renderers() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut facts = engine.capture_facts();
    facts.discovery_ring_loss = 1;
    facts.discovery_state_failures = 2;
    facts.discovery_read_failures = 3;
    facts.discovery_truncated = 4;
    facts.task_uprobe_link_losses = 5;
    let evidence = evidence_for(
        &engine,
        facts,
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    );
    let capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let profile = render::versioned_evidence(&evidence);
    let metrics = render::json(&[], &evidence, &capture)["evidence"].clone();
    let terminal: serde_json::Value = serde_json::from_str(
        trace::evidence_line(&evidence, CapturePolicy::Allowlisted)
            .strip_prefix("EVIDENCE ")
            .unwrap(),
    )
    .unwrap();
    for document in [&profile, &metrics, &terminal] {
        assert_eq!(document["discovery_ring_loss"], 1);
        assert_eq!(document["discovery_state_failures"], 2);
        assert_eq!(document["discovery_read_failures"], 3);
        assert_eq!(document["discovery_truncated"], 4);
        assert_eq!(document["task_uprobe_link_losses"], 5);
        assert_eq!(document["completeness"], "PARTIAL");
    }
}

/// RED twin: stashed ring readings reach the facts, and the facts'
/// readings reach every renderer's `ring_accounting` with produced,
/// consumed, dropped, still-queued and unexplained per ring.
#[test]
fn evidence_for_reports_each_rings_cross_check_across_all_renderers() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    engine.note_ring_reading(
        crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 200,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(90),
            events: Some(180),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((9280, 0)),
            events: Some((500, 500)),
        },
    );
    let mut facts = engine.capture_facts();
    assert_eq!(
        facts.ring_readings().discovery.produced,
        100,
        "stashed discovery produced reaches the facts"
    );
    assert_eq!(
        facts.ring_readings().discovery.consumed,
        Some(90),
        "stashed discovery consumed reaches the facts"
    );
    assert_eq!(
        facts.ring_readings().discovery.queued,
        Some(10),
        "stashed discovery positions divide into queued records"
    );
    assert_eq!(
        facts.ring_readings().events.queued,
        Some(0),
        "an empty events ring queues nothing"
    );
    // The kernel dropped totals ride the facts beside them.
    facts.ring_readings.discovery.dropped = 7;
    facts.ring_readings.events.dropped = 0;
    let state = semantics::State::new(engine.plan());
    let evidence = evidence_for(
        &engine,
        facts,
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    );
    let capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let profile = render::versioned_evidence(&evidence);
    let metrics = render::json(&[], &evidence, &capture)["evidence"].clone();
    let terminal: serde_json::Value = serde_json::from_str(
        trace::evidence_line(&evidence, CapturePolicy::Allowlisted)
            .strip_prefix("EVIDENCE ")
            .unwrap(),
    )
    .unwrap();
    for document in [&profile, &metrics, &terminal] {
        let discovery = &document["ring_accounting"]["discovery"];
        assert_eq!(discovery["produced"], 100);
        assert_eq!(discovery["consumed"], 90);
        assert_eq!(discovery["dropped"], 7);
        assert_eq!(discovery["still_queued"], 10);
        assert_eq!(discovery["unexplained"], 0);
        let events = &document["ring_accounting"]["events"];
        assert_eq!(events["produced"], 200);
        assert_eq!(events["consumed"], 180);
        assert_eq!(events["dropped"], 0);
        assert_eq!(events["still_queued"], 0);
        assert_eq!(events["unexplained"], 20);
        assert_eq!(document["completeness"], "PARTIAL");
    }
}

/// Builds evidence for the ring cross-check twins: the engine/report
/// seam under test is the ring note plus `capture_facts` plus
/// [`evidence_for`].
fn ring_twin_evidence_for(engine: &Engine, facts: render::CaptureFacts) -> render::Evidence {
    let state = semantics::State::new(engine.plan());
    evidence_for(
        engine,
        facts,
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    )
}

/// A failed terminal produced read after an earlier balanced read
/// files the stale cross-check instead of certifying the old
/// balanced account as measured terminal evidence.
#[test]
fn failed_terminal_read_names_the_stale_ring_cross_check() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    engine.note_ring_reading(
        crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 100,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(100),
            events: Some(100),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((500, 500)),
        },
    );
    let outcome = terminal_ring_outcome_from(
        Err(anyhow::anyhow!("injected terminal produced-read failure")),
        &mut engine,
        crate::ring_accounting::RingConsumed {
            discovery: Some(110),
            events: Some(109),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((102080, 102080)),
            events: Some((600, 600)),
        },
    );
    assert_eq!(
        outcome,
        TerminalRingOutcome::StaleRead,
        "a failed terminal read is stale, never fresh"
    );
    let facts = engine.capture_facts();
    assert_eq!(
        facts.ring_readings().discovery.produced,
        100,
        "the failed read retains the prior produced total"
    );
    assert_eq!(
        facts.ring_readings().discovery.consumed,
        Some(100),
        "the failed read retains the prior consumed total"
    );
    let mut evidence = ring_twin_evidence_for(&engine, facts);
    let skipped_before = evidence.skipped.len();
    apply_terminal_ring_outcome(&mut evidence, outcome);
    assert_eq!(
        evidence.skipped.len(),
        skipped_before + 1,
        "the stale cross-check is filed, never silent"
    );
    evidence.verdict();
    assert_eq!(
        evidence.completeness, "PARTIAL",
        "a stale terminal cross-check never certifies COMPLETE"
    );
}

/// A regressing produced snapshot retains the entire prior triple:
/// rejected produced is never mixed with new consumed or positions.
/// The rejected reading hides one discovery loss (110 submitted,
/// 109 drained) behind the events regression (99 after 100), while
/// the prior triple already misses one events record; the seal
/// files the stale cross-check and keeps the prior missing record
/// instead of certifying zero unexplained.
#[test]
fn rejected_regression_retains_the_prior_triple_and_names_the_cross_check() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    engine.note_ring_reading(
        crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 200,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(100),
            events: Some(199),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((700, 700)),
        },
    );
    let outcome = terminal_ring_outcome_from(
        Ok(crate::attach::ProducedSnapshot {
            discovery: 110,
            events: 99,
        }),
        &mut engine,
        crate::ring_accounting::RingConsumed {
            discovery: Some(109),
            events: Some(200),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((102080, 102080)),
            events: Some((800, 800)),
        },
    );
    let facts = engine.capture_facts();
    assert_eq!(
        facts.ring_readings().discovery.produced,
        100,
        "a regressing snapshot retains the prior produced total"
    );
    assert_eq!(
        facts.ring_readings().discovery.consumed,
        Some(100),
        "rejected produced never mixes with new consumed"
    );
    assert_eq!(
        facts.ring_readings().events.consumed,
        Some(199),
        "the prior missing record survives the rejection"
    );
    assert_eq!(
        outcome,
        TerminalRingOutcome::StaleRegression,
        "a regressing terminal read is stale, never fresh"
    );
    let accounts = facts.ring_readings().accounts();
    assert_eq!(
        accounts.events.and_then(|account| account.unexplained),
        Some(1),
        "the prior missing record stays unexplained, never masked to zero"
    );
    let mut evidence = ring_twin_evidence_for(&engine, facts);
    let skipped_before = evidence.skipped.len();
    apply_terminal_ring_outcome(&mut evidence, outcome);
    assert_eq!(
        evidence.skipped.len(),
        skipped_before + 1,
        "the stale cross-check is filed, never silent"
    );
    evidence.verdict();
    assert_eq!(
        evidence.completeness, "PARTIAL",
        "a stale terminal cross-check never certifies COMPLETE"
    );
}

/// Control twin: a healthy final read with one missing record
/// reports unexplained=1 as a named gap. Passes before and after
/// the acquisition-validity fix, proving the seam is live.
#[test]
fn healthy_final_read_detects_missing_record() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    engine.note_ring_reading(
        crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 100,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(100),
            events: Some(100),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((500, 500)),
        },
    );
    let outcome = terminal_ring_outcome_from(
        Ok(crate::attach::ProducedSnapshot {
            discovery: 110,
            events: 110,
        }),
        &mut engine,
        crate::ring_accounting::RingConsumed {
            discovery: Some(109),
            events: Some(110),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((102080, 102080)),
            events: Some((600, 600)),
        },
    );
    assert_eq!(
        outcome,
        TerminalRingOutcome::Fresh,
        "a healthy terminal read stays fresh"
    );
    let facts = engine.capture_facts();
    assert_eq!(
        facts.ring_readings().discovery.produced,
        110,
        "a healthy read installs the new triple"
    );
    let accounts = facts.ring_readings().accounts();
    assert_eq!(
        accounts.discovery.and_then(|account| account.unexplained),
        Some(1),
        "one missing record is unexplained=1"
    );
    let evidence = ring_twin_evidence_for(&engine, facts);
    assert_eq!(
        evidence
            .ring_accounting
            .discovery
            .as_ref()
            .and_then(|account| account.unexplained),
        Some(1),
        "the missing record reaches the published account"
    );
    assert!(
        evidence
            .gap_classes
            .observation
            .causes
            .contains(&"discovery_ring_unexplained"),
        "the missing record is a named observation gap"
    );
}

/// A terminal triple with userspace consumed above kernel produced
/// is counter skew, filed apart from a positive unexplained count:
/// the remainder stays saturated at zero (never a false gap) while
/// the seal files the skewed cross-check.
#[test]
fn terminal_skew_is_filed_apart_from_unexplained() {
    let (mut engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let outcome = terminal_ring_outcome_from(
        Ok(crate::attach::ProducedSnapshot {
            discovery: 100,
            events: 100,
        }),
        &mut engine,
        crate::ring_accounting::RingConsumed {
            discovery: Some(109),
            events: Some(100),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((500, 500)),
        },
    );
    assert_eq!(
        outcome,
        TerminalRingOutcome::Skewed,
        "consumed above produced is skew, never fresh"
    );
    let facts = engine.capture_facts();
    let accounts = facts.ring_readings().accounts();
    assert_eq!(
        accounts.discovery.and_then(|account| account.unexplained),
        Some(0),
        "skew saturates the remainder instead of faking a gap"
    );
    let mut evidence = ring_twin_evidence_for(&engine, facts);
    assert!(
        !evidence
            .gap_classes
            .observation
            .causes
            .contains(&"discovery_ring_unexplained"),
        "skew is never filed as an unexplained remainder"
    );
    let skipped_before = evidence.skipped.len();
    apply_terminal_ring_outcome(&mut evidence, outcome);
    assert_eq!(
        evidence.skipped.len(),
        skipped_before + 1,
        "the skewed cross-check is filed, never silent"
    );
    evidence.verdict();
    assert_eq!(
        evidence.completeness, "PARTIAL",
        "a skewed terminal cross-check never certifies COMPLETE"
    );
}

#[test]
fn lifecycle_attach_degradation_is_reported_and_forces_partial() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let evidence = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        true,
        render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    );

    assert_eq!(evidence.pid_descendant_gaps, 0);
    assert_eq!(evidence.multi_rebuild_gaps, 0);
    assert_eq!(evidence.process_tracking_failures, 1);
    assert_eq!(evidence.completeness, "PARTIAL");
    let profile = render::versioned_evidence(&evidence);
    assert_eq!(profile["pid_descendant_gaps"], 0);
    assert_eq!(profile["multi_rebuild_gaps"], 0);
    assert_eq!(profile["process_tracking_failures"], 1);
    let terminal = trace::evidence_line(&evidence, CapturePolicy::Allowlisted);
    assert!(terminal.contains("\"pid_descendant_gaps\":0"), "{terminal}");
    assert!(terminal.contains("\"multi_rebuild_gaps\":0"), "{terminal}");
    assert!(
        terminal.contains("\"completeness\":\"PARTIAL\""),
        "{terminal}"
    );
    assert!(
        !terminal.contains("tracefs"),
        "raw lifecycle diagnostics leaked"
    );
}

#[test]
fn pid_scope_process_creation_tracking_is_not_required_or_counted() {
    assert!(!initial_tracking_evidence(&Scope::Pid(41), true, false));
}

#[test]
fn cgroup_creator_events_are_hints_and_never_count_descendant_gaps() {
    let scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    let plan = crate::plan::build_from_reconciled_modules(&[]);
    let mut state = semantics::State::new(&plan);
    let mut tracker = process::Tracker::with_limits(0, 16);
    for event_type in [
        p11scope_ebpf_common::event_type::FORK,
        p11scope_ebpf_common::event_type::FORK_INTO_CGROUP,
    ] {
        let mut event: p11scope_ebpf_common::Event = unsafe { std::mem::zeroed() };
        event.event_type = event_type;
        event.pid_tgid = u64::from(std::process::id()) << 32;
        event.session = u64::from(std::process::id());
        assert!(observe_fork(
            tracker.producer_domain(),
            &mut tracker,
            &mut state,
            &scope,
            &event,
        ));
    }
}

#[test]
fn unavailable_cgroup_creation_boundary_does_not_precount_a_creator_gap() {
    let scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    assert!(initial_tracking_evidence(&scope, true, false));
}

#[test]
fn system_scope_counts_creation_and_lifecycle_tracking_like_cgroup_scope() {
    assert!(initial_tracking_evidence(&Scope::System, true, false));
    assert!(initial_tracking_evidence(&Scope::System, false, true));
    assert!(!initial_tracking_evidence(&Scope::System, false, false));
}

#[test]
fn system_scope_admits_fork_children_without_a_destination_check() {
    // One fork-safe C_OpenSession slot so the parent can hold an open
    // session the child must inherit.
    let names = vec!["C_OpenSession".to_string()];
    let (descriptor_index, semantic_ambiguous) = crate::kinds::descriptor_index(&names);
    let plan = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0,
        names,
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: true,
        semantic_ambiguous,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }]);
    let mut state = semantics::State::new(&plan);
    let mut tracker =
        process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 16);
    let domain = tracker.producer_domain();
    let parent_image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 90,
        exec_id: 0,
    };
    let (parent, _, _) = tracker.admit_history(domain, 100, parent_image, 0);
    let parent = parent.expect("parent generation admits");
    // Parent opens one session before forking.
    let mut call: p11scope_ebpf_common::Event = unsafe { std::mem::zeroed() };
    call.event_type = p11scope_ebpf_common::event_type::CALL;
    call.pid_tgid = 100u64 << 32;
    call.session = 7;
    call.slot = 0;
    call.rv = 0;
    call.image = parent_image;
    state.observe_process(parent, &call);
    assert_eq!(state.sessions().opened, 1);
    // Genuine birth: distinct child pid and distinct nonzero cookies.
    let mut fork: p11scope_ebpf_common::Event = unsafe { std::mem::zeroed() };
    fork.event_type = p11scope_ebpf_common::event_type::FORK;
    fork.pid_tgid = 100u64 << 32;
    fork.session = 200;
    fork.image = parent_image;
    fork.child_image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 20,
        exec_id: 0,
    };
    assert!(observe_fork(
        domain,
        &mut tracker,
        &mut state,
        &Scope::System,
        &fork
    ));
    assert_eq!(
        state.semantic_evidence().semantic_history_drops,
        0,
        "genuine fork must admit without history rejection"
    );
    assert_eq!(
        state.sessions().inherited,
        1,
        "child must inherit the parent open session"
    );
    // Birth is one-shot: replaying it must not duplicate the inheritance.
    assert!(observe_fork(
        domain,
        &mut tracker,
        &mut state,
        &Scope::System,
        &fork
    ));
    assert_eq!(state.sessions().inherited, 1);
    // Negative control: the old malformed shape (same pid, zero cookies)
    // is handled but records a rejection.
    let drops_before = state.semantic_evidence().semantic_history_drops;
    let mut malformed: p11scope_ebpf_common::Event = unsafe { std::mem::zeroed() };
    malformed.event_type = p11scope_ebpf_common::event_type::FORK;
    malformed.pid_tgid = 100u64 << 32;
    malformed.session = 100;
    assert!(observe_fork(
        domain,
        &mut tracker,
        &mut state,
        &Scope::System,
        &malformed
    ));
    assert_eq!(
        state.semantic_evidence().semantic_history_drops,
        drops_before + 1,
        "malformed fork must record a rejection"
    );
}

/// P2 (container lanes): GNU `timeout -s INT` without `--foreground`
/// sends SIGINT to its child and then to the child's process group, so
/// the observer receives the same stop twice within microseconds. That
/// is one stop request, not the operator's second Ctrl-C — which would
/// abandon cleanup ("cleanup incomplete", exit 130). A genuinely later
/// second SIGINT still escalates.
#[test]
fn an_immediate_duplicate_sigint_is_one_stop_request() {
    const T0: u64 = 5_000_000_000;
    let state = SignalState::new();
    state.observe_delivery(libc::SIGINT, Some(T0));
    state.observe_delivery(libc::SIGINT, Some(T0 + 20_000));
    assert_eq!(state.first_signal(), Some(libc::SIGINT));
    assert_eq!(state.sigint_deliveries(), 1, "a 20 us duplicate escalated");
    // Two handlers on two threads can stamp out of order.
    state.observe_delivery(libc::SIGINT, Some(T0 - 5_000));
    assert_eq!(
        state.sigint_deliveries(),
        1,
        "an out-of-order duplicate escalated"
    );
    state.observe_delivery(
        libc::SIGINT,
        Some(T0 + DUPLICATE_STOP_WINDOW.as_nanos() as u64 + 1),
    );
    assert_eq!(
        state.sigint_deliveries(),
        2,
        "a later Ctrl-C must still escalate"
    );

    // A preceding SIGTERM does not make the first SIGINT a duplicate.
    let state = SignalState::new();
    state.observe_delivery(libc::SIGTERM, Some(T0));
    state.observe_delivery(libc::SIGINT, Some(T0 + 1_000));
    assert_eq!(state.first_signal(), Some(libc::SIGTERM));
    assert_eq!(state.sigint_deliveries(), 1);
}

/// The real handler stamps every delivery, so the coalescing above is
/// what production runs; `observe` (no stamp) stays test-only.
/// The handler lives in `install_stop_flag_for` (the list-taking
/// install both production callers share).
#[test]
fn the_stop_handler_stamps_each_delivery_with_the_monotonic_clock() {
    let install =
        crate::test_support::split_sources::item_body("src/run.rs", "fn install_stop_flag_for");
    assert!(
        install.contains("observed.observe_delivery(recorded, crate::attach::monotonic_ns())"),
        "{install}"
    );
    crate::test_support::split_sources::assert_absent_in_run(
        ".observe(recorded)",
        "unstamped handler",
    );
}

#[test]
fn signal_state_retains_first_identity_and_saturates_sigint_deliveries() {
    let state = SignalState::new();
    state.observe(libc::SIGTERM);
    state.observe(libc::SIGINT);
    state.observe(libc::SIGINT);
    state.observe(libc::SIGINT);

    assert_eq!(state.first_signal(), Some(libc::SIGTERM));
    assert_eq!(state.sigint_deliveries(), 2);
}

/// The abandon threshold is exactly two counted SIGINTs: one
/// Ctrl-C (or any run of SIGTERMs) never abandons a blocking
/// wait, and an immediate duplicate delivery is one request.
#[test]
fn second_sigint_seen_needs_two_counted_sigints() {
    assert!(!SignalState::new().second_sigint_seen());
    let one = SignalState::new();
    one.observe(libc::SIGINT);
    assert!(!one.second_sigint_seen());
    let terms = SignalState::new();
    terms.observe(libc::SIGTERM);
    terms.observe(libc::SIGTERM);
    assert!(!terms.second_sigint_seen());
    let mixed = SignalState::new();
    mixed.observe(libc::SIGTERM);
    mixed.observe(libc::SIGINT);
    assert!(!mixed.second_sigint_seen());
    let two = SignalState::new();
    two.observe(libc::SIGINT);
    two.observe(libc::SIGINT);
    assert!(two.second_sigint_seen());
    let three = SignalState::new();
    three.observe(libc::SIGINT);
    three.observe(libc::SIGINT);
    three.observe(libc::SIGINT);
    assert!(three.second_sigint_seen());
    // An immediate duplicate is one stop request, not an abandon.
    const T0: u64 = 5_000_000_000;
    let duplicate = SignalState::new();
    duplicate.observe_delivery(libc::SIGINT, Some(T0));
    duplicate.observe_delivery(libc::SIGINT, Some(T0 + 20_000));
    assert!(!duplicate.second_sigint_seen());
}

/// DR-K8S-1: outside the initial PID namespace `--pid` is refused by
/// name before discovery; cgroup and system proceed with the warning.
/// In the initial namespace every scope proceeds silently.
#[test]
fn a_pid_scope_outside_the_initial_pid_namespace_is_refused_by_name() {
    use crate::pidns::{ObserverPidNs, PidNumbering, ProcView};
    let scopes = [
        ScopeArg::Pid(42),
        ScopeArg::Cgroup("/sys/fs/cgroup/x".into()),
        ScopeArg::System,
    ];
    for scope in &scopes {
        assert_eq!(
            pid_namespace_preflight(scope, &PidNumbering::agreeing()).unwrap(),
            None,
            "{scope:?}"
        );
    }
    let mismatches = [
        PidNumbering {
            observer: ObserverPidNs::Nested,
            proc_view: ProcView::Own,
        },
        PidNumbering {
            observer: ObserverPidNs::Unknown("gone".into()),
            proc_view: ProcView::Own,
        },
        // M1: initial observer, foreign /proc (`nsenter -m` without -p).
        PidNumbering {
            observer: ObserverPidNs::Initial,
            proc_view: ProcView::Foreign("/proc/self: gone".into()),
        },
    ];
    for observer in mismatches {
        let error = pid_namespace_preflight(&scopes[0], &observer).unwrap_err();
        assert!(
            format!("{error:#}").starts_with("pid-namespace-mismatch: refusing --pid 42: "),
            "{error:#}"
        );
        for scope in &scopes[1..] {
            let warning = pid_namespace_preflight(scope, &observer)
                .unwrap()
                .expect("a non-PID scope proceeds with a warning");
            assert!(warning.contains("pid_namespace"), "{warning}");
        }
    }
}

/// Finding nothing is not an error, so the only thing that keeps the operator
/// from a silent empty report is this line naming the two commands that explain.
#[test]
fn zero_modules_points_at_inspect_and_doctor() {
    let hint = no_modules_hint(&ScopeArg::Pid(42));
    assert!(
        hint.contains("no PKCS#11 modules discovered in pid 42"),
        "{hint}"
    );
    assert!(hint.contains("p11scope inspect --pid 42"), "{hint}");
    assert!(hint.contains("p11scope doctor --pid 42"), "{hint}");
    let hint = no_modules_hint(&ScopeArg::Cgroup("/sys/fs/cgroup/x".into()));
    assert!(hint.contains("cgroup /sys/fs/cgroup/x"), "{hint}");
    assert!(hint.contains("p11scope inspect --pid"), "{hint}");
    assert!(
        hint.contains("p11scope doctor --cgroup /sys/fs/cgroup/x"),
        "{hint}"
    );
    let hint = no_modules_hint(&ScopeArg::System);
    assert!(hint.contains("system-wide"), "{hint}");
    assert!(hint.contains("p11scope inspect --system"), "{hint}");
    assert!(hint.contains("p11scope inspect --pid"), "{hint}");
    assert!(hint.contains("p11scope doctor"), "{hint}");
}

fn empty_profile_plan_for_test() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots_with_policy(
        Vec::new(),
        crate::plan::AdmissionPolicy::detailed(),
    )
    .expect("an empty profile plan builds")
}

/// P1-3: a plan with zero modules and one `original_file_unproven`
/// skip (a provider the scan found and the witness refused) names
/// the found-but-refused provider instead of claiming none found.
#[test]
fn an_empty_plan_with_a_refused_provider_names_it_instead_of_claiming_none_found() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    assert!(plan.modules.is_empty());
    plan.skipped.push(Skipped {
        subject: "/opt/provider/libx.so".into(),
        reason: "original_file_unproven: kernel witness unavailable: no BTF".into(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("found 1 PKCS#11 provider"), "{hint}");
    assert!(hint.contains("could not count calls"), "{hint}");
    assert!(hint.contains("original_file_unproven"), "{hint}");
    assert!(!hint.contains("no PKCS#11 modules discovered"), "{hint}");
    assert!(hint.contains("p11scope doctor"), "{hint}");
}

/// P1-3 twin: a deleted mapping was never opened, so provider-ness
/// is exactly what cannot be determined — the line names the
/// unexamined file and its reason instead of a bare nothing-found.
#[test]
fn an_empty_plan_with_an_unexaminable_mapping_names_it_as_unexamined() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "/opt/provider/libx.so (deleted)".into(),
        reason: "deleted mapping".into(),
    });
    let hint = empty_plan_hint(&ScopeArg::Pid(42), &plan);
    assert!(hint.contains("could not be examined"), "{hint}");
    assert!(hint.contains("deleted mapping"), "{hint}");
    assert!(hint.contains("p11scope inspect --pid 42"), "{hint}");
}

/// A discovery stop (ceiling, deadline, unavailable maps) is not a
/// mapped file: the empty-plan line names the stop, never a file
/// count for it.
#[test]
fn an_empty_plan_with_a_discovery_stop_names_the_stop_not_files() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "capture discovery".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.to_string(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(!hint.contains("mapped file"), "{hint}");
    assert!(hint.contains("capture discovery"), "{hint}");
}

/// A discovery stop lists its reasons without repeating the
/// "capture discovery" subject: the segment lead already names it.
#[test]
fn an_empty_plan_with_a_discovery_stop_lists_reasons_without_subjects() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "capture discovery".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.to_string(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(
        hint.contains(&format!(
            "examine every mapping: {}",
            crate::discovery::scan::WORK_CEILING_REASON
        )),
        "{hint}"
    );
    assert!(!hint.contains("capture discovery - "), "{hint}");
}

/// A stop beside an unexamined file takes the "stopped early"
/// branch and lists its reason bare, next to the file segment.
#[test]
fn an_empty_plan_with_a_stop_and_an_unexamined_file_names_both() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "/opt/provider/libx.so (deleted)".into(),
        reason: "deleted mapping".into(),
    });
    plan.skipped.push(Skipped {
        subject: "capture discovery".into(),
        reason: crate::discovery::scan::WORK_CEILING_REASON.to_string(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("could not be examined"), "{hint}");
    assert!(
        hint.contains(&format!(
            "capture discovery stopped early: {}",
            crate::discovery::scan::WORK_CEILING_REASON
        )),
        "{hint}"
    );
}

/// The counted `table decode` summary is an aggregate, not a mapped
/// file: with one refused file beside its summary the line counts
/// one unexamined file and never pairs the summary as a file.
#[test]
fn an_empty_plan_with_a_refused_file_and_its_counted_gap_counts_one_file() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "/opt/provider/lib1.so".into(),
        reason: "provider file was not decoded: table decode ceiling reached".into(),
    });
    plan.skipped.push(Skipped {
        subject: "table decode".into(),
        reason: "1 provider file was not decoded: table decode ceiling reached".into(),
    });
    let hint = empty_plan_hint(&ScopeArg::Pid(42), &plan);
    assert!(
        hint.contains("but 1 mapped file could not be examined"),
        "{hint}"
    );
    assert!(!hint.contains("table decode - "), "{hint}");
}

/// P1-3 twin: a refused whole module is a confirmed provider by
/// construction (it was admitted, then refused), so it counts as
/// found-but-refused too.
#[test]
fn an_empty_plan_with_a_refused_whole_module_counts_it_as_found() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.modules_skipped.push(Skipped {
        subject: "/opt/provider/libx.so".into(),
        reason: "whole refusal: needs 12 slots, 4 free".into(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("found 1 PKCS#11 provider"), "{hint}");
    assert!(hint.contains("could not count calls"), "{hint}");
    assert!(!hint.contains("no PKCS#11 modules discovered"), "{hint}");
}

/// P1-3 guard: verified absence (an examined file with no table)
/// keeps the nothing-found hint — only real refusals change it.
#[test]
fn an_empty_plan_with_only_verified_absence_keeps_the_nothing_found_hint() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.skipped.push(Skipped {
        subject: "/lib/libc.so.6".into(),
        reason: crate::discovery::scan::NO_TABLE_FOUND_MARKER.to_string(),
    });
    plan.skipped.push(Skipped {
        subject: "--module /opt/missing.so".into(),
        reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.to_string(),
    });
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("no PKCS#11 modules discovered"), "{hint}");
    assert!(hint.contains("p11scope inspect --system"), "{hint}");
}

/// P1-3 guard: a proxy closure still awaiting publication reads
/// like nothing mapped yet (the start gate's own rule), not like
/// a refused provider.
#[test]
fn an_empty_plan_with_only_an_awaiting_closure_keeps_the_nothing_found_hint() {
    use crate::discovery::scan::Skipped;
    let mut plan = empty_profile_plan_for_test();
    plan.modules_skipped.push(Skipped {
        subject: "/opt/proxy/libproxy.so".into(),
        reason: "(a proxy closure array is admitted whole, but no table is published yet)".into(),
    });
    assert!(
        crate::plan::is_closure_awaiting_publication(&plan.modules_skipped[0].reason),
        "the fixture must carry the awaiting-publication marker"
    );
    let hint = empty_plan_hint(&ScopeArg::System, &plan);
    assert!(hint.contains("no PKCS#11 modules discovered"), "{hint}");
}

/// P1-3 JSON half: a refused-provider skip lands in the document
/// as a named gap (flattened per the closed vocabulary, which
/// never names paths), PARTIAL, with the `skipped` cause — the
/// same refusal the stderr line names in full.
#[test]
fn refused_provider_skips_land_in_json_as_named_gaps() {
    use crate::discovery::scan::Skipped;
    let internal = Skipped {
        subject: "/opt/provider/libx.so".into(),
        reason: "original_file_unproven: kernel witness unavailable: no BTF".into(),
    };
    let projected = crate::render::capture_skipped_out(&internal);
    assert_eq!(projected.name, "discovery subject", "{projected:?}");
    let mut ev = crate::render::tests::evidence();
    ev.table_entries = 0;
    ev.slots = 0;
    ev.active_slots = 0;
    ev.attached_probes = 0;
    ev.discovery.modules = Vec::new();
    ev.skipped = vec![projected];
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    for cause in ["discovery", "slots", "skipped"] {
        assert!(
            ev.gap_classes.observation.causes.contains(&cause),
            "{:?}",
            ev.gap_classes.observation.causes
        );
    }
    let json = serde_json::to_value(&ev).expect("evidence serializes");
    assert_eq!(json["skipped"][0]["name"], "discovery subject");
    assert_eq!(json["completeness"], "PARTIAL");
}

/// An empty capture over a replaced provider names the file on
/// stderr: one escaped line per distinct file, bounded with a
/// counted tail; other skips stay silent.
#[test]
fn replaced_files_are_named_on_stderr_lines_bounded_and_escaped() {
    use crate::discovery::scan::{REPLACED_PROVIDER_REASON, Skipped};
    let skip = |subject: &str, reason: &str| Skipped {
        subject: subject.into(),
        reason: reason.into(),
    };
    let lines = replaced_file_hint_lines(&[
        skip("/opt/b.so (deleted)", REPLACED_PROVIDER_REASON),
        skip("/opt/a.so (deleted)", REPLACED_PROVIDER_REASON),
        skip("/opt/a.so (deleted)", REPLACED_PROVIDER_REASON),
        skip("capture discovery", "some other reason"),
    ]);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("/opt/a.so (deleted)") && lines[1].contains("/opt/b.so (deleted)"),
        "distinct files in sorted order, duplicates folded: {lines:?}"
    );
    assert!(
        lines.iter().all(|line| line.contains("calls not counted")),
        "each line carries the reason: {lines:?}"
    );
    let evil =
        replaced_file_hint_lines(&[skip("/opt/\x07evil.so (deleted)", REPLACED_PROVIDER_REASON)]);
    assert_eq!(evil.len(), 1);
    assert!(
        !evil[0].contains('\x07') && evil[0].contains("\\u{7}"),
        "control bytes are escaped: {:?}",
        evil[0]
    );
    let many: Vec<Skipped> = (0..10)
        .map(|n| {
            skip(
                &format!("/opt/f{n:02}.so (deleted)"),
                REPLACED_PROVIDER_REASON,
            )
        })
        .collect();
    let bounded = replaced_file_hint_lines(&many);
    assert_eq!(bounded.len(), 9, "{bounded:?}");
    assert!(
        bounded[8].contains("and 2 more replaced files"),
        "the tail counts the rest: {bounded:?}"
    );
    assert!(
        replaced_file_hint_lines(&[skip("capture discovery", "some other reason")]).is_empty(),
        "no replaced reason means no lines"
    );
}

/// Capture startup names each distinct replaced file whenever the plan's
/// skips carry the replaced-file reason — even when other modules did
/// attach — while the no-modules pointer stays empty-only and a dead
/// named pid stays silent (its missing-process line speaks instead).
#[test]
fn capture_start_lines_name_replaced_files_whenever_skipped() {
    use crate::discovery::scan::{REPLACED_PROVIDER_REASON, Skipped};
    let skip = |subject: &str, reason: &str| Skipped {
        subject: subject.into(),
        reason: reason.into(),
    };
    let replaced = skip("/opt/r.so (deleted)", REPLACED_PROVIDER_REASON);
    let other = skip("capture discovery", "some other reason");
    let scope = ScopeArg::Pid(42);
    let empty = capture_start_hint_lines(
        Some(no_modules_hint(&scope)),
        false,
        std::slice::from_ref(&replaced),
    );
    assert_eq!(empty.len(), 2, "{empty:?}");
    assert!(
        empty[0].contains("no PKCS#11 modules discovered in pid 42"),
        "the empty capture keeps its pointer first: {empty:?}"
    );
    assert!(
        empty[1].contains("/opt/r.so (deleted)"),
        "the empty capture names the file: {empty:?}"
    );
    let attached = capture_start_hint_lines(None, false, std::slice::from_ref(&replaced));
    assert_eq!(attached.len(), 1, "{attached:?}");
    assert!(
        attached[0].contains("/opt/r.so (deleted)"),
        "an attached capture still names the replaced file: {attached:?}"
    );
    assert!(
        !attached[0].contains("no PKCS#11 modules"),
        "an attached capture never prints the no-modules pointer: {attached:?}"
    );
    assert!(
        capture_start_hint_lines(None, false, &[other]).is_empty(),
        "other skips stay silent when modules attached"
    );
    assert!(
        capture_start_hint_lines(
            Some(no_modules_hint(&scope)),
            true,
            std::slice::from_ref(&replaced)
        )
        .is_empty(),
        "a dead named pid stays silent on the empty path"
    );
    assert!(
        capture_start_hint_lines(None, true, &[replaced]).is_empty(),
        "a dead named pid stays silent on the attached path"
    );
}

/// `inspect` propagates a hard error for a pid that names nothing; it must reach
/// the operator as one line and exit 1, never as a panic or a backtrace dump.
#[test]
fn inspect_on_a_nonexistent_pid_is_one_line_and_not_a_panic() {
    // Above /proc/sys/kernel/pid_max on every supported kernel.
    let error = crate::inspect::run(
        crate::cli::InspectScope::Pid(0x7fff_fff0),
        &[],
        &[],
        &crate::discovery::hooks::HookRegistry::builtin(),
        false,
        None,
    )
    .expect_err("a pid that names nothing cannot be inspected");
    let rendered = format!("{error:#}");
    assert_eq!(rendered.lines().count(), 1, "{rendered}");
    assert!(rendered.contains("2147483632"), "{rendered}");
}

/// The finalization a stopped loop runs into: `-o` publication produces
/// valid JSON and replaces stale content atomically (adapted from the
/// previous shutdown-path test).
#[test]
fn shutdown_path_publishes_valid_json_over_a_stale_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut permissions = std::fs::metadata(dir.path()).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    let path = dir.path().join("observed.json");
    std::fs::write(&path, b"stale trailing bytes that must disappear").unwrap();
    let j = serde_json::json!({"schema": "p11scope/observed-profile/v3", "evidence": {}});
    let mut out = AtomicFile::create(&path).unwrap();
    write_json_report(out.file(), &j).expect("shutdown finalization must write the report");
    out.commit().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["schema"], "p11scope/observed-profile/v3");
}

/// Healthy twin: a good frame and a good `-o` write publish with no
/// rescue bytes on stdout. The frame result comes from the real
/// `write_stdout`/`flush_stdout`, like every twin below.
#[test]
fn terminal_publish_succeeds_when_frame_and_report_are_healthy() {
    use std::cell::Cell;
    let mut frame_sink = Vec::new();
    let mut frame_open = true;
    let frame_error = write_stdout(&mut frame_sink, &mut frame_open, b"frame\n")
        .and_then(|()| flush_stdout(&mut frame_sink, &mut frame_open))
        .err();
    assert!(frame_error.is_none());
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let attempted = Cell::new(false);
    let mut sink = Vec::new();
    let mut sink_open = true;
    publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || {
            attempted.set(true);
            Ok(())
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect("healthy sinks publish");
    assert!(attempted.get(), "the -o write ran");
    assert!(sink.is_empty(), "no rescue bytes on the healthy path");
}

/// A hard stdout failure on the live frame still attempts the `-o`
/// write; the frame failure surfaces after the report publishes.
#[test]
fn terminal_publish_still_attempts_the_report_after_a_hard_frame_error() {
    use std::cell::Cell;
    let mut broken = FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: false,
    };
    let mut frame_open = true;
    let frame_error = write_stdout(&mut broken, &mut frame_open, b"frame\n").err();
    assert!(frame_error.is_some(), "the injected frame write must fail");
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let attempted = Cell::new(false);
    let mut sink = Vec::new();
    let mut sink_open = true;
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || {
            attempted.set(true);
            Ok(())
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect_err("the frame failure still surfaces");
    assert!(attempted.get(), "the -o write runs despite the frame error");
    let text = format!("{error:#}");
    assert!(text.contains("writing stdout"), "{text}");
}

/// A failed `-o` write rescues the rendered document to stdout as one
/// compact JSON document on its own line, marked inside with the
/// failed path, and still exits nonzero naming the `-o` error.
#[test]
fn terminal_publish_rescues_the_rendered_report_to_stdout_when_output_fails() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let mut sink = Vec::new();
    let mut sink_open = true;
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("/tmp/observed.json")),
        || Err(anyhow!("simulated disk-full on -o write")),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("the -o failure still exits nonzero");
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    let mut expected = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    expected["delivery"] = serde_json::json!({
        "rescued_after_output_failure": "/tmp/observed.json",
        "output_error": "simulated disk-full on -o write",
    });
    let mut framed = vec![b'\n'];
    serde_json::to_writer(&mut framed, &expected).unwrap();
    framed.push(b'\n');
    assert_eq!(
        sink, framed,
        "the rendered document is rescued as one marked compact line"
    );
    // Machine-separable on stdout alone: exactly one JSON line.
    assert_eq!(sink.first(), Some(&b'\n'));
    assert_eq!(sink.last(), Some(&b'\n'));
    let inner = &sink[1..sink.len() - 1];
    assert!(
        !inner.contains(&b'\n'),
        "the rescued document is one line even without stderr"
    );
    let parsed: serde_json::Value = serde_json::from_slice(inner).unwrap();
    assert_eq!(parsed, expected);
    assert_eq!(parsed["n"], 1, "the rendered payload survives the rescue");
    assert_eq!(
        parsed["delivery"]["rescued_after_output_failure"],
        "/tmp/observed.json"
    );
    assert!(
        parsed["delivery"]["output_error"]
            .as_str()
            .unwrap()
            .contains("simulated disk-full"),
        "the rescue names its -o cause inside the document: {parsed}"
    );
}

/// A commit the output layer already saved to the recovery dir
/// suppresses the stdout rescue: the `-o` error still surfaces
/// (nonzero exit), but stdout stays empty — the bytes are safe in
/// the fallback, so a rescue would deliver twice. Arranged with a
/// read-only destination (EACCES at rename) and a writable
/// recovery override, through the production helper and publisher.
#[test]
fn terminal_publish_suppresses_the_rescue_when_the_recovery_dir_already_saved() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let dir = tempfile::tempdir().unwrap();
    let permissions = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    let out_path = dir.path().join("observed.json");
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    write_json_report(out_file.file(), &json).expect("the report renders into the temp");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut sink = Vec::new();
    let mut sink_open = true;
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(&out_path),
        || commit_streamed_report(out_file),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("the -o failure still exits nonzero");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let text = format!("{error:#}");
    assert!(text.contains("capture saved to"), "{text}");
    assert!(
        error
            .downcast_ref::<crate::output::CommitFailure>()
            .is_some_and(|failure| failure.saved_to_recovery().is_some()),
        "the surfaced error stays typed as a recovery-dir save: {text}"
    );
    assert!(
        sink.is_empty(),
        "no stdout rescue when the recovery dir already saved"
    );
    assert!(!out_path.exists(), "the requested -o does not exist");
    let saved = std::fs::read_dir(&recovered_base).unwrap().count();
    assert_eq!(saved, 1, "one fallback file holds the capture");
}

/// A double failure (`capture lost`: a read-only destination plus
/// a refused recovery dir) still rescues to stdout as the last
/// resort: the surfaced error stays plain and names both
/// failures, and stdout carries the marked document.
#[test]
fn terminal_publish_still_rescues_when_the_recovery_dir_also_failed() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let dir = tempfile::tempdir().unwrap();
    let permissions = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    let out_path = dir.path().join("observed.json");
    let plant = tempfile::tempdir().unwrap();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    write_json_report(out_file.file(), &json).expect("the report renders into the temp");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let _override = crate::output::hold_recovered_override(&link);
    let mut sink = Vec::new();
    let mut sink_open = true;
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(&out_path),
        || commit_streamed_report(out_file),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("the -o failure still exits nonzero");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let text = format!("{error:#}");
    assert!(text.contains("capture lost"), "{text}");
    assert!(
        error
            .downcast_ref::<crate::output::CommitFailure>()
            .is_none(),
        "a lost capture stays a plain error so the rescue fires: {text}"
    );
    assert!(
        !sink.is_empty(),
        "the last-resort rescue still delivers to stdout"
    );
    assert!(!out_path.exists(), "the requested -o does not exist");
    // Machine-separable on stdout alone: exactly one marked JSON line.
    assert_eq!(sink.first(), Some(&b'\n'));
    assert_eq!(sink.last(), Some(&b'\n'));
    let inner = &sink[1..sink.len() - 1];
    assert!(!inner.contains(&b'\n'), "the rescued document is one line");
    let parsed: serde_json::Value = serde_json::from_slice(inner).unwrap();
    assert_eq!(parsed["n"], 1, "the rendered payload survives the rescue");
    assert!(
        parsed["delivery"]["output_error"]
            .as_str()
            .unwrap()
            .contains("capture lost"),
        "the rescue names its -o cause inside the document: {parsed}"
    );
}

/// Healthy twin for the recovery-aware commit: a writable
/// destination publishes through the helper with no error.
#[test]
fn commit_streamed_report_publishes_a_healthy_report() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let dir = tempfile::tempdir().unwrap();
    let permissions = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    let out_path = dir.path().join("observed.json");
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    write_json_report(out_file.file(), &json).expect("the report renders into the temp");
    commit_streamed_report(out_file).expect("a healthy report publishes");
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(parsed["schema"], "p11scope/observed-profile/v3");
}

/// A rescue shed by backpressure is drained and named: the terminal
/// tick budget is spent (the frame already used it), the socket buffer
/// is full, so the rescue flush drops with counters. The drop
/// accounting must still run on the `Err` path and the returned error
/// must name the shed — the JSON is already sealed, so stderr/error
/// text is the only honest record.
#[test]
fn terminal_publish_names_a_rescue_shed_under_backpressure() {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    let (writer, reader) = UnixStream::pair().unwrap();
    // Fill the socket buffer so no reader drains: the bounded flush
    // must time out instead of blocking.
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    let mut sink = crate::sink::SinkWriter::new(writer).unwrap();
    // Spent terminal budget: the frame already used the tick's 250 ms.
    sink.begin_tick(std::time::Duration::ZERO);
    let mut sink_open = true;
    let mut scheduling = SchedulingAccumulator::default();
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let error = publish_streamed_report_with_drop_accounting(
        &mut sink,
        &mut sink_open,
        &mut scheduling,
        Some(Path::new("/tmp/observed.json")),
        || Err(anyhow!("simulated disk-full on -o write")),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("the -o failure still exits nonzero");
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    assert!(
        text.contains("shed") && text.contains("stdout fallback"),
        "a backpressure shed rescue names its loss: {text}"
    );
    assert!(
        scheduling.sink_dropped_bytes > 0 && scheduling.sink_timeouts > 0,
        "the rescue shed is drained into the accumulator: {} bytes in {} timeouts",
        scheduling.sink_dropped_bytes,
        scheduling.sink_timeouts
    );
    assert_eq!(
        sink.take_drops(),
        crate::sink::SinkDrops::default(),
        "the post-publish drain ran even on the rescue path"
    );
    drop(reader);
}

/// Both sinks failing surfaces both errors; stdout just hard-failed
/// on the frame, so no rescue is retried to the same fd.
#[test]
fn terminal_publish_combines_frame_and_report_failures_without_a_doomed_retry() {
    use std::cell::Cell;
    let mut sink = FailAfterLines {
        allowed_lines: 0,
        bytes: Vec::new(),
        attempts: Vec::new(),
    };
    let mut sink_open = true;
    let frame_error = write_stdout(&mut sink, &mut sink_open, b"frame\n").err();
    assert!(frame_error.is_some(), "the injected frame write must fail");
    assert_eq!(sink.attempts.len(), 1);
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let attempted = Cell::new(false);
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || {
            attempted.set(true);
            Err(anyhow!("simulated disk-full on -o write"))
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect_err("both failures surface");
    assert!(attempted.get(), "the -o write runs despite the frame error");
    assert_eq!(
        sink.attempts.len(),
        1,
        "no rescue retry to the just-failed stdout"
    );
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    assert!(text.contains("writing stdout"), "{text}");
}

/// A failed `-o` write after stdout already closed (EPIPE) cannot
/// rescue anywhere; the error says stdout is closed.
#[test]
fn terminal_publish_reports_a_closed_stdout_when_output_fails_after_epipe() {
    let mut broken = FailingWriter {
        kind: std::io::ErrorKind::BrokenPipe,
        fail_flush: false,
    };
    let mut sink_open = true;
    let frame_error = write_stdout(&mut broken, &mut sink_open, b"frame\n").err();
    assert!(frame_error.is_none(), "EPIPE is tolerated");
    assert!(!sink_open, "EPIPE closes the sink");
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let error = publish_streamed_report_with_fallback(
        &mut broken,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || Err(anyhow!("simulated disk-full on -o write")),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect_err("the -o failure still surfaces");
    assert!(!sink_open);
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    assert!(text.contains("closed"), "{text}");
}

/// A hard failure on the stdout rescue itself combines with the `-o`
/// error instead of replacing it.
#[test]
fn terminal_publish_combines_a_failed_stdout_fallback_with_the_output_error() {
    let mut sink = FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: false,
    };
    let mut sink_open = true;
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || Err(anyhow!("simulated disk-full on -o write")),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("both failures surface");
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    assert!(text.contains("stdout fallback"), "{text}");
}

/// Without `-o` nothing is written anywhere else: a healthy frame
/// publishes, a failed frame surfaces, and no rescue runs.
#[test]
fn terminal_publish_without_output_reports_only_the_frame_result() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let mut sink = Vec::new();
    let mut sink_open = true;
    publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        None,
        || -> Result<()> {
            panic!("no -o means no -o write");
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect("a healthy frame without -o publishes");
    let mut broken = FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: false,
    };
    let mut frame_open = true;
    let frame_error = write_stdout(&mut broken, &mut frame_open, b"frame\n").err();
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        None,
        || -> Result<()> {
            panic!("no -o means no -o write");
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect_err("a frame failure without -o still surfaces");
    assert!(format!("{error:#}").contains("writing stdout"));
    assert!(sink.is_empty(), "no rescue without an -o failure");
}

/// The unsafe policy is refused by `CapturePolicy::from_cli` on the parsed
/// arguments alone — before the manifest path is ever opened.
#[cfg(not(feature = "unsafe-unvalidated-metadata"))]
#[test]
fn policy_output_unsafe_flag_is_refused_before_manifest_loading() {
    let a = cli::parse_capture(
        Kind::Profile,
        [
            "--unsafe-unvalidated-metadata",
            "--manifest",
            "/definitely/not/a/manifest.json",
            "--pid",
            "1",
        ]
        .into_iter()
        .map(str::to_string),
    )
    .unwrap();
    let error = CapturePolicy::from_cli(
        "profile",
        a.unsafe_requested,
        cfg!(feature = "unsafe-unvalidated-metadata"),
    )
    .unwrap_err();
    let rendered = format!("{error:#}");
    assert!(rendered.contains("Cargo feature"), "{rendered}");
    assert!(!rendered.contains("reading manifest"), "{rendered}");
}

/// A planted flavor mismatch refuses capture policy before anything
/// else runs. Fails while policy derives the flavor from the feature.
#[test]
fn capture_policy_refuses_flavor_mismatch() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let error = capture_policy(Kind::Profile, false, false, None, false, None).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
}

/// Capture policy follows the probed unsafe presence, not the feature:
/// a planted presence disagreement refuses as a mismatch in both
/// directions, naming the unsafe decoders. Fails while policy passes
/// the feature through.
#[test]
fn capture_policy_uses_probed_unsafe_presence() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: cfg!(feature = "stub-object-attributes"),
        unsafe_present: !cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let error = capture_policy(Kind::Profile, false, true, None, false, None).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
    assert!(message.contains("unsafe-unvalidated-metadata"), "{message}");
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        assert!(message.contains("lack"), "{message}");
    } else {
        assert!(message.contains("contain"), "{message}");
    }
}

/// Output evidence carries the session's object-capture status: the
/// evidence builder takes it as a parameter instead of re-reading the
/// global cache. (The production call sites are pinned from the render
/// side.) Fails while the builder re-reads the cache.
#[test]
fn evidence_for_carries_the_session_object_capture() {
    fn contract(built: &str) -> std::result::Result<(), String> {
        if !built.contains("object_capture,") {
            return Err("evidence_for must take the session's object capture".to_string());
        }
        if built.contains("object_capture_evidence") {
            return Err("evidence_for must not re-read the global cache".to_string());
        }
        Ok(())
    }

    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn evidence_for");
    contract(body).unwrap();
    let mutant = body.replacen(
            "object_capture,",
            "object_capture: render::ObjectCaptureEvidence::for_build(crate::attach::embedded_flavor().map(|flavor| flavor.stubbed).unwrap_or(false)),",
            1,
        );
    assert_ne!(mutant, body, "the mutant reverts the builder");
    assert!(contract(&mutant).is_err());
}

/// The uretprobe preflight refuses a flavor mismatch with the plain
/// gate message: no capture lane can work, so the override is not
/// offered. Fails while the mismatch classifies as an unknown kernel.
#[test]
fn uretprobe_preflight_reports_a_flavor_mismatch_without_an_override_hint() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    for overridden in [false, true] {
        let error = preflight_uretprobe_hazard(None, overridden)
            .expect_err("a flavor mismatch must refuse the preflight");
        let message = format!("{error:#}");
        assert!(message.contains("stale or mismatched"), "{message}");
        assert!(!message.contains("allow-uretprobe"), "{message}");
    }
}

#[test]
fn an_override_exit_warning_does_not_invent_target_or_kernel_facts() {
    let capture =
        crate::test_support::split_sources::item_body("src/run.rs", "fn capture_with_host");
    let warning = capture
        .split_once("    if accepted_uretprobe_risk && engine.expected_target_exit() {")
        .unwrap()
        .1
        .split_once("\n    }")
        .unwrap()
        .0;
    assert!(warning.contains("risk was explicitly accepted"));
    assert!(warning.contains("does not establish whether"));
    assert!(!warning.contains("syscall-confined"));
    assert!(!warning.contains("kernel measured to kill"));
    assert!(!warning.contains("death's fingerprint"));
}

#[test]
fn broken_stdout_closes_only_that_sink_and_file_continues() {
    let mut stdout = FailingWriter {
        kind: std::io::ErrorKind::BrokenPipe,
        fail_flush: false,
    };
    let mut stdout_open = true;
    let mut file = Some(Vec::new());
    emit_trace_line("final", &mut stdout, &mut stdout_open, &mut file).unwrap();
    assert!(!stdout_open);
    assert_eq!(file.unwrap(), b"final\n");
}

#[test]
fn trace_file_write_and_flush_errors_propagate() {
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut file = Some(FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: false,
    });
    assert!(emit_trace_line("x", &mut stdout, &mut stdout_open, &mut file).is_err());

    let mut flush = FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: true,
    };
    let mut open = true;
    assert!(flush_stdout(&mut flush, &mut open).is_err());
}

#[test]
fn discovery_stage_quantum_bounds_ticks_by_shared_allowance() {
    use crate::discovery::engine::{DISCOVERY_HELD_CAP, LIVE_DISCOVERY_DRAIN_QUANTUM};
    assert_eq!(discovery_stage_quantum(0, 0), LIVE_DISCOVERY_DRAIN_QUANTUM);
    assert_eq!(
        discovery_stage_quantum(100, 100),
        LIVE_DISCOVERY_DRAIN_QUANTUM
    );
    assert_eq!(
        discovery_stage_quantum(DISCOVERY_HELD_CAP - 96, 0),
        96,
        "the last room stages a partial quantum"
    );
    assert_eq!(
        discovery_stage_quantum(0, DISCOVERY_HELD_CAP - 96),
        96,
        "Engine-held records count against the same allowance"
    );
    assert_eq!(discovery_stage_quantum(DISCOVERY_HELD_CAP, 0), 0);
    assert_eq!(discovery_stage_quantum(0, DISCOVERY_HELD_CAP), 0);
    assert_eq!(
        discovery_stage_quantum(DISCOVERY_HELD_CAP, DISCOVERY_HELD_CAP),
        0,
        "saturation never underflows"
    );
    assert_eq!(
        discovery_stage_quantum(DISCOVERY_HELD_CAP + 1, 0),
        0,
        "over full still stages nothing"
    );
}

/// RED twin: one tick's staging drains the ring in pinned quanta
/// until it runs dry or the shared allowance fills, so a burst
/// drains in one tick instead of one quantum per tick.
#[test]
fn discovery_rounds_drain_bursts_in_pinned_quanta() {
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::engine::{DISCOVERY_HELD_CAP, LIVE_DISCOVERY_DRAIN_QUANTUM};
    fn records(count: u32) -> Vec<p11scope_ebpf_common::DiscoveryRecord> {
        (0..count)
            .map(|offset| {
                let mut record: p11scope_ebpf_common::DiscoveryRecord =
                    unsafe { std::mem::zeroed() };
                record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
                record.pid_tgid = u64::from(5_000_000 + offset) << 32;
                record
            })
            .collect()
    }
    // 600 scripted records: three rounds (256, 256, 88), not one.
    let mut session = ScriptedSession::with_records(records(600), 0);
    let total = drain_discovery_rounds(&mut session, 0).unwrap();
    assert_eq!(total, 600);
    assert_eq!(session.staged_discovery_len(), 600);
    assert_eq!(
        session.stage_calls,
        600usize.div_ceil(LIVE_DISCOVERY_DRAIN_QUANTUM)
    );
    // The shared allowance still bounds the drain: 5000 scripted
    // records stop at the cap in full rounds only.
    let mut session = ScriptedSession::with_records(records(5000), 0);
    let total = drain_discovery_rounds(&mut session, 0).unwrap();
    assert_eq!(total, DISCOVERY_HELD_CAP);
    assert_eq!(session.staged_discovery_len(), DISCOVERY_HELD_CAP);
    assert_eq!(
        session.stage_calls,
        DISCOVERY_HELD_CAP / LIVE_DISCOVERY_DRAIN_QUANTUM
    );
    // An empty ring stages nothing in one empty round.
    let mut session = ScriptedSession::with_records(records(0), 0);
    let total = drain_discovery_rounds(&mut session, 0).unwrap();
    assert_eq!(total, 0);
    assert_eq!(session.stage_calls, 1);
    // A saturated allowance stages nothing without touching the ring.
    let mut session = ScriptedSession::with_records(records(10), 0);
    let total = drain_discovery_rounds(&mut session, DISCOVERY_HELD_CAP).unwrap();
    assert_eq!(total, 0);
    assert_eq!(session.stage_calls, 0);
}

#[test]
fn stage_quiesced_discovery_items_stops_at_cap_with_overflow() {
    fn record(pid: u32) -> p11scope_ebpf_common::DiscoveryRecord {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.pid_tgid = (u64::from(pid)) << 32;
        record
    }
    use crate::events::DiscoveryItem;
    // Under the cap everything stages in order, malformed items count
    // without consuming room, and an empty read ends the poll.
    let script = vec![
        Some(DiscoveryItem::Record(record(1))),
        Some(DiscoveryItem::Malformed),
        Some(DiscoveryItem::Record(record(2))),
        None,
        Some(DiscoveryItem::Record(record(3))),
    ];
    let mut script = script.into_iter();
    let mut staged = Vec::new();
    let mut malformed = 0u64;
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| panic!("the probe runs only at the cap"),
        &mut staged,
        &mut malformed,
        4096,
        &mut overflow,
    );
    assert_eq!(
        staged
            .iter()
            .map(|record| record.pid_tgid)
            .collect::<Vec<_>>(),
        vec![1u64 << 32, 2u64 << 32]
    );
    assert_eq!(malformed, 1);
    assert!(!overflow);
    // At the cap the poll stops before dequeuing anything further: the
    // next record stays unread and the overflow flag trips exactly once.
    let script = vec![
        Some(DiscoveryItem::Record(record(10))),
        Some(DiscoveryItem::Record(record(11))),
    ];
    let mut script = script.into_iter();
    let mut staged = vec![record(9)];
    let mut malformed = 0u64;
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged,
        &mut malformed,
        1,
        &mut overflow,
    );
    assert_eq!(staged.len(), 1, "nothing past the cap is staged");
    assert_eq!(malformed, 0);
    assert!(overflow);
    assert_eq!(script.len(), 2, "the next record stays unread in the ring");
    // A zero cap overflows immediately without consuming anything.
    let script = vec![Some(DiscoveryItem::Record(record(20)))];
    let mut script = script.into_iter();
    let mut staged = Vec::new();
    let mut malformed = 0u64;
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged,
        &mut malformed,
        0,
        &mut overflow,
    );
    assert!(staged.is_empty() && malformed == 0 && overflow);
    assert_eq!(script.len(), 1);
}

/// H5 Decision 3: backlog service between frames keeps frame cadence.
/// The gate prioritizes a due frame, then a pending owned stop, then
/// backlog; a backlog pass counts no frame, forces no sweep and moves
/// no frame clock. Live: 600 staged renewals behind a long frame
/// interval drain in bounded 256-item quanta with a quiet end, pure
/// renewals report no plan change, and nothing is truncated. Both
/// loop arms service through the shared quantum and hand its dispatch
/// flag to the existing resync branch, without touching maps, the
/// snapshot, the render or the frame counter.
#[test]
fn discovery_backlog_service_keeps_frame_cadence() {
    use crate::discovery::engine::EngineSession as _;
    use crate::discovery::engine::session_fixture::ScriptedSession;

    // Due priority over one read: a due frame wins over everything, a
    // pending owned stop wins over backlog, backlog wins over idleness.
    let drain = Duration::from_secs(1);
    assert_eq!(
        discovery_due(drain, drain, || true, || true),
        Some(DiscoveryPass::Frame)
    );
    assert_eq!(
        discovery_due(Duration::ZERO, drain, || true, || true),
        Some(DiscoveryPass::PendingStop)
    );
    assert_eq!(
        discovery_due(Duration::ZERO, drain, || false, || true),
        Some(DiscoveryPass::Backlog)
    );
    assert_eq!(
        discovery_due(Duration::ZERO, drain, || false, || false),
        None
    );

    // A backlog pass is cadence-free: no frame counted, no forced
    // sweep, no frame-clock move.
    let mut frames = 41u64;
    let counted = count_discovery_pass(&mut frames, DiscoveryPass::Backlog);
    assert_eq!((frames, counted.force_full), (41, false));
    let tick = Instant::now();
    let mut frame_clock = tick;
    advance_trace_frame_clock(&mut frame_clock, DiscoveryPass::Backlog, tick + drain);
    assert_eq!(frame_clock, tick);

    // Live backlog behind a long frame interval: 600 staged EXEC
    // renewals over 200 pids stay under the 256-entry request map, so
    // every quantum is ordinary FIFO dispatch with no pressure episode.
    let mut engine = Engine::empty_for_test();
    let records = (0..600u32).map(|offset| {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
        record.pid_tgid = u64::from(5_000_000 + offset % 200) << 32;
        record.hook_ts_ns = u64::MAX;
        record
    });
    let mut session = ScriptedSession::with_records(records, 0);
    session
        .stage_discovery(600, engine.discovery_held_len())
        .unwrap();
    assert_eq!(session.staged_discovery_len(), 600);
    assert!(
        engine.discovery_backlog_pending(session.staged_discovery_len()),
        "staged transfers are schedulable backlog"
    );
    assert_eq!(
        discovery_due(
            Duration::ZERO,
            drain,
            || false,
            || engine.discovery_backlog_pending(session.staged_discovery_len())
        ),
        Some(DiscoveryPass::Backlog)
    );

    // One bounded quantum per opportunity: 256, then 256, then the 88
    // remainder. Each service returns with work outstanding instead of
    // draining internally, so the loop keeps its EVENTS/cancellation
    // turn between quanta.
    for (pass, expected) in [(1, 344), (2, 88), (3, 0)] {
        let outcome = engine.service_backlog_quantum(&mut session).unwrap();
        assert!(outcome.progressed, "pass {pass} moves retained work");
        assert_eq!(
            outcome.pending,
            expected != 0,
            "pass {pass} reports its remainder"
        );
        assert!(
            !outcome.changed,
            "pass {pass}: pure renewals change no plan, so no consumer resync"
        );
        assert_eq!(session.staged_discovery_len(), expected);
        assert_eq!(
            engine.pending_discovery_records_for_test(),
            0,
            "pass {pass} sheds nothing back"
        );
    }
    // The quiet end: nothing pending, no work, no signal.
    let quiet = engine.service_backlog_quantum(&mut session).unwrap();
    assert_eq!(
        (quiet.changed, quiet.progressed, quiet.pending),
        (false, false, false)
    );
    assert_eq!(
        engine.unvalidated_discovery_for_test(),
        0,
        "the staged drain loses nothing"
    );

    // Both loop arms share the contract: service through the bounded
    // quantum, schedule a zero sleep only on progressed remainder, hand
    // the dispatch flag to the existing resync branch, and touch no
    // maps, snapshot, render or frame count.
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, tick) in [("capture_profile", profile), ("capture_trace", trace)] {
        let arm = tick
            .split_once("DiscoveryPass::Backlog =>")
            .unwrap_or_else(|| panic!("{function} must match a backlog pass"))
            .1
            .split_once(".add_phase(SchedulingPhase::Discovery")
            .unwrap_or_else(|| panic!("{function}: backlog arm ends at the shared phase charge"))
            .0;
        assert!(
            arm.contains("service_backlog_quantum("),
            "{function}: the backlog arm services through the shared quantum"
        );
        assert!(
            arm.contains("note_discovery_backlog(outcome.pending && outcome.progressed)"),
            "{function}: only progressed remainder schedules a zero sleep"
        );
        assert!(
            arm.contains("(outcome.changed, false)"),
            "{function}: the dispatch flag reaches the existing resync branch"
        );
        for forbidden in [
            "metrics::read",
            "collection.fresh",
            "profile_tick_snapshot",
            "live_display",
            "frame_tick",
            "render",
            "drain_discovery_tick",
        ] {
            assert!(
                !arm.contains(forbidden),
                "{function}: the backlog arm touches no {forbidden}"
            );
        }
        assert_eq!(
            tick.matches("discovery_backlog_pending(").count(),
            1,
            "{function} reads the backlog predicate once per tick"
        );
        assert!(
            tick.contains("note_discovery_backlog(false)"),
            "{function} resets the backlog sleep flag every tick"
        );
    }
    // The cadence survived the whole scenario: counting the backlog
    // passes above moved nothing.
    assert_eq!(frames, 41);
}

/// H5 storage: quiescence staging is bounded in both modes. The
/// production splitter stages a live tick prefix, then repeated
/// production polls stage N+1 input up to the shared cap: peak
/// occupancy never exceeds it, the first unstaged record stays
/// unread, malformed items hold credits like records, and the owned
/// prefix drains in order. Unresolved N+1 reports truncation failure;
/// an empty quiescence stages nothing and reports nothing, and a
/// staged-at-cap poll over a proven-empty transport is the lossless
/// positive, never overflow. Both capture loops stage through the
/// shared helper — never a test-only
/// duplicate — and skip discovery polling once overflow trips while
/// EVENTS/stop polling continues.
#[test]
fn quiescence_discovery_storage_is_bounded_in_both_modes() {
    use crate::discovery::engine::DISCOVERY_HELD_CAP;
    use crate::events::DiscoveryItem;

    fn record(pid: u32) -> p11scope_ebpf_common::DiscoveryRecord {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.pid_tgid = (u64::from(pid)) << 32;
        record
    }

    // A live tick prefix through the production splitter: 4,095
    // staged records as if the ticks staged them, with the engine
    // holding nothing else, so the quiescence cap is the full 4,096.
    let engine = Engine::empty_for_test();
    let quiesce_cap = DISCOVERY_HELD_CAP.saturating_sub(engine.discovery_held_len());
    assert_eq!(quiesce_cap, 4_096);
    let prefix: Vec<DiscoveryItem> = (0..4_095u32)
        .map(|pid| DiscoveryItem::Record(record(pid)))
        .collect();
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(prefix);
    assert_eq!((staged_records.len(), staged_malformed), (4_095, 0));

    // N+1 across repeated polls: room for exactly one more unit. The
    // first poll stages it; the second record stays unread and the
    // overflow trips; a third poll stages nothing further.
    let mut script = vec![
        Some(DiscoveryItem::Record(record(4_095))),
        Some(DiscoveryItem::Record(record(4_096))),
    ]
    .into_iter();
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096, "peak occupancy is the cap");
    assert_eq!(staged_malformed, 0);
    assert!(overflow, "N+1 trips overflow");
    assert_eq!(script.len(), 1, "the first unstaged record stays unread");
    let mut script = vec![Some(DiscoveryItem::Record(record(4_097)))].into_iter();
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096, "no poll grows past the cap");
    assert_eq!(script.len(), 1, "a full poll consumes nothing");
    // The owned prefix drains in order: tick-staged items first, then
    // the quiesced item in arrival order.
    let order: Vec<u32> = staged_records
        .iter()
        .map(|record| (record.pid_tgid >> 32) as u32)
        .collect();
    assert_eq!(order, (0..4_096u32).collect::<Vec<_>>());

    // Malformed N+1 holds a credit like a record: it stages, trips
    // overflow, and the record behind it stays unread.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_095u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut script = vec![
        Some(DiscoveryItem::Malformed),
        Some(DiscoveryItem::Record(record(4_200))),
    ]
    .into_iter();
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!((staged_records.len(), staged_malformed), (4_095, 1));
    assert!(overflow);
    assert_eq!(script.len(), 1, "the record behind malformed stays unread");

    // A simulated 96-item engine hold shrinks the same cap: the helper
    // bounds prefix plus polls against 4,000, not 4,096.
    let held_cap = DISCOVERY_HELD_CAP.saturating_sub(96);
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..3_999u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut script = vec![
        Some(DiscoveryItem::Record(record(3_999))),
        Some(DiscoveryItem::Record(record(4_000))),
    ]
    .into_iter();
    let mut overflow = false;
    for _ in 0..3 {
        stage_quiesced_discovery_items(
            &mut script,
            |script| script.next().unwrap(),
            |_| false,
            &mut staged_records,
            &mut staged_malformed,
            held_cap,
            &mut overflow,
        );
    }
    assert_eq!(staged_records.len(), 4_000);
    assert!(overflow);
    assert_eq!(script.len(), 1);

    // Unresolved N+1 reports failure through the production note: the
    // sticky truncation fails a strict lossless verdict.
    let mut engine = Engine::empty_for_test();
    assert_eq!(engine.unvalidated_discovery_for_test(), 0);
    engine.note_quiesced_discovery_overflow();
    assert_eq!(engine.unvalidated_discovery_for_test(), 1);
    engine.note_quiesced_discovery_overflow();
    assert_eq!(
        engine.unvalidated_discovery_for_test(),
        2,
        "each unresolved quiescence is sticky evidence"
    );

    // The empty-Q positive: empty polls stage nothing, trip nothing,
    // and report nothing.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(Vec::new());
    let mut overflow = false;
    for _ in 0..3 {
        stage_quiesced_discovery_items(
            &mut (),
            |_| None,
            |_| panic!("the probe runs only at the cap"),
            &mut staged_records,
            &mut staged_malformed,
            quiesce_cap,
            &mut overflow,
        );
    }
    assert!(staged_records.is_empty() && staged_malformed == 0 && !overflow);
    let engine = Engine::empty_for_test();
    assert_eq!(
        engine.unvalidated_discovery_for_test(),
        0,
        "no overflow means no failure to report"
    );

    // The exact-N empty positive: staged at the cap with a
    // proven-empty transport stages nothing, trips nothing, and
    // consumes nothing — full occupancy alone is never loss.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_096u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut script = vec![None].into_iter();
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| true,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096);
    assert!(!overflow, "a proven-empty transport is lossless");
    assert_eq!(script.len(), 1, "the probe dequeues nothing");

    // The N+1 twin: staged at the cap with anything still unread
    // trips overflow and leaves the record unread.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_096u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut script = vec![Some(DiscoveryItem::Record(record(4_096)))].into_iter();
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096);
    assert!(overflow, "an unread record past the cap trips overflow");
    assert_eq!(script.len(), 1, "the N+1 record stays unread");

    // Both modes stage through the shared helper: exactly one call per
    // loop, the per-poll overflow guard plus the report guard, exactly
    // one failure report, and the shared-allowance cap computation.
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (function, tick) in [("capture_profile", profile), ("capture_trace", trace)] {
        assert_eq!(
            tick.matches("stage_quiesced_discovery_items(").count(),
            1,
            "{function} stages quiescence through the shared helper"
        );
        assert_eq!(
            tick.matches("if quiesce_overflow {").count(),
            2,
            "{function} guards both the poll and the report on overflow"
        );
        assert_eq!(
            tick.matches("note_quiesced_discovery_overflow()").count(),
            1,
            "{function} reports unresolved N+1 exactly once"
        );
        assert!(
            tick.contains("DISCOVERY_HELD_CAP"),
            "{function} caps quiescence against the shared allowance"
        );
    }
}

/// The exact-N/N+1 twins through the production quiescence
/// callback: a real discovery drain over scripted records, the
/// production dequeue closure, and the production position probe
/// (`producer == consumer` proves empty). At the cap over an empty
/// drain the probe returns lossless without dequeuing; with one
/// record still queued it trips overflow and the record stays
/// unread, decoding back intact afterwards.
#[test]
fn quiescence_exact_n_probes_production_drain_positions() {
    use crate::discovery::engine::DISCOVERY_HELD_CAP;
    use crate::events::{
        DiscoveryDrain, DiscoveryItem, ScriptedRecords, discovery_drain_positions,
    };

    fn record(pid: u32) -> p11scope_ebpf_common::DiscoveryRecord {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.pid_tgid = (u64::from(pid)) << 32;
        record
    }
    fn discovery_bytes(record: &p11scope_ebpf_common::DiscoveryRecord) -> Vec<u8> {
        // SAFETY: the shared repr(C) record is transported as these
        // exact raw bytes by the kernel ring buffer.
        unsafe {
            std::slice::from_raw_parts(
                (record as *const p11scope_ebpf_common::DiscoveryRecord).cast::<u8>(),
                size_of::<p11scope_ebpf_common::DiscoveryRecord>(),
            )
            .to_vec()
        }
    }
    // One production quiescence poll: the overflow guard plus the
    // shared helper with the production closures, verbatim.
    fn poll(
        drain: &mut DiscoveryDrain<ScriptedRecords>,
        staged_records: &mut Vec<p11scope_ebpf_common::DiscoveryRecord>,
        staged_malformed: &mut u64,
        quiesce_cap: usize,
        quiesce_overflow: &mut bool,
    ) {
        if *quiesce_overflow {
            return;
        }
        stage_quiesced_discovery_items(
            drain,
            |drain| drain.dequeue(),
            |drain| {
                let positions = discovery_drain_positions(drain);
                positions.producer == positions.consumer
            },
            staged_records,
            staged_malformed,
            quiesce_cap,
            quiesce_overflow,
        );
    }

    let engine = Engine::empty_for_test();
    let quiesce_cap = DISCOVERY_HELD_CAP.saturating_sub(engine.discovery_held_len());
    assert_eq!(quiesce_cap, 4_096);

    // Exact-N over a proven-empty drain: lossless, and the probe
    // dequeues nothing.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_096u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut drain = DiscoveryDrain::over(ScriptedRecords::records([], 0));
    let mut overflow = false;
    poll(
        &mut drain,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096);
    assert!(!overflow, "a proven-empty transport is lossless");
    let positions = discovery_drain_positions(&drain);
    assert_eq!(
        (positions.producer, positions.consumer),
        (0, 0),
        "the probe dequeues nothing"
    );

    // N+1 over a drain with one record still queued: overflow trips
    // and the record stays unread, decoding back intact afterwards.
    let (mut staged_records, mut staged_malformed) = split_staged_discovery(
        (0..4_096u32)
            .map(|pid| DiscoveryItem::Record(record(pid)))
            .collect(),
    );
    let mut queued = record(4_096);
    queued.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    let mut drain = DiscoveryDrain::over(ScriptedRecords::records([discovery_bytes(&queued)], 1));
    let mut overflow = false;
    poll(
        &mut drain,
        &mut staged_records,
        &mut staged_malformed,
        quiesce_cap,
        &mut overflow,
    );
    assert_eq!(staged_records.len(), 4_096);
    assert!(overflow, "an unread record past the cap trips overflow");
    let positions = discovery_drain_positions(&drain);
    assert_eq!(
        (positions.producer, positions.consumer),
        (8, 0),
        "the N+1 record stays unread"
    );
    let Some(DiscoveryItem::Record(back)) = drain.dequeue() else {
        panic!("the queued record reads back as a record");
    };
    assert_eq!(
        back.pid_tgid, queued.pid_tgid,
        "the unread record decodes back intact"
    );
}
#[cfg(feature = "h6-reexec-diagnostic")]
#[test]
fn reexec_diagnostic_actual_trace_branches_preserve_results() {
    use crate::attach::reexec_diagnostic::{Diagnostic, TraceCounts};
    struct Writer {
        error: Option<std::io::ErrorKind>,
        writes: usize,
    }
    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            match self.error {
                Some(kind) => Err(kind.into()),
                None => Ok(bytes.len()),
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let expected = [
        TraceCounts {
            calls: 1,
            accepted: 1,
            attempted: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            rejected: 1,
            attempted: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            limit_skipped: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            prior_error_skipped: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            attempted: 1,
            write_errors: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            attempted: 1,
            stdout_closed: 1,
            ..Default::default()
        },
        TraceCounts {
            calls: 1,
            accepted: 1,
            attempted: 1,
            stdout_closed: 1,
            ..Default::default()
        },
    ];
    for (mode, want) in expected.into_iter().enumerate() {
        let diag = Diagnostic::selected(true, true).unwrap();
        diag.matched_exec();
        let run = |diagnostic: Option<&Diagnostic>| {
            let plan = crate::plan::AttachPlan::from_slots(vec![]);
            let anchor = crate::events::EventsDomain::test_standin(901);
            let mut state =
                semantics::State::for_capture(&plan, CapturePolicy::Allowlisted, anchor.clone());
            let mut tracker = process::Tracker::for_producer(anchor, 16);
            let mut tracer = trace::Tracer::new(&plan);
            let mut event = call_event();
            event.image.task_cookie = if mode == 1 { 0 } else { 37 };
            let pid = u64::from(std::process::id());
            event.pid_tgid = (pid << 32) | pid;
            let domain = tracker.producer_domain();
            let mut remaining = Some(if mode == 2 { 0 } else { 2 });
            let mut writer = Writer {
                error: match mode {
                    4 => Some(std::io::ErrorKind::Other),
                    6 => Some(std::io::ErrorKind::BrokenPipe),
                    _ => None,
                },
                writes: 0,
            };
            let mut open = mode != 5;
            let mut file: Option<Vec<u8>> = None;
            let mut error = if mode == 3 {
                Some(anyhow::anyhow!("prior error"))
            } else {
                None
            };
            let result = reduce_trace_event_with_identities(
                domain,
                (
                    &mut remaining,
                    &mut state,
                    &mut tracker,
                    &Scope::Pid(std::process::id()),
                    &mut tracer,
                ),
                None,
                diagnostic,
                (&mut writer, &mut open, &mut file),
                &mut error,
                event,
            );
            (
                result.is_ok(),
                remaining,
                open,
                error.is_some(),
                writer.writes,
                tracer.raw_calls(),
                state.semantic_evidence(),
                tracker.evidence(),
            )
        };
        let control = run(None);
        let observed = run(Some(&diag));
        assert_eq!(
            control.6.semantic_history_drops,
            u64::from(mode == 1),
            "fixture must reach the intended history branch {mode}"
        );
        assert_eq!(
            observed, control,
            "diagnostics changed actual branch {mode}"
        );
        assert_eq!(diag.trace_counts(), want, "actual reducer branch {mode}");
    }
}

#[test]
fn pause_always_arm_failure_degrades_to_unpaused_with_gap() {
    // Never-stop: --pause always that fails to arm collects unpaused
    // with a named pause_unavailable gap (PARTIAL), not an abort.
    // RED: currently Err, aborting the capture.
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let child = spawn(sleeper.to_str().unwrap(), &[]);
    let signals = SignalState::new();
    let mut held = HeldPause::default();
    let mut coordinator = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        PauseCoordinator::preflight(crate::cli::PausePolicy::Always, &child, &mut io).unwrap()
    };
    held.arm_error = Some("scripted arm failure".into());
    let error = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        coordinator
            .arm(&mut io)
            .expect_err("scripted arm must fail")
    };
    assert!(error.required());
    assert!(!error.lifecycle());
    retire_pause_policy(error).expect("always arm failure gaps, not aborts");
    // The caller records one unavailable attempt (as the production
    // tick paths do); the status is partial and the verdict is PARTIAL.
    coordinator.note_unavailable();
    assert_eq!(coordinator.counters().unavailable, 1);
    assert_eq!(
        coordinator.counters().status(),
        crate::discovery::pause::PauseStatus::Partial
    );
}

#[test]
fn pause_always_successful_arm_needs_no_gap() {
    // Healthy twin: a successful --pause always arm needs no gap.
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let child = spawn(sleeper.to_str().unwrap(), &[]);
    let signals = SignalState::new();
    let mut held = HeldPause::default();
    let mut coordinator = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        PauseCoordinator::preflight(crate::cli::PausePolicy::Always, &child, &mut io).unwrap()
    };
    let outcome = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        coordinator.arm(&mut io).expect("arm succeeds")
    };
    assert_eq!(outcome, ArmResult::Armed);
    assert_eq!(coordinator.counters().unavailable, 0);
}

/// One unread unrelated cell is a typed per-cell gap, not a capture
/// abort: exact ring loss still emits its LOST line and the report
/// succeeds carrying the unknown bit. An unread ring cell keeps the
/// last report instead of failing, so the next exact tick self-heals.
#[test]
fn trace_loss_report_survives_an_unrelated_unread_cell() {
    use crate::metrics::{KernelEvidence, LEGACY_UNKNOWN_CELLS, LEGACY_UNKNOWN_RING_LOSS};
    for (cell, bit) in LEGACY_UNKNOWN_CELLS {
        let mut last = 5u64;
        let mut stdout = Vec::new();
        let mut open = true;
        let mut out_file: Option<Vec<u8>> = Some(Vec::new());
        let unknown = report_trace_loss_with(
            || {
                Ok(KernelEvidence {
                    ring_loss: 7,
                    unknown_cells: *bit,
                    ..KernelEvidence::default()
                })
            },
            &mut last,
            &mut stdout,
            &mut open,
            &mut out_file,
        )
        .unwrap();
        assert_eq!(unknown, *bit, "{cell} rides its typed gap bit");
        if *bit == LEGACY_UNKNOWN_RING_LOSS {
            assert_eq!(last, 5, "unread ring loss keeps the last report");
            assert!(stdout.is_empty(), "{cell} must not emit from unknown loss");
            assert!(out_file.as_ref().unwrap().is_empty());
        } else {
            assert_eq!(last, 7, "{cell} leaves exact loss reporting intact");
            assert_eq!(stdout, b"LOST 7 events\n", "{cell}");
            assert_eq!(out_file.as_ref().unwrap(), b"LOST 7 events\n", "{cell}");
        }
    }
}

/// Healthy and fatal twins: clean growth emits once, clean stillness
/// stays silent, and a missing map still fails instead of inventing
/// loss accounting.
#[test]
fn trace_loss_report_healthy_and_missing_map_twins() {
    use crate::metrics::KernelEvidence;
    let mut last = 5u64;
    let mut stdout = Vec::new();
    let mut open = true;
    let mut out_file: Option<Vec<u8>> = Some(Vec::new());
    let unknown = report_trace_loss_with(
        || {
            Ok(KernelEvidence {
                ring_loss: 7,
                ..KernelEvidence::default()
            })
        },
        &mut last,
        &mut stdout,
        &mut open,
        &mut out_file,
    )
    .unwrap();
    assert_eq!(unknown, 0);
    assert_eq!(last, 7);
    assert_eq!(stdout, b"LOST 7 events\n");
    assert_eq!(out_file.as_ref().unwrap(), b"LOST 7 events\n");
    stdout.clear();
    out_file.as_mut().unwrap().clear();
    let unknown = report_trace_loss_with(
        || {
            Ok(KernelEvidence {
                ring_loss: 7,
                ..KernelEvidence::default()
            })
        },
        &mut last,
        &mut stdout,
        &mut open,
        &mut out_file,
    )
    .unwrap();
    assert_eq!(unknown, 0);
    assert_eq!(last, 7);
    assert!(stdout.is_empty());
    assert!(out_file.as_ref().unwrap().is_empty());
    let mut last = 0u64;
    let mut stdout = Vec::new();
    let mut open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let unknown = report_trace_loss_with(
        || Ok(KernelEvidence::default()),
        &mut last,
        &mut stdout,
        &mut open,
        &mut out_file,
    )
    .unwrap();
    assert_eq!(unknown, 0);
    assert_eq!(last, 0);
    assert!(stdout.is_empty());
    let before = last;
    let error = report_trace_loss_with(
        || Err::<KernelEvidence, _>(anyhow::anyhow!("EVIDENCE map")),
        &mut last,
        &mut stdout,
        &mut open,
        &mut out_file,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("EVIDENCE map"));
    assert_eq!(last, before);
    assert!(stdout.is_empty());
}

/// The live tick survives an unrelated unread cell: the capture tick
/// continues (the capture completes) with the typed gap, and the LOST
/// line still reports exact loss. A strict loss read failed this
/// snapshot closure and `capture_tick_with` propagated the abort.
#[test]
fn live_trace_tick_continues_past_an_unrelated_unread_cell() {
    use crate::metrics::{KernelEvidence, LEGACY_UNKNOWN_ABI_REFUSALS};
    use crate::plan::AttachPlan;
    type LossTickContext = (AttachPlan, u64, Vec<u8>, bool, Option<Vec<u8>>);
    let plan = AttachPlan::from_slots(vec![]);
    let mut state = crate::semantics::State::new(&plan);
    let mut tracker =
        crate::process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 16);
    let mut malformed = 0u64;
    let mut scheduling = SchedulingAccumulator::default();
    let mut consumers = CaptureConsumers {
        state: &mut state,
        tracker: &mut tracker,
        tracer: None,
        malformed_records: &mut malformed,
        scheduling: &mut scheduling,
        stop_quiescence: Default::default(),
    };
    let mut context: LossTickContext = (AttachPlan::from_slots(vec![]), 5, Vec::new(), true, None);
    let tick = capture_tick_with(
        &mut context,
        &mut consumers,
        |context: &mut LossTickContext, _| Ok((false, false, &context.0)),
        |_| Ok(None),
        |_, _| Ok(None),
        |context, _| {
            report_trace_loss_with(
                || {
                    Ok(KernelEvidence {
                        ring_loss: 7,
                        unknown_cells: LEGACY_UNKNOWN_ABI_REFUSALS,
                        ..KernelEvidence::default()
                    })
                },
                &mut context.1,
                &mut context.2,
                &mut context.3,
                &mut context.4,
            )
            .map_err(ObserverFatal::lift_test)
        },
        |_| Ok(()),
    )
    .expect("an unrelated unread cell must not abort the tick");
    assert!(
        matches!(tick, CaptureTick::Continue { snapshot, .. }
                if snapshot == LEGACY_UNKNOWN_ABI_REFUSALS),
        "the tick continues with the typed gap: {tick:?}"
    );
    assert_eq!(context.1, 7);
    assert_eq!(context.2, b"LOST 7 events\n");
}

fn assert_loss_report_gaps_routing(body: &str) -> Result<(), String> {
    if body.contains("lost_events(session)?") {
        return Err("report_trace_loss must not take the strict loss read".into());
    }
    for marker in [
        "report_trace_loss_with(",
        "kernel_evidence_with_gaps(session)",
        "out_file,\n    )?;\n    Ok(())",
    ] {
        if !body.contains(marker) {
            return Err(format!("report_trace_loss must route through {marker}"));
        }
    }
    Ok(())
}

#[test]
fn trace_loss_report_reads_through_the_gaps_variant() {
    // Wiring pin with mutation controls: the production loss report
    // must read through the per-cell gaps variant, never the strict
    // abort-on-any-cell read. (A live Session cannot fail one map
    // cell on demand, so behavior below this routing is pinned
    // through the injectable report above.)
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn report_trace_loss");
    assert_loss_report_gaps_routing(body).unwrap();
    for (original, replacement, role) in [
        (
            "|| metrics::kernel_evidence_with_gaps(session),",
            "|| metrics::kernel_evidence(session),",
            "kernel_evidence_with_gaps(session)",
        ),
        (
            "report_trace_loss_with(",
            "lost_events(",
            "report_trace_loss_with(",
        ),
        (
            "|| metrics::kernel_evidence_with_gaps(session),",
            "|| metrics::lost_events(session)?,",
            "strict loss read",
        ),
        (
            "out_file,\n    )?;\n    Ok(())",
            "out_file,\n    ).ok(());\n    Ok(())",
            ")?;\n    Ok(())",
        ),
    ] {
        let mutant = body.replacen(original, replacement, 1);
        assert_ne!(mutant, body, "{role} mutation changes production source");
        let error = assert_loss_report_gaps_routing(&mutant).unwrap_err();
        assert!(error.contains(role), "{role}: {error}");
    }
}

/// Non-comment lines of one item body: the full-line `//` filter the
/// old whole-closure counts used, so per-item line counts sum to the
/// old total.
fn code_lines(body: &str) -> Vec<&str> {
    body.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect()
}

/// Source span of the nested `marker` fn inside one item body: from
/// the marker line through its balanced closing brace. String-,
/// char- and comment-aware, so braces in literals never corrupt the
/// span; fails closed unless the span ends on a `}` line at the
/// marker's own indent.
fn nested_fn_body<'a>(body: &'a str, marker: &str) -> &'a str {
    let start = body
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} moved"));
    let line_start = body[..start].rfind('\n').map_or(0, |at| at + 1);
    let indent: String = body[line_start..start]
        .chars()
        .take_while(|c| *c == ' ')
        .collect();
    let bytes = body.as_bytes();
    let mut i = start + marker.len();
    while bytes[i] != b'{' {
        i += 1;
    }
    let mut depth = 0usize;
    let mut end = 0usize;
    let mut s = i;
    while s < bytes.len() {
        match bytes[s] {
            b'"' => {
                s += 1;
                while bytes[s] != b'"' {
                    s += 1 + usize::from(bytes[s] == b'\\');
                }
                s += 1;
            }
            // A quote opens a char literal only in the exact
            // `'x'`/`'\..'` shapes: lifetimes never qualify.
            b'\'' if is_char_quote(bytes, s) => {
                s += 1;
                while bytes[s] != b'\'' {
                    s += 1 + usize::from(bytes[s] == b'\\');
                }
                s += 1;
            }
            b'/' if bytes.get(s + 1) == Some(&b'/') => {
                while s < bytes.len() && bytes[s] != b'\n' {
                    s += 1;
                }
            }
            b'/' if bytes.get(s + 1) == Some(&b'*') => {
                s += 2;
                while !(bytes[s] == b'*' && bytes.get(s + 1) == Some(&b'/')) {
                    s += 1;
                }
                s += 2;
            }
            b'{' => {
                depth += 1;
                s += 1;
            }
            b'}' => {
                depth -= 1;
                s += 1;
                if depth == 0 {
                    end = s;
                    break;
                }
            }
            _ => {
                s += 1;
            }
        }
    }
    assert!(end > 0, "{marker} never closes");
    let span = &body[line_start..end];
    let closing = span.rsplit('\n').next().unwrap_or("");
    assert_eq!(
        closing,
        format!("{indent}}}"),
        "{marker} must end on its own indent"
    );
    span
}

/// True when the quote at `s` opens a char literal (`'x'` or an
/// escape): lifetimes (`'a`, `'static`) never qualify.
fn is_char_quote(bytes: &[u8], s: usize) -> bool {
    bytes.get(s + 2) == Some(&b'\'')
        || bytes.get(s + 1) == Some(&b'\\') && bytes.get(s + 3) == Some(&b'\'')
}

/// Concatenated run reads are deny-by-default: a test may read the
/// whole run closure only through the absence/count helpers, the
/// order-pin reader, or item readers. This check fails on any direct
/// run-root read call anywhere in the tree.
#[test]
fn run_closure_source_reads_locate_only_through_items() {
    run_read_audit::run();
}

/// Mechanical audit behind
/// `run_closure_source_reads_locate_only_through_items`: every `.rs`
/// file is scanned (with `architecture/test-paths.txt` proving the
/// test files are covered, including ones with no tests name and no
/// `#[cfg(test)]` marker), and every `read`/`production`/
/// `read_ordered`/`read_chunks`/`production_chunks`/`read_with_root`
/// call naming the run root — by literal, const or alias — must live
/// in the two helper functions or the reasoned allowlist.
mod run_read_audit {
    /// Home of the two allowed helpers: direct run-root reads are
    /// exempt only inside these two functions in this file.
    const HELPER_HOME: &str = "src/test_support/split_sources.rs";
    const HELPER_FNS: &[&str] = &["assert_absent_in_run", "assert_count_in_run"];

    /// Files the walk must find (non-vacuity guard: a broken walker
    /// that scans nothing fails here instead of passing green).
    const MUST_FIND: &[&str] = &[
        "src/run/tests.rs",
        "src/run/capture_loop_tests.rs",
        "src/run/root_fence_runtime.rs",
        "src/discovery/engine_tests.rs",
        "src/test_support/split_sources.rs",
        "tests/artifact_contracts.rs",
    ];

    /// The run closure root whose whole-text reads this audit governs.
    const RUN_ROOT: &str = "src/run.rs";

    /// Whole-closure readers that take the root as their single path
    /// argument. `production_ordered` is deliberately absent: it is
    /// the blessed order-pin reader, not a positional tail.
    const WATCHED_SINGLE: &[&str] = &[
        "read",
        "production",
        "read_ordered",
        "read_chunks",
        "production_chunks",
    ];

    /// (file, enclosing fn, reason): legitimate run-root reads that
    /// are not concatenated-text tails. Each entry must match at
    /// least one call, so stale entries fail instead of lingering.
    const ALLOWLIST: &[(&str, &str, &str)] = &[(
        "tests/identity_guards.rs",
        "non_system_scopes_never_arm_file_learning",
        "production_chunks coordinate scan for the file-learning arming call: per-chunk scan, never indexes concatenated text; split-robustness is the pinned property",
    )];

    pub(super) fn run() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files: Vec<std::path::PathBuf> = Vec::new();
        for dir in ["src", "tests", "crates"] {
            collect_all_rs(&root.join(dir), &mut files);
        }
        for must in MUST_FIND {
            assert!(
                files.iter().any(|file| file == &root.join(must)),
                "read audit finds {must}"
            );
        }
        assert_test_paths_covered(root, &files);
        let mut violations: Vec<String> = Vec::new();
        let mut allowed: Vec<usize> = vec![0; ALLOWLIST.len()];
        for path in &files {
            let rel = path.strip_prefix(root).unwrap_or(path);
            let rel_str = rel.to_str().unwrap_or("");
            let text = std::fs::read_to_string(path)
                .unwrap_or_else(|_| panic!("read audit reads {}", rel.display()));
            // The needle names a string literal, so matching runs on raw
            // text (stripping would blank the very literal); the scanner
            // is string- and comment-aware, so a match always starts in
            // code. Whitespace may sit around the parens and args, so
            // wrapped calls match too.
            let stripped = strip_strings_and_comments(&text);
            let bodies = fn_bodies(&stripped);
            let bound = run_root_bindings(&text);
            for (name, abs, open) in watched_calls(&text) {
                let arg = if name == "read_with_root" {
                    second_arg_start(&text, open)
                } else {
                    Some(skip_gap(text.as_bytes(), open + 1))
                };
                let Some(arg) = arg else {
                    continue;
                };
                if !is_run_root_arg(&text, arg, &bound) {
                    continue;
                }
                let owner = bodies
                    .iter()
                    .find(|(_, start, end)| *start <= abs && abs < *end)
                    .map(|(name, _, _)| name.as_str())
                    .unwrap_or("<top>");
                let in_code = stripped.as_bytes().get(abs) != Some(&b' ');
                if !in_code {
                    continue;
                }
                if rel_str == HELPER_HOME && HELPER_FNS.contains(&owner) {
                    continue;
                }
                if let Some(slot) = ALLOWLIST
                    .iter()
                    .position(|(file, func, _)| *file == rel_str && *func == owner)
                {
                    allowed[slot] += 1;
                    continue;
                }
                violations.push(format!(
                    "{}:{}: {owner} holds a direct {name} run read",
                    rel.display(),
                    line_of(&text, abs)
                ));
            }
        }
        for (index, (file, func, _)) in ALLOWLIST.iter().enumerate() {
            assert!(
                allowed[index] > 0,
                "read audit allowlist entry unused: {file}::{func}"
            );
        }
        assert!(
            violations.is_empty(),
            "concatenated run reads outside the absence/count helpers:\n{}",
            violations.join("\n")
        );
    }

    /// Every `.rs` file under `dir`, recursively. Build output and
    /// vendored sources are not lane code and stay out.
    fn collect_all_rs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let entries =
            std::fs::read_dir(dir).unwrap_or_else(|_| panic!("read audit lists {}", dir.display()));
        for entry in entries {
            let path = entry
                .unwrap_or_else(|_| panic!("read audit reads {}", dir.display()))
                .path();
            if path.is_dir() {
                let skip = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| matches!(name, "target" | ".git" | "third-party"));
                if !skip {
                    collect_all_rs(&path, out);
                }
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    /// Every exact `architecture/test-paths.txt` entry present in
    /// the tree is covered by the walk: these are the test-only
    /// files no name pattern matches (no tests name, no
    /// `#[cfg(test)]` marker), so each present one is asserted
    /// scanned. Absent entries are another lane's files (lanes never
    /// edit this list), and patterns are prospective (some match
    /// nothing yet), so only the list shape is asserted non-vacuous.
    fn assert_test_paths_covered(root: &std::path::Path, files: &[std::path::PathBuf]) {
        let list = std::fs::read_to_string(root.join("architecture/test-paths.txt"))
            .expect("read audit reads architecture/test-paths.txt");
        let mut patterns = 0usize;
        let mut exact = 0usize;
        for line in list.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.contains('*') {
                patterns += 1;
                continue;
            }
            exact += 1;
            if root.join(line).is_file() {
                assert!(
                    files.iter().any(|file| file == &root.join(line)),
                    "read audit scans {line}"
                );
            }
        }
        assert!(
            patterns > 0 && exact > 0,
            "read audit parses test-paths.txt"
        );
    }

    /// Every watched-reader call start in code: `(name, name offset,
    /// open-paren offset)`. The scan is string- and comment-aware,
    /// so matches inside literals or comments never surface; the
    /// name must start at an identifier boundary, and the `(` after
    /// it is the right boundary (so `production_chunks_at` never
    /// matches `production_chunks`).
    fn watched_calls(text: &str) -> Vec<(String, usize, usize)> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut s = 0;
        while s < bytes.len() {
            if let Some(next) = skip_trivia(bytes, s) {
                s = next;
                continue;
            }
            let c = bytes[s];
            if c.is_ascii_alphabetic() || c == b'_' {
                let start = s;
                while s < bytes.len() && (bytes[s].is_ascii_alphanumeric() || bytes[s] == b'_') {
                    s += 1;
                }
                let word = &text[start..s];
                if WATCHED_SINGLE.contains(&word) || word == "read_with_root" {
                    let open = skip_gap(bytes, s);
                    if open < bytes.len() && bytes[open] == b'(' {
                        out.push((word.to_string(), start, open));
                    }
                }
                continue;
            }
            s += 1;
        }
        out
    }

    /// Idents the file binds to the run-root literal through a
    /// `const`, `static` or `let` (the alias forms a literal-only
    /// match would miss).
    fn run_root_bindings(text: &str) -> Vec<String> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut s = 0;
        while s < bytes.len() {
            if let Some(next) = skip_trivia(bytes, s) {
                s = next;
                continue;
            }
            let c = bytes[s];
            if c.is_ascii_alphabetic() || c == b'_' {
                let start = s;
                while s < bytes.len() && (bytes[s].is_ascii_alphanumeric() || bytes[s] == b'_') {
                    s += 1;
                }
                if matches!(&text[start..s], "const" | "static" | "let")
                    && let Some(ident) = binding_target(text, s)
                {
                    out.push(ident);
                }
                continue;
            }
            s += 1;
        }
        out
    }

    /// The bound ident when a `const`/`static`/`let` at `from`
    /// initializes to the run-root literal (through an optional type
    /// ascription), else `None`.
    fn binding_target(text: &str, from: usize) -> Option<String> {
        let bytes = text.as_bytes();
        let s = skip_gap(bytes, from);
        let (word, next) = read_ident(text, s)?;
        let (name, s) = if word == "mut" {
            let s = skip_gap(bytes, next);
            let (name, next) = read_ident(text, s)?;
            (name, next)
        } else {
            (word, next)
        };
        let mut s = skip_gap(bytes, s);
        // Optional `: Type` ascription (bracket-aware: `[u8; 14]`
        // carries a semicolon that must not end the scan).
        if bytes.get(s) == Some(&b':') {
            if bytes.get(s + 1) == Some(&b':') {
                return None;
            }
            s += 1;
            let mut depth = 0usize;
            while s < bytes.len() {
                match bytes[s] {
                    b'=' if depth == 0 => break,
                    b';' | b'{' | b'}' if depth == 0 => return None,
                    b'<' | b'(' | b'[' => depth += 1,
                    b'>' | b')' | b']' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                s += 1;
            }
        }
        if bytes.get(s) != Some(&b'=') || bytes.get(s + 1) == Some(&b'=') {
            return None;
        }
        let s = skip_gap(bytes, s + 1);
        let (content, _) = parse_string(text, s)?;
        if content == RUN_ROOT {
            Some(name)
        } else {
            None
        }
    }

    /// True when the argument at `arg` names the run root: the
    /// literal (plain or raw) or a file-local const/static/let
    /// alias, followed by the argument end.
    fn is_run_root_arg(text: &str, arg: usize, bound: &[String]) -> bool {
        if let Some((content, end)) = parse_string(text, arg) {
            if content != RUN_ROOT {
                return false;
            }
            return matches!(next_sigil(text.as_bytes(), end), Some(b')') | Some(b','));
        }
        if let Some((name, end)) = read_ident(text, arg) {
            if !bound.iter().any(|known| known == &name) {
                return false;
            }
            return matches!(next_sigil(text.as_bytes(), end), Some(b')') | Some(b','));
        }
        false
    }

    /// Start of the second argument: the first top-level comma past
    /// the open paren, string- and comment-aware (a nested first
    /// argument such as `Path::new(x)` must not end the scan early).
    fn second_arg_start(text: &str, open: usize) -> Option<usize> {
        let bytes = text.as_bytes();
        let mut depth = 0usize;
        let mut s = open + 1;
        while s < bytes.len() {
            if let Some(next) = skip_trivia(bytes, s) {
                s = next;
                continue;
            }
            match bytes[s] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth == 0 => return None,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => return Some(skip_gap(bytes, s + 1)),
                _ => {}
            }
            s += 1;
        }
        None
    }

    /// The identifier at `s`, or `None` when `s` starts none.
    fn read_ident(text: &str, s: usize) -> Option<(String, usize)> {
        let bytes = text.as_bytes();
        if s >= bytes.len() || !(bytes[s].is_ascii_alphabetic() || bytes[s] == b'_') {
            return None;
        }
        let mut end = s + 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        Some((text[s..end].to_string(), end))
    }

    /// The string literal at `s` (plain or raw) as `(content, end)`,
    /// or `None` when `s` starts none. Content is the raw slice:
    /// escape-obfuscated spellings never equal the run root.
    fn parse_string(text: &str, s: usize) -> Option<(String, usize)> {
        let bytes = text.as_bytes();
        let mut t = s;
        if bytes.get(t) == Some(&b'r') {
            t += 1;
            while bytes.get(t) == Some(&b'#') {
                t += 1;
            }
        }
        if bytes.get(t) != Some(&b'"') {
            return None;
        }
        if t == s {
            let mut end = t + 1;
            while end < bytes.len() {
                if bytes[end] == b'\\' {
                    end += 2;
                    continue;
                }
                if bytes[end] == b'"' {
                    return Some((text[t + 1..end].to_string(), end + 1));
                }
                end += 1;
            }
            return None;
        }
        let raw_hashes = t - (s + 1);
        let mut end = t + 1;
        while end < bytes.len() {
            if bytes[end] == b'"'
                && bytes[end + 1..].starts_with(&vec![b'#'; raw_hashes])
                && bytes.get(end + 1 + raw_hashes) != Some(&b'#')
            {
                return Some((text[t + 1..end].to_string(), end + 1 + raw_hashes));
            }
            end += 1;
        }
        None
    }

    /// First non-gap byte at or after `from`: whitespace and
    /// comments skipped, strings and idents left standing.
    fn next_sigil(bytes: &[u8], from: usize) -> Option<u8> {
        bytes.get(skip_gap(bytes, from)).copied()
    }

    /// Offset past whitespace and comments from `from`. Strings and
    /// idents are never trivia: the scan stops before them.
    fn skip_gap(bytes: &[u8], mut s: usize) -> usize {
        loop {
            while s < bytes.len() && bytes[s].is_ascii_whitespace() {
                s += 1;
            }
            if s < bytes.len()
                && bytes[s] == b'/'
                && let Some(next) = skip_trivia(bytes, s)
                && next > s
            {
                s = next;
                continue;
            }
            return s;
        }
    }

    /// Offset just past the comment, string or char literal starting
    /// at `s`, or `None` when `s` starts code. Lifetimes are never
    /// literals: a quote opens a char only in the exact `'x'` shape.
    fn skip_trivia(bytes: &[u8], s: usize) -> Option<usize> {
        if s >= bytes.len() {
            return None;
        }
        let rest = &bytes[s..];
        if rest.starts_with(b"//") {
            let mut t = s;
            while t < bytes.len() && bytes[t] != b'\n' {
                t += 1;
            }
            return Some(t);
        }
        if rest.starts_with(b"/*") {
            let mut depth = 0usize;
            let mut t = s;
            while t + 1 < bytes.len() {
                if bytes[t] == b'/' && bytes[t + 1] == b'*' {
                    depth += 1;
                    t += 2;
                } else if bytes[t] == b'*' && bytes[t + 1] == b'/' {
                    depth -= 1;
                    t += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    t += 1;
                }
            }
            return Some(t.max(s + 1));
        }
        let mut t = s;
        if bytes[t] == b'b' {
            t += 1;
        }
        let raw = t < bytes.len() && bytes[t] == b'r';
        if raw {
            t += 1;
            while t < bytes.len() && bytes[t] == b'#' {
                t += 1;
            }
        }
        if t < bytes.len() && bytes[t] == b'"' {
            let plain = t == s;
            let byte = t == s + 1 && bytes[s] == b'b';
            if plain || byte || raw {
                if !raw {
                    let mut end = t + 1;
                    while end < bytes.len() {
                        if bytes[end] == b'\\' {
                            end += 2;
                            continue;
                        }
                        if bytes[end] == b'"' {
                            return Some(end + 1);
                        }
                        end += 1;
                    }
                    return Some(end);
                }
                let hashes = t - s - usize::from(byte) - 1;
                let mut end = t + 1;
                while end < bytes.len() {
                    if bytes[end] == b'"' && bytes[end + 1..].starts_with(&vec![b'#'; hashes]) {
                        return Some(end + 1 + hashes);
                    }
                    end += 1;
                }
                return Some(end);
            }
            return None;
        }
        if raw || t > s {
            return None;
        }
        if bytes[s] == b'\'' && super::is_char_quote(bytes, s) {
            if bytes.get(s + 2) == Some(&b'\'') {
                return Some(s + 3);
            }
            return Some(s + 4);
        }
        None
    }

    /// `(name, start, end)` for every `fn` in already-stripped `text`
    /// (tests and helpers): plain brace balance from the signature's
    /// opening brace, since literals and comments are blanked.
    fn fn_bodies(text: &str) -> Vec<(String, usize, usize)> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            let is_fn = bytes[i..].starts_with(b"fn ")
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'));
            if !is_fn {
                i += 1;
                continue;
            }
            let mut j = i + 3;
            while j < bytes.len() && bytes[j] != b'{' && bytes[j] != b';' {
                j += 1;
            }
            if j >= bytes.len() || bytes[j] != b'{' {
                i = j + 1;
                continue;
            }
            let name: String = text[i + 3..j]
                .split(['(', '<', ' '])
                .next()
                .unwrap_or("")
                .to_string();
            let mut depth = 0usize;
            let mut s = j;
            let mut end = 0usize;
            while s < bytes.len() {
                match bytes[s] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = s + 1;
                            break;
                        }
                    }
                    _ => {}
                }
                s += 1;
            }
            if end > 0 && !name.is_empty() {
                out.push((name, i, end));
            }
            i = j + 1;
        }
        out
    }

    /// `text` with string literals (plain, raw and byte), char
    /// literals and comments blanked (offsets and newlines preserved).
    /// Lifetimes are never literals: a quote opens a char literal
    /// only in the exact `'x'`/`'\..'` shapes.
    fn strip_strings_and_comments(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = bytes.to_vec();
        let blank = |out: &mut Vec<u8>, s: usize| {
            if bytes[s] != b'\n' {
                out[s] = b' ';
            }
        };
        let mut s = 0;
        while s < bytes.len() {
            // Raw or byte strings: `r"..."`, `r#"..."#`, `b"..."`, `br"..."`.
            let mut t = s;
            if bytes[t] == b'b' {
                t += 1;
            }
            if t < bytes.len() && bytes[t] == b'r' {
                let mut h = t + 1;
                while h < bytes.len() && bytes[h] == b'#' {
                    h += 1;
                }
                if h < bytes.len() && bytes[h] == b'"' {
                    let hashes = h - t - 1;
                    for k in s..=h {
                        blank(&mut out, k);
                    }
                    s = h + 1;
                    while s < bytes.len() {
                        if bytes[s] == b'"' && bytes[s + 1..].starts_with(&vec![b'#'; hashes]) {
                            for k in s..s + 1 + hashes {
                                blank(&mut out, k);
                            }
                            s += 1 + hashes;
                            break;
                        }
                        blank(&mut out, s);
                        s += 1;
                    }
                    continue;
                }
            }
            match bytes[s] {
                b'"' => {
                    blank(&mut out, s);
                    s += 1;
                    while s < bytes.len() && bytes[s] != b'"' {
                        if bytes[s] == b'\\' {
                            blank(&mut out, s);
                            s += 1;
                        }
                        blank(&mut out, s);
                        s += 1;
                    }
                    if s < bytes.len() {
                        blank(&mut out, s);
                        s += 1;
                    }
                }
                b'\'' if is_char_literal(bytes, s) => {
                    blank(&mut out, s);
                    s += 1;
                    while s < bytes.len() && bytes[s] != b'\'' {
                        if bytes[s] == b'\\' {
                            blank(&mut out, s);
                            s += 1;
                        }
                        blank(&mut out, s);
                        s += 1;
                    }
                    if s < bytes.len() {
                        blank(&mut out, s);
                        s += 1;
                    }
                }
                b'/' if bytes.get(s + 1) == Some(&b'/') => {
                    while s < bytes.len() && bytes[s] != b'\n' {
                        blank(&mut out, s);
                        s += 1;
                    }
                }
                b'/' if bytes.get(s + 1) == Some(&b'*') => {
                    blank(&mut out, s);
                    blank(&mut out, s + 1);
                    s += 2;
                    while s + 1 < bytes.len() && !(bytes[s] == b'*' && bytes[s + 1] == b'/') {
                        blank(&mut out, s);
                        s += 1;
                    }
                    if s + 1 < bytes.len() {
                        blank(&mut out, s);
                        blank(&mut out, s + 1);
                        s += 2;
                    }
                }
                _ => {
                    s += 1;
                }
            }
        }
        String::from_utf8(out).expect("blanking preserves UTF-8")
    }

    /// True when the quote at `s` opens a char literal (`'x'` or an
    /// escape): lifetimes (`'a`, `'static`) never qualify.
    fn is_char_literal(bytes: &[u8], s: usize) -> bool {
        if bytes.get(s + 2) == Some(&b'\'') {
            return true;
        }
        bytes.get(s + 1) == Some(&b'\\') && bytes.get(s + 3) == Some(&b'\'')
    }

    /// 1-based line number of `offset` in `text`.
    fn line_of(text: &str, offset: usize) -> usize {
        text[..offset.min(text.len())]
            .chars()
            .filter(|c| *c == '\n')
            .count()
            + 1
    }
}
