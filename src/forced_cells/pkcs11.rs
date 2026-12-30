//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What is PKCS#11 in the forced-fault cells: the library, the program that
//! calls it, the capture, and what its report says.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::disturb;

/// A private copy of SoftHSM, so that no other process of the machine calls
/// the file under test.
pub(super) fn softhsm_copy(into: &Path, name: &str) -> PathBuf {
    let installed = [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ]
    .iter()
    .map(Path::new)
    .find(|path| path.exists())
    .expect("SoftHSM2 is installed");
    let copy = into.join(name);
    std::fs::copy(installed, &copy).expect("copy SoftHSM");
    copy
}

/// The configuration SoftHSM asks for before C_Initialize.
pub(super) fn softhsm_config(into: &Path) -> PathBuf {
    let tokens = into.join("tokens");
    std::fs::create_dir(&tokens).expect("token folder");
    let config = into.join("softhsm2.conf");
    std::fs::write(
        &config,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            tokens.display()
        ),
    )
    .expect("write the SoftHSM configuration");
    config
}

pub(super) fn client(into: &Path) -> PathBuf {
    disturb::compile("client.c", into, "client", &["-pthread", "-ldl"])
}

/// A child whose lines, from one of its streams, can be waited for.
pub(super) struct Lines {
    child: Child,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl Lines {
    fn follow(mut child: Child, stream: impl std::io::Read + Send + 'static) -> Self {
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        child.stdin.take();
        Self {
            child,
            lines,
            seen: Vec::new(),
        }
    }

    pub(super) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The rest of the first line that holds `text`.
    pub(super) fn wait_for(&mut self, text: &str, within: Duration) -> String {
        self.wait_for_line(1, text, within)
    }

    /// The same of the line that is number `which` of those.
    pub(super) fn wait_for_line(
        &mut self,
        mut which: usize,
        text: &str,
        within: Duration,
    ) -> String {
        let deadline = Instant::now() + within;
        let mut next = 0;
        loop {
            while next < self.seen.len() {
                if let Some((_, rest)) = self.seen[next].split_once(text) {
                    which -= 1;
                    if which == 0 {
                        return rest.trim().to_string();
                    }
                }
                next += 1;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => self.seen.push(line),
                Err(_) => panic!("no line with {text:?} within {within:?}: {}", self.tail()),
            }
        }
    }

    /// Whether a line waited past or seen at the end holds `text`.
    pub(super) fn saw(&self, text: &str) -> bool {
        self.seen.iter().any(|line| line.contains(text))
    }

    /// Everything it said so far.
    pub(super) fn said(&self) -> String {
        self.seen.join("\n")
    }

    fn tail(&self) -> String {
        let from = self.seen.len().saturating_sub(12);
        self.seen[from..].join("\n")
    }

    /// Interrupt it, as Ctrl-C does, and wait for the clean end. A cell
    /// stops its capture itself once the calls are made: how long a capture
    /// takes to start differs widely between machines.
    pub(super) fn stop(&mut self, within: Duration) {
        self.interrupt();
        self.finish(within);
    }

    /// Send what Ctrl-C sends to a child that still runs.
    pub(super) fn interrupt(&mut self) {
        assert!(
            self.child.try_wait().expect("poll a child").is_none(),
            "ended before it was stopped: {}",
            self.tail()
        );
        // SAFETY: the child is ours and, not yet waited for, keeps its number.
        let sent = unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGINT) };
        assert_eq!(sent, 0, "interrupt: {}", std::io::Error::last_os_error());
    }

    /// Wait for the end; it must be a clean one.
    pub(super) fn finish(&mut self, within: Duration) {
        let status = self.wait(within);
        assert!(status.success(), "{status}: {}", self.tail());
    }

    /// Wait for the end, whatever it says.
    pub(super) fn wait(&mut self, within: Duration) -> ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            while let Ok(line) = self.lines.try_recv() {
                self.seen.push(line);
            }
            if let Some(status) = self.child.try_wait().expect("poll a child") {
                while let Ok(line) = self.lines.recv_timeout(Duration::from_millis(200)) {
                    self.seen.push(line);
                }
                return status;
            }
            assert!(Instant::now() < deadline, "still running: {}", self.tail());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Lines {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // A failed cell is judged from its log, often from another machine:
        // everything the child said belongs in it.
        if std::thread::panicking() {
            self.seen.extend(self.lines.try_iter());
            eprintln!("--- child {} said:", self.child.id());
            for line in &self.seen {
                eprintln!("{line}");
            }
        }
    }
}

/// Start the client of `tests/fixtures/forced/client.c`.
pub(super) fn call(client: &Path, config: &Path, arguments: &[&std::ffi::OsStr]) -> Lines {
    let mut child = Command::new(client)
        .args(arguments)
        .env("SOFTHSM2_CONF", config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn the client");
    let stdout = child.stdout.take().expect("client stdout");
    Lines::follow(child, stdout)
}

/// The observer under test: `P11SCOPE_E2E_OBSERVER`, else the `p11scope`
/// built beside this test binary.
fn observer_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("P11SCOPE_E2E_OBSERVER") {
        let path = PathBuf::from(path);
        assert!(path.exists(), "P11SCOPE_E2E_OBSERVER is missing");
        return path;
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent()?.parent().map(|dir| dir.join("p11scope")))
        .filter(|path| path.exists())
        .expect("set P11SCOPE_E2E_OBSERVER or build p11scope beside the test binary")
}

/// The longest a capture runs if its cell never stops it.
pub(super) const CAPTURE_LIMIT: &str = "120s";

/// A capture, its lines those of stderr.
pub(super) fn observe(arguments: &[&std::ffi::OsStr]) -> Lines {
    let mut child = Command::new(observer_binary())
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn p11scope");
    let stderr = child.stderr.take().expect("observer stderr");
    Lines::follow(child, stderr)
}

pub(super) fn report(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).expect("read the report"))
        .expect("the report is JSON")
}

fn number(value: &serde_json::Value, what: &str) -> u64 {
    value
        .as_u64()
        .unwrap_or_else(|| panic!("{what} is no number: {value}"))
}

/// What a metrics report says of one library file.
pub(super) struct Hooked {
    /// Calls counted at any of its functions.
    pub(super) counted: u64,
    /// The first probe was being set, and the last one was set.
    pub(super) began_ns: u64,
    pub(super) attached_ns: u64,
    /// The times named as not observed.
    pub(super) unobserved: Vec<(u64, u64)>,
}

/// `None`: the report has no probes on `file`.
pub(super) fn hooked(report: &serde_json::Value, file: &Path) -> Option<Hooked> {
    let file = file.to_str().expect("a plain path");
    let inode = report["capture"]["modules"]
        .as_array()
        .expect("capture.modules")
        .iter()
        .find(|module| module["path"] == file)?["ino"]
        .clone();
    let counted = report["functions"]
        .as_array()
        .expect("functions")
        .iter()
        .filter(|function| function["module"]["ino"] == inode)
        .map(|function| number(&function["calls"], "calls"))
        .sum();
    let found = report["evidence"]["discovery"]
        .as_array()
        .expect("evidence.discovery")
        .iter()
        .find(|found| found["ino"] == inode)?;
    Some(Hooked {
        counted,
        began_ns: found["first_attach_points"]
            .as_array()
            .expect("first_attach_points")
            .iter()
            .map(|point| number(&point["began_ns"], "began_ns"))
            .min()?,
        attached_ns: number(&found["attached_at_ns"], "attached_at_ns"),
        unobserved: found["unobserved_windows"]
            .as_array()
            .map(|windows| {
                windows
                    .iter()
                    .map(|window| {
                        (
                            number(&window["start_ns"], "start_ns"),
                            number(&window["end_ns"], "end_ns"),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// The provider of `tests/fixtures/forced/sign-provider.c`.
pub(super) fn sign_provider(into: &Path) -> PathBuf {
    disturb::compile("sign-provider.c", into, "libsign.so", &["-shared", "-fPIC"])
}

/// The calls an inventory report's rows hold for one library file.
pub(super) struct Rows {
    /// In the rows of programs it names, by their process.
    pub(super) named: std::collections::BTreeMap<u32, u64>,
    /// At the library only, no program named.
    pub(super) unnamed: u64,
}

impl Rows {
    pub(super) fn all(&self) -> u64 {
        self.named.values().sum::<u64>() + self.unnamed
    }
}

fn list<'a>(value: &'a serde_json::Value, key: &str) -> &'a [serde_json::Value] {
    value[key]
        .as_array()
        .unwrap_or_else(|| panic!("the report has no list {key}"))
}

/// The library rows of one file; a file whose bytes changed has one for each
/// content.
fn modules(report: &serde_json::Value, inode: u64) -> Vec<&serde_json::Value> {
    let found: Vec<_> = list(report, "modules")
        .iter()
        .filter(|module| module["identity"]["inode"] == inode)
        .collect();
    assert!(!found.is_empty(), "no module with inode {inode}");
    found
}

fn module(report: &serde_json::Value, inode: u64) -> &serde_json::Value {
    let found = modules(report, inode);
    assert_eq!(found.len(), 1, "one library row for inode {inode}");
    found[0]
}

fn process_of(report: &serde_json::Value, caller: &serde_json::Value) -> u32 {
    let caller = list(report, "callers")
        .iter()
        .find(|row| row["id"] == *caller)
        .unwrap_or_else(|| panic!("no caller {caller}"));
    number(&caller["pid"], "pid") as u32
}

/// Edges, the departed callers folded into the library, and its use with no
/// caller. A folded row does not say which of its processes called.
pub(super) fn rows(report: &serde_json::Value, inode: u64) -> Rows {
    rows_of(report, module(report, inode))
}

/// [`rows`] for each content the file had.
pub(super) fn rows_by_content(report: &serde_json::Value, inode: u64) -> Vec<Rows> {
    let found = modules(report, inode);
    found.iter().map(|module| rows_of(report, module)).collect()
}

fn rows_of(report: &serde_json::Value, module: &serde_json::Value) -> Rows {
    let mut named = std::collections::BTreeMap::new();
    for edge in list(report, "edges") {
        if edge["module"] != module["id"] {
            continue;
        }
        let count = number(&edge["entries"]["count"], "entries.count");
        *named
            .entry(process_of(report, &edge["caller"]))
            .or_insert(0) += count;
    }
    let departed = &module["departed_use"];
    if !departed.is_null() {
        let processes = list(departed, "identities");
        assert_eq!(
            processes.len(),
            1,
            "one program uses each library: {departed}"
        );
        let process = number(&processes[0]["pid"], "pid") as u32;
        *named.entry(process).or_insert(0) +=
            number(&departed["entries"]["count"], "departed_use count");
    }
    let unbound = &module["unbound_use"];
    Rows {
        named,
        unnamed: if unbound.is_null() {
            0
        } else {
            number(&unbound["entries"], "unbound_use entries")
        },
    }
}

/// The count and the first call of a library whose calls the report gives to
/// no process at all: its program ended before a pass could look at it.
pub(super) fn counted_for_no_process(report: &serde_json::Value, inode: u64) -> Option<(u64, u64)> {
    let rows = rows(report, inode);
    if rows.unnamed == 0 || rows.all() != rows.unnamed {
        return None;
    }
    let first_ns = list(&module(report, inode)["unbound_use"], "executables")
        .iter()
        .map(|program| number(&program["first_call_ns"], "first_call_ns"))
        .min()
        .expect("the calls name their program file");
    Some((rows.unnamed, first_ns))
}

#[test]
fn calls_of_no_process_are_told_apart_from_a_programs_row() {
    let report = |row: u64, unbound: serde_json::Value| {
        serde_json::json!({
            "callers": [{"id": "c0", "pid": 7}],
            "modules": [{"id": "m0", "identity": {"inode": 9}, "departed_use": null,
                         "unbound_use": unbound}],
            "edges": [{"caller": "c0", "module": "m0", "entries": {"count": row}}],
        })
    };
    let unbound = serde_json::json!({
        "entries": 5, "executables": [{"first_call_ns": 30}, {"first_call_ns": 20}],
    });
    let null = serde_json::Value::Null;
    assert_eq!(
        counted_for_no_process(&report(0, unbound.clone()), 9),
        Some((5, 20))
    );
    assert_eq!(counted_for_no_process(&report(1, unbound), 9), None);
    assert_eq!(counted_for_no_process(&report(6, null.clone()), 9), None);
    assert_eq!(counted_for_no_process(&report(0, null), 9), None);
}

/// What the report says of the calls before its count of one library file.
#[derive(Debug)]
pub(super) struct Counting {
    /// The first counted call.
    pub(super) since_ns: u64,
    /// Calls before this are named as not counted.
    pub(super) uncounted_before_ns: Option<u64>,
    /// Calls before this are told as perhaps missing.
    pub(super) maybe_uncounted_before_ns: Option<u64>,
}

/// For a file that one program uses: from its row, or from the total of ended
/// programs once the row went there.
pub(super) fn counting(report: &serde_json::Value, inode: u64) -> Counting {
    let module = module(report, inode);
    let row = list(report, "edges")
        .iter()
        .find(|edge| edge["module"] == module["id"])
        .map(|edge| &edge["entries"]["coverage"]);
    let (coverage, since, [before, maybe_before]) = match row {
        Some(coverage) => (
            coverage,
            "since_ns",
            ["uncounted_before_ns", "maybe_uncounted_before_ns"],
        ),
        None => (
            &module["departed_use"]["entries"]["coverage"],
            "since_min_ns",
            ["uncounted_before_max_ns", "maybe_uncounted_before_max_ns"],
        ),
    };
    Counting {
        since_ns: number(&coverage[since], since),
        uncounted_before_ns: coverage[before].as_u64(),
        maybe_uncounted_before_ns: coverage[maybe_before].as_u64(),
    }
}

/// Every gap as (subject, reason), for what a cell asks of the texts.
pub(super) fn gaps(report: &serde_json::Value) -> Vec<(&str, &str)> {
    list(report, "gaps")
        .iter()
        .map(|gap| {
            let text = |key: &str| gap[key].as_str().unwrap_or_default();
            (text("subject"), text("reason"))
        })
        .collect()
}

/// How often the report tells the gap with this reason.
pub(super) fn repeats_of(report: &serde_json::Value, reason: &str) -> u64 {
    let gaps = list(report, "gaps").iter();
    gaps.filter(|gap| gap["reason"] == reason)
        .map(|gap| number(&gap["repeats"], "repeats"))
        .sum()
}

/// The number in the text of a gap that refuses calls: "N unattributed calls",
/// or "up to N calls made" after a library file changed.
fn refused_calls(gap: &serde_json::Value) -> Option<u64> {
    use crate::discovery::caller_registry::REFUSED_COUNT_SUBJECTS;
    if !REFUSED_COUNT_SUBJECTS
        .iter()
        .any(|name| gap["subject"] == *name)
    {
        return None;
    }
    let reason = gap["reason"].as_str().expect("a gap has a reason");
    let calls = [" unattributed calls", " calls made"]
        .iter()
        .find_map(|text| reason.split_once(text))
        .and_then(|(before, _)| before.rsplit(|c: char| !c.is_ascii_digit()).next())
        .and_then(|digits| digits.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("a refused count without its number: {reason}"));
    Some(calls * number(&gap["repeats"], "repeats"))
}

/// The calls that gaps name as those of this very program.
pub(super) fn named_in_gaps_of(report: &serde_json::Value, process: u32) -> u64 {
    let gaps = list(report, "gaps").iter();
    gaps.filter(|gap| gap["pid"] == process)
        .filter_map(refused_calls)
        .sum()
}

/// Calls the report refuses to put in a row and names in a gap: those of
/// `processes`, and those of no process it could tell.
pub(super) fn named_in_gaps(report: &serde_json::Value, processes: &[u32]) -> u64 {
    list(report, "gaps")
        .iter()
        .filter(|gap| {
            gap["pid"].is_null() || processes.iter().any(|process| gap["pid"] == *process)
        })
        .filter_map(refused_calls)
        .sum()
}

/// The calls of one library file that the recorder of key operations has in
/// its rows, or in the total of ended programs once a row went there, and
/// those without a row that a gap tells: of `process`, or of no process where
/// nothing but the number is left of them.
/// Prints both one by one, so that a failed comparison shows where the calls
/// went.
pub(super) fn key_operation_calls(
    report: &serde_json::Value,
    inode: u64,
    process: u32,
) -> (u64, u64) {
    use crate::discovery::caller_registry::{CALLS_WITHOUT_ROW_SUBJECT, UNROUTED_CALLER_SUBJECT};
    let module = module(report, inode);
    let live: u64 = list(report, "semantic_edges")
        .iter()
        .filter(|edge| edge["module"] == module["id"])
        .map(|edge| {
            let count = &edge["api_returns"]["count"];
            let reasons = &edge["coverage"]["reasons"];
            let caller = process_of(report, &edge["caller"]);
            eprintln!(
                "row {} of process {caller}: calls {count} lossy {} reasons {reasons}",
                edge["instance"], edge["coverage"]["lossy"],
            );
            assert_eq!(caller, process, "a row of another program");
            // A row has no number until its first call: a load of the library
            // that was given up before it was used. Such a row says so.
            let unused = count.is_null()
                && list(&edge["coverage"], "reasons")
                    .iter()
                    .any(|reason| reason == "no_calls");
            if unused {
                0
            } else {
                number(count, "api_returns.count")
            }
        })
        .sum();
    let departed = &module["departed_use"];
    let ended = if departed.is_null() {
        0
    } else {
        // The total has no processes apart, so it must be of this one only.
        let processes = list(departed, "identities");
        assert!(
            processes.len() == 1 && processes[0]["pid"] == process,
            "ended programs other than {process}: {departed}"
        );
        number(
            &departed["instances"]["api_returns"],
            "instances.api_returns",
        )
    };
    eprintln!("rows {live}, of ended programs {ended}");
    let named = list(report, "gaps")
        .iter()
        .filter(|gap| {
            let of_process = gap["pid"] == process;
            of_process && gap["subject"] == UNROUTED_CALLER_SUBJECT
                || (of_process || gap["pid"].is_null())
                    && gap["subject"] == CALLS_WITHOUT_ROW_SUBJECT
        })
        .map(|gap| {
            let reason = gap["reason"].as_str().expect("a gap has a reason");
            eprintln!("named, {} times: {reason}", gap["repeats"]);
            let calls: u64 = reason
                .split_once(" calls")
                .and_then(|(calls, _)| calls.parse().ok())
                .unwrap_or_else(|| panic!("lost calls without their number: {reason}"));
            calls * number(&gap["repeats"], "repeats")
        })
        .sum();
    (live + ended, named)
}

/// The rows of a program that ended may be folded into the total of its
/// library; its calls are told there.
#[test]
fn calls_of_an_ended_program_are_read_from_the_total_of_its_library() {
    let report = serde_json::json!({
        "callers": [],
        "semantic_edges": [],
        "modules": [{
            "id": "m0",
            "identity": { "inode": 7 },
            "departed_use": {
                "identities": [{ "pid": 41 }],
                "instances": { "api_returns": 25486 },
            },
        }],
        "gaps": [
            {
                "pid": 41,
                "subject": "calls without a proven provider load",
                "reason": "8517 calls: no scan proved the provider load they used",
                "repeats": 1,
            },
            {
                "pid": null,
                "subject": "calls missing from the key operations",
                "reason": "12 calls were read but could not be told when the recording ended",
                "repeats": 1,
            },
        ],
    });
    assert_eq!(key_operation_calls(&report, 7, 41), (25486, 8529));
}

/// A report of one library whose ended programs are folded into one total.
#[cfg(test)]
fn ended_programs(processes: &[u32]) -> serde_json::Value {
    let identities: Vec<_> = processes
        .iter()
        .map(|pid| serde_json::json!({ "pid": pid }))
        .collect();
    serde_json::json!({
        "callers": [],
        "semantic_edges": [],
        "modules": [{
            "id": "m0",
            "identity": { "inode": 7 },
            "departed_use": {
                "identities": identities,
                "identities_dropped": 0,
                "mechanisms": [{ "last_seen_ns": 5 }, { "last_seen_ns": 9 }],
            },
        }],
    })
}

#[test]
fn mechanisms_of_an_ended_program_are_read_from_the_total_of_its_library() {
    assert_eq!(mechanism_use(&ended_programs(&[41]), 7), vec![(41, 9)]);
}

#[test]
#[should_panic(expected = "cannot say when each last used a mechanism")]
fn the_total_of_two_ended_programs_gives_no_time_for_either() {
    mechanism_use(&ended_programs(&[41, 42]), 7);
}

/// A report of one library with one row of key operations.
#[cfg(test)]
fn one_row_of(process: u32) -> serde_json::Value {
    serde_json::json!({
        "callers": [{ "id": "c0", "pid": process }],
        "semantic_edges": [{
            "caller": "c0", "module": "m0", "instance": "i0",
            "api_returns": { "count": 5 },
            "coverage": { "lossy": false, "reasons": [] },
        }],
        "modules": [{ "id": "m0", "identity": { "inode": 7 }, "departed_use": null }],
        "gaps": [],
    })
}

#[test]
fn a_row_counts_for_its_own_program() {
    assert_eq!(key_operation_calls(&one_row_of(41), 7, 41), (5, 0));
}

#[test]
#[should_panic(expected = "a row of another program")]
fn a_row_of_another_program_is_no_call_of_this_one() {
    key_operation_calls(&one_row_of(42), 7, 41);
}

/// Calls told by their number alone are right only where the recording had
/// to be given up. In any other end they show a fault.
#[test]
fn calls_told_by_number_alone_need_a_forced_end() {
    let report = |gaps: &[(&str, &str)]| {
        let gaps: Vec<_> = gaps
            .iter()
            .map(|(subject, reason)| serde_json::json!({ "subject": subject, "reason": reason }))
            .collect();
        serde_json::json!({ "gaps": gaps })
    };
    let forced = (
        "joint finish abandoned",
        "joint finish settle bound reached",
    );
    let missing = "calls missing from the key operations";
    let unread = (
        missing,
        "12 calls were read but could not be told when the recording ended",
    );
    let more = (
        missing,
        "more calls may be missing: the last records could not be read",
    );
    let known = (
        missing,
        "2 calls: they could not be matched to the process and its provider",
    );
    for (gaps, good) in [
        (vec![], true),
        (vec![known], true),
        (vec![forced], true),
        (vec![forced, unread, more], true),
        (vec![unread], false),
        (vec![known, more], false),
    ] {
        let judged = std::panic::catch_unwind(|| check_end(&report(&gaps)));
        assert_eq!(judged.is_ok(), good, "{gaps:?}");
    }
}

/// The numbers of the stop line that the report must tell of.
pub(super) struct StopLine {
    pub(super) collected: u64,
    /// Refused by a known rule: they ask for functions, not for a key.
    pub(super) no_key_operation: u64,
}

pub(super) fn stop_line(said: &str) -> StopLine {
    let line = said.lines().find(|line| line.contains("semantic calls: "));
    let line = line.unwrap_or_else(|| panic!("no stop line: {said}"));
    let number = |name: &str| {
        let (_, rest) = line.split_once(name).expect("a name of the stop line");
        let digits = rest.trim_start().split(|c: char| !c.is_ascii_digit());
        digits
            .into_iter()
            .next()
            .and_then(|it| it.parse().ok())
            .expect("its number")
    };
    StopLine {
        collected: number("collected "),
        no_key_operation: number("no key operation "),
    }
}

/// Print whether the recording had to be given up at its end, and why. Only
/// then may the report tell calls by their number alone.
pub(super) fn check_end(report: &serde_json::Value) {
    let mut forced = false;
    let mut unexplained = Vec::new();
    for gap in list(report, "gaps") {
        let subject = gap["subject"].as_str().unwrap_or_default();
        let reason = gap["reason"].as_str().unwrap_or_default();
        if reason.ends_with("calls were read but could not be told when the recording ended")
            || reason.starts_with("more calls may be missing")
        {
            unexplained.push(reason);
        }
        if subject.starts_with("joint finish abandoned")
            || subject == "retained joint publication timed out"
        {
            forced = true;
            eprintln!("forced end: {subject}: {}", gap["reason"]);
        }
    }
    if !forced {
        eprintln!("no forced end");
        assert!(
            unexplained.is_empty(),
            "calls are missing after an end in order: {unexplained:?}"
        );
    }
}

/// Print the refusals of single calls: the report has no name of a function.
pub(super) fn print_refused_inputs(report: &serde_json::Value) {
    for gap in list(report, "gaps") {
        if gap["subject"] == "semantic input refused" {
            eprintln!(
                "refused, {} times: {} pid {}",
                gap["repeats"], gap["reason"], gap["pid"]
            );
        }
    }
}

/// What a cell saw, put into a folder that stays when the cell fails: the
/// report, the observer's lines and the calls that were really made.
pub(super) struct KeptWhenRed {
    files: Vec<(&'static str, String)>,
}

impl KeptWhenRed {
    pub(super) fn new(folder: &Path, said: &str) -> Self {
        let mut files = vec![("observer.stderr", said.to_string())];
        for name in ["report.json", "truth.txt"] {
            if let Ok(text) = std::fs::read_to_string(folder.join(name)) {
                files.push((name, text));
            }
        }
        Self { files }
    }
}

impl Drop for KeptWhenRed {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        let Ok(folder) = tempfile::Builder::new().prefix("red-cell.").tempdir() else {
            return eprintln!("nothing kept: no folder for it");
        };
        let folder = folder.keep();
        // The cell runs as root; whoever started it reads what it left.
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        let _ = std::fs::set_permissions(&folder, open);
        for (name, text) in &self.files {
            if let Err(error) = std::fs::write(folder.join(name), text) {
                eprintln!("not kept: {name}: {error}");
            }
        }
        eprintln!("kept in {}", folder.display());
    }
}

/// Print when things happened, in seconds after the first call: `others`,
/// then what the report says of the library. The report has no time for a
/// hook, only for the first and the last moment a program was counted.
pub(super) fn print_times(
    report: &serde_json::Value,
    inode: u64,
    first_call: u64,
    others: &[(&str, u64)],
) {
    let print = |what: &str, ns: Option<u64>| match ns {
        Some(ns) => eprintln!("{what}: {:+.3} s", (ns as f64 - first_call as f64) / 1e9),
        None => eprintln!("{what}: not told"),
    };
    for (what, ns) in others {
        print(what, Some(*ns));
    }
    for name in ["started_ns", "ended_ns"] {
        print(name, report["observation"][name].as_u64());
    }
    let module = module(report, inode);
    for edge in list(report, "edges") {
        if edge["module"] == module["id"] {
            let coverage = &edge["entries"]["coverage"];
            let count = &edge["entries"]["count"];
            eprintln!(
                "counted for {}: {count}",
                process_of(report, &edge["caller"])
            );
            print("  mapping seen", edge["mapping"]["first_seen_ns"].as_u64());
            print("  first count", edge["entries"]["first_seen_ns"].as_u64());
            print("  last count", edge["entries"]["last_seen_ns"].as_u64());
            print("  counted since", coverage["since_ns"].as_u64());
            print("  counted until", coverage["until_ns"].as_u64());
        }
    }
}

/// Print each wait of the key history that its watchdog had to end.
pub(super) fn print_waits(report: &serde_json::Value) {
    let waits: Vec<_> = list(report, "gaps")
        .iter()
        .filter(|gap| {
            gap["subject"]
                .as_str()
                .is_some_and(|it| it.contains("no progress"))
        })
        .collect();
    eprintln!("waits ended by the watchdog: {}", waits.len());
    for gap in waits {
        eprintln!("  {}: {}", gap["subject"], gap["reason"]);
    }
}

/// The processes the key-operation rows of one library file name, and when
/// each last used a mechanism.
pub(super) fn mechanism_use(report: &serde_json::Value, inode: u64) -> Vec<(u32, u64)> {
    let module = module(report, inode);
    let mut told: Vec<(u32, u64)> = list(report, "semantic_edges")
        .iter()
        .filter(|edge| edge["module"] == module["id"] && edge["mechanisms"].is_array())
        .map(|edge| {
            let last = last_seen(list(edge, "mechanisms"));
            (process_of(report, &edge["caller"]), last)
        })
        .collect();
    // The row of a program that ended may be folded into its library.
    let departed = &module["departed_use"];
    let ended = departed["mechanisms"].as_array();
    if let Some(mechanisms) = ended.filter(|mechanisms| !mechanisms.is_empty()) {
        let processes = list(departed, "identities");
        assert!(
            processes.len() == 1 && number(&departed["identities_dropped"], "dropped") == 0,
            "the total of several ended programs has one set of times for all of them, \
             so it cannot say when each last used a mechanism: {departed}"
        );
        let process = number(&processes[0]["pid"], "pid") as u32;
        told.push((process, last_seen(mechanisms)));
    }
    told
}

fn last_seen(mechanisms: &[serde_json::Value]) -> u64 {
    mechanisms
        .iter()
        .filter_map(|mechanism| mechanism["last_seen_ns"].as_u64())
        .max()
        .unwrap_or(0)
}
