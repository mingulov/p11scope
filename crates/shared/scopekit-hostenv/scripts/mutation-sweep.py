# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mutation sweep for scopekit-hostenv (fix round 2).

Applies one source mutant at a time to the lane, runs the targeted
test selectors, and reports KILLED/SURVIVED against the expected
verdict. A mutant that passes every targeted selector is re-checked
with the full crate suite before it may be called SURVIVED (an
elsewhere-kill still counts as killed). Restores the file after every
mutant (verified byte-identical), including on SIGTERM.

Mutant ID families: L (lease mechanism), C (caps live syscalls), R
(fix-1 regression sample; the round-1 script was uncommitted scratch
and did not survive, so the full round-1 set is not re-runnable —
these five guard test rot per area), K (checker guards, killed by
tests/checker_controls.rs), U (userns verdict construction), G
(recorder base-blob guard entries), W (wrong pinned hashes), S
(`--check-sources` probe), T (sweep self-hosting).

Usage: mutation-sweep.py [results-path] [--only=A,B] [--skip=C] [--append]
(default: $TMPDIR/scopekit-hostenv-mutation-results.txt).
Tokens are mutant IDs or same-prefix numeric ranges (`U01-U08`);
every token is validated (unknown/malformed/empty selections fail
with exit 2 before anything runs). Split `--only U01` form is refused;
use `--only=X`. Verdicts append incrementally (survive kills); a
non-empty results file is refused unless --append is passed, and
--append continues interrupted runs only: prior rows are strictly
parsed and included in the final verdict, while malformed rows or an
already-summarized file are refused. Each cargo run is bounded
(1800 s, covering queue waits); a timeout is NOT-RUN, never killed
or survived. Mutants apply via temp file + atomic rename with the
restore registered first, so a failed write cannot truncate a source.
Per-mutant outcome: KILLED (a test failed: exit 101 with failure
lines), KILLED-ELSEWHERE (full-suite kill), SURVIVED (full suite
green), SETUP-FAIL (needle not unique — always logged, never meets
an expectation), NOT-RUN (timeout, infra exit, or 101 without
failure lines such as a build break — no test ran, never meets an
expectation). Exit 0 iff every mutant meets its expected verdict
(1), 2 on selection errors. Cargo runs through p11-lock; the caller
sets TMPDIR to a private disk directory.
"""
import argparse
import os
import re
import signal
import subprocess
import sys

LANE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P11_LOCK = os.environ.get(
    "P11_LOCK", "/home/user/src/m/p11scope-ws/muse/bin/p11-lock"
)

# (id, relpath, find, replace, expect, note)
# expect: "kill" or "survive-<reason>".
MUTANTS = [
    # --- lease mechanism (finding #1) ---
    ("L01", "src/lease.rs",
     ".filter(|next| *next <= limit)",
     ".filter(|next| *next < limit)",
     "kill", "class limit off-by-one"),
    ("L02", "src/lease.rs",
     "LeaseClass::Worker => (1, 2 * policy.workers),",
     "LeaseClass::Worker => (1, policy.workers),",
     "kill", "worker pair factor dropped"),
    ("L03", "src/lease.rs",
     "usize::from(self.headroom >= self.immediate_fds) * self.immediate_fds",
     "usize::from(self.headroom > self.immediate_fds) * self.immediate_fds",
     "kill", "envelope gate strict"),
    ("L04", "src/lease.rs",
     "if state.census_complete || state.used != [0; 4] || policy.reserved() > policy.headroom {",
     "if state.census_complete || policy.reserved() > policy.headroom {",
     "kill", "reconcile ignores live leases"),
    ("L05", "src/lease.rs",
     "if state.census_complete || state.used != [0; 4] || policy.reserved() > policy.headroom {",
     "if state.used != [0; 4] || policy.reserved() > policy.headroom {",
     "kill", "reconcile allows double census"),
    ("L06", "src/lease.rs",
     "if state.census_complete || state.examined >= state.examined_limit {",
     "if state.census_complete || state.examined > state.examined_limit {",
     "kill", "examined budget off-by-one"),
    ("L07", "src/lease.rs",
     "LeaseClass::ImmediatePin\n            } else {\n                LeaseClass::Retained",
     "LeaseClass::Retained\n            } else {\n                LeaseClass::ImmediatePin",
     "kill", "pin immediate/batch swap"),
    ("L08", "src/lease.rs",
     "LeaseClass::ImmediateIo\n            } else {\n                LeaseClass::Worker",
     "LeaseClass::Worker\n            } else {\n                LeaseClass::ImmediateIo",
     "kill", "transient immediate/batch swap"),
    ("L09", "src/lease.rs",
     "        *cell = cell\n            .checked_sub(self.count)",
     "        let _ = cell\n            .checked_sub(self.count)",
     "kill", "drop discards the return"),
    ("L10", "src/lease.rs",
     "            owner: self.clone(),\n            cell: 4,",
     "            owner: self.clone(),\n            cell: 0,",
     "kill", "examined lease charges cell 0"),
    ("L11", "src/lease.rs",
     "        state.peak[cell] = state.peak[cell].max(next);",
     "        state.peak[cell] = next;",
     "kill", "peaks not sticky"),
    ("L12", "src/lease.rs",
     "            immediate_io: matches!(class, LeaseClass::ImmediateIo),",
     "            immediate_io: matches!(class, LeaseClass::ImmediatePin),",
     "kill", "routing flag on pin not io"),
    ("L13", "src/lease.rs",
     "        state.examined_limit = cap.min(policy.headroom.saturating_sub(policy.reserved()));",
     "        state.examined_limit = cap;",
     "kill", "examined cap unclamped"),
    ("L14", "src/lease.rs",
     "        Arc::ptr_eq(&self.owner.state, &owner.state)",
     "        true",
     "kill", "same_owner always true"),
    ("L15", "src/lease.rs",
     "        if state.census_complete || state.examined >= state.examined_limit {\n            return Err(LeaseError::NoHeadroom);",
     "        if state.census_complete || state.examined >= state.examined_limit {\n            return Err(LeaseError::BoundaryNotQuiescent);",
     "kill", "examined error kind swapped"),
    ("L16", "src/lease.rs",
     "        if state.census_complete {\n            0\n        } else {\n            state.examined_limit\n        }",
     "        state.examined_limit",
     "kill", "capacity open after census"),
    ("L17", "src/lease.rs",
     "                LeaseClass::Worker\n            },\n            2,",
     "                LeaseClass::Worker\n            },\n            1,",
     "kill", "transient spends one handle"),
    ("L18", "src/lease.rs",
     "        state.peak_total = state\n            .peak_total\n            .max(state.examined + state.used.iter().sum::<usize>());",
     "        let _ = state.peak_total;",
     "kill", "examined skips peak_total"),
    # --- caps live syscalls (finding #2) ---
    ("C01", "src/caps.rs",
     "    if unsafe { libc::syscall(libc::SYS_capset, &mut header, masked.as_ptr()) } != 0 {",
     "    if false {",
     "survive-nopriv", "capset skipped: unobservable from empty sets"),
    ("C02", "src/caps.rs",
     "    }\n    Ok(())\n}\n\n#[cfg(test)]",
     "    }\n    Err(io::Error::other(\"mutant\"))\n}\n\n#[cfg(test)]",
     "kill", "drop always errors"),
    ("C03", "src/caps.rs",
     "        effective: join_cap_words(data[0].effective, data[1].effective),\n        permitted: join_cap_words(data[0].permitted, data[1].permitted),",
     "        effective: join_cap_words(data[0].permitted, data[1].permitted),\n        permitted: join_cap_words(data[0].effective, data[1].effective),",
     "survive-nopriv", "eff/prm swap: both 0 unprivileged"),
    ("C04", "src/caps.rs",
     "pub fn read_sets_via_capget() -> io::Result<CapSets> {\n    let mut header = CapHeader {\n        version: 0x2008_0522,",
     "pub fn read_sets_via_capget() -> io::Result<CapSets> {\n    let mut header = CapHeader {\n        version: 0x2008_0521,",
     "kill", "capget version lie"),
    # --- fix-1 regression sample ---
    ("R1", "src/fd.rs",
     "held.saturating_add(scan_new) >= cap",
     "held.saturating_add(scan_new) > cap",
     "kill", "M02 breach off-by-one"),
    ("R2", "src/fd.rs",
     "errno == libc::EMFILE || errno == libc::ENFILE",
     "errno == libc::EMFILE",
     "kill", "M05 ENFILE arm dropped"),
    ("R3", "src/caps.rs",
     "pub const CAP_BPF_BIT: u32 = 39;",
     "pub const CAP_BPF_BIT: u32 = 38;",
     "kill", "M15 bit 39->38"),
    ("R4", "src/userns.rs",
     "matches!(self, Self::Nested)",
     "matches!(self, Self::Initial)",
     "kill", "M26 verdict flip"),
    ("R5", "src/allocator.rs",
     "pub const MALLOC_ARENA_CAP: i32 = 2;",
     "pub const MALLOC_ARENA_CAP: i32 = 4;",
     "kill", "M30 arena 2->4"),
    # --- userns verdict construction (fix round 3) ---
    ("U01", "src/userns.rs",
     "UserNsLinkOutcome::Parsed(INIT_USER_NS_INODE) => ObserverUserNs::Initial,",
     "UserNsLinkOutcome::Parsed(0) => ObserverUserNs::Initial,",
     "kill", "initial-inode comparison moved to 0"),
    ("U02", "src/userns.rs",
     "UserNsLinkOutcome::Malformed { escaped_link } => ObserverUserNs::Unknown(format!(\n            \"/proc/self/ns/user: unexpected link {escaped_link:?}\"\n        )),",
     "UserNsLinkOutcome::Malformed { .. } => ObserverUserNs::Nested,",
     "kill", "malformed treated as nested"),
    ("U03", "src/userns.rs",
     'ObserverUserNs::Unknown(format!("/proc/self/ns/user: {error}"))',
     'ObserverUserNs::Unknown(format!("{error}"))',
     "kill", "unreadable evidence prefix dropped"),
    ("U04", "src/userns.rs",
     "Self::Unknown(_) => None,",
     "Self::Unknown(_) => Some(false),",
     "kill", "unknown-as_bool claims nested"),
    ("U05", "src/userns.rs",
     "matches!(self, Self::Nested)",
     "matches!(self, Self::Initial)",
     "kill", "is_nested_proven flipped"),
    ("U06", "src/userns.rs",
     'std::fs::read_link("/proc/self/ns/user")',
     'std::fs::read_link("/proc/self/ns/pid")',
     "kill", "read owns the wrong namespace link"),
    ("U07", "src/userns.rs",
     "pub const INIT_USER_NS_INODE: u64 = 0xEFFF_FFFD;",
     "pub const INIT_USER_NS_INODE: u64 = 0xEFFF_FFFE;",
     "kill", "initial inode constant off by one"),
    ("U08", "src/userns.rs",
     'Self::Initial => "initial",\n            Self::Nested => "non-initial",',
     'Self::Initial => "non-initial",\n            Self::Nested => "initial",',
     "kill", "verdict labels swapped"),
    # --- recorder base-blob guard (fix round 4) ---
    ("G01", "scripts/record-parity.sh",
     '    "4aee9d85c456266dd096f1d1b5bedbcd89fd0f8a src/userns.rs" \\\n',
     "",
     "kill", "userns blob entry dropped from the guard"),
    ("G02", "scripts/record-parity.sh",
     '    "b0e181365d0414bd065fab8d3f04773b2c1ef7d9 src/render.rs" \\\n',
     "",
     "kill", "render blob entry dropped from the guard"),
    # --- wrong-pin mutants (fix round 5): only the positive twin kills.
    ("W01", "scripts/record-parity.sh",
     '"4aee9d85c456266dd096f1d1b5bedbcd89fd0f8a src/userns.rs"',
     '"0aee9d85c456266dd096f1d1b5bedbcd89fd0f8a src/userns.rs"',
     "kill", "userns pin first hex digit flipped"),
    ("W02", "scripts/record-parity.sh",
     '"b0e181365d0414bd065fab8d3f04773b2c1ef7d9 src/render.rs"',
     '"0e181365d0414bd065fab8d3f04773b2c1ef7d9 src/render.rs"',
     "kill", "render pin first hex digit flipped"),
    # --- --check-sources branch (fix round 5).
    ("S01", "scripts/record-parity.sh",
     'if [ "${1:-}" = "--check-sources" ]; then\n    echo "sources: base blobs verified"\n    exit 0\nfi\n',
     "",
     "kill", "check-sources probe deleted"),
    # --- older guard pins (fix round 6): drops + wrong pins.
    ("G03", "scripts/record-parity.sh",
     '    "ea01958c4fef89acc432a6fa6cedb9f965af2e5b src/fd_budget.rs" \\\n',
     "",
     "kill", "fd_budget blob entry dropped from the guard"),
    ("G04", "scripts/record-parity.sh",
     '    "ef96710ff6a17d14ec20dd6986e48adcba7fffa7 src/caps.rs" \\\n',
     "",
     "kill", "caps blob entry dropped from the guard"),
    ("G05", "scripts/record-parity.sh",
     '    "83abd444407a2a725561def92466e09e3abc8141 src/process_access.rs" \\\n',
     "",
     "kill", "process_access blob entry dropped from the guard"),
    ("G06", "scripts/record-parity.sh",
     '    "8532679cbc287617cdb77eea2d3e6aaebdd2d59d src/discovery/sweep_attribution.rs" \\\n',
     "",
     "kill", "sweep_attribution blob entry dropped from the guard"),
    ("W03", "scripts/record-parity.sh",
     '"ea01958c4fef89acc432a6fa6cedb9f965af2e5b src/fd_budget.rs"',
     '"0a01958c4fef89acc432a6fa6cedb9f965af2e5b src/fd_budget.rs"',
     "kill", "fd_budget pin first hex digit flipped"),
    ("W04", "scripts/record-parity.sh",
     '"ef96710ff6a17d14ec20dd6986e48adcba7fffa7 src/caps.rs"',
     '"0f96710ff6a17d14ec20dd6986e48adcba7fffa7 src/caps.rs"',
     "kill", "caps pin first hex digit flipped"),
    ("W05", "scripts/record-parity.sh",
     '"83abd444407a2a725561def92466e09e3abc8141 src/process_access.rs"',
     '"03abd444407a2a725561def92466e09e3abc8141 src/process_access.rs"',
     "kill", "process_access pin first hex digit flipped"),
    ("W06", "scripts/record-parity.sh",
     '"8532679cbc287617cdb77eea2d3e6aaebdd2d59d src/discovery/sweep_attribution.rs"',
     '"0532679cbc287617cdb77eea2d3e6aaebdd2d59d src/discovery/sweep_attribution.rs"',
     "kill", "sweep_attribution pin first hex digit flipped"),
    # --- sweep self-hosting (fix round 6): the setup-branch record call.
    ("T01", "scripts/mutation-sweep.py",
     '            record(mid, expect, "SETUP-FAIL",\n                   f"pattern occurs {occurrences}x, want 1x", note)\n',
     "",
     "kill", "setup-fail record dropped (fix-4 false green)"),
    # --- sweep self-hosting (fix round 7).
    ("T02", "scripts/mutation-sweep.py",
     "    rows = list(prior_rows)\n",
     "    rows = []\n",
     "kill", "prior-rows inclusion dropped (cumulative verdict blind)"),
    ("T03", "scripts/mutation-sweep.py",
     "    if (not append and os.path.isfile(path)\n            and os.path.getsize(path) > 0):",
     "    if False:",
     "kill", "stale-file guard dropped"),
    ("T04", "scripts/mutation-sweep.py",
     "        os.replace(tmp, path)\n",
     "        open(path, \"wb\").write(mutated)\n",
     "kill", "atomic replace reverted to truncating write"),
    ("T05", "scripts/mutation-sweep.py",
     "            if line.startswith(\"#\"):\n                if SUMMARY_RE.match(line):\n                    raise SelectionError(\n                        f\"{path} already closed by a summary; start a new file\")\n                raise SelectionError(f\"{path}:{lineno}: malformed comment line\")",
     "            if line.startswith(\"#\"):\n                continue",
     "kill", "closed-file refusal dropped (summaries silently skipped)"),
    ("T06", "scripts/mutation-sweep.py",
     "        try:\n            apply_mutant(path, original, mutated, _restoring)\n        except OSError as error:\n            record(mid, expect, \"SETUP-FAIL\",\n                   f\"apply failed: {error}\", note)\n            continue\n",
     "        apply_mutant(path, original, mutated, _restoring)\n",
     "kill", "apply-failure handler dropped (bare traceback)"),
    # --- checker guards (finding #3 class closure) ---
    ("K01", "scripts/check-callers.py",
     'bad_manifest = check_manifest_delta(root, base, set(touched) & manifest)',
     'bad_manifest = ""',
     "kill", "manifest validation dropped"),
    ("K02", "scripts/check-callers.py",
     "        depth0_starts = sorted(i for i, _, _, _ in items)",
     "        depth0_starts = []",
     "kill", "fn-span depth-0 cap dropped"),
    ("K03", "scripts/check-callers.py",
     "        if not attribute(EXACT_PATTERNS + COVER_PATTERNS, path, text):\n            continue",
     "        pass  # mutant: no attribution",
     "kill", "blanket attribution dropped"),
]


def selectors_for(mid):
    # One cargo run per mutant: the full lib suite is 0.03s, so no
    # name filter (a filter would also wrongly empty the integration
    # target it shares the run with).
    if mid.startswith("L"):
        return [["--lib", "--test", "differential_lease"]]
    if mid.startswith("C"):
        return [["--test", "differential_caps"]]
    if mid in ("R1", "R2"):
        return [["--lib", "--test", "differential_fd"]]
    if mid == "R3":
        return [["--lib", "--test", "differential_caps"]]
    if mid == "R4":
        return [["--lib", "--test", "differential_userns"]]
    if mid == "R5":
        return [["--lib", "--test", "differential_arena"]]
    if mid.startswith("K"):
        # Two runs: the controls must fail on their own. (A combined
        # run executes callers_closure first, whose verdict then
        # shadows the controls.)
        return [["--test", "checker_controls"], ["--test", "callers_closure"]]
    if mid.startswith("U"):
        # Differential target alone (cost rule: fast standalone file,
        # no lib suite). Every U mutant breaks a differential
        # assertion directly.
        return [["--test", "differential_userns"]]
    if mid.startswith("G"):
        return [["--test", "recorder_guard"]]
    if mid[0] in ("W", "S"):
        return [["--test", "recorder_guard"]]
    if mid.startswith("T"):
        return [["--test", "sweep_controls"]]
    raise AssertionError(f"no selectors for {mid}")


def worktree_root():
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=LANE, capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


# One cargo run may never hang the sweep: a mutant that hangs its
# tests is bounded here (its whole process group is killed) and
# reported as NOT-RUN, never as killed or survived. The budget covers
# p11-lock queue waits too (observed >10 min under contention), so a
# truly hung test is the only thing that should ever hit it.
RUN_TIMEOUT_S = 1800


def run_with_timeout(cmd, cwd, timeout_s):
    """Run cmd, killing its process group on timeout.

    Returns ("ok", returncode, stdout, stderr) or ("timeout", None,
    stdout, stderr) with whatever output was captured.
    """
    proc = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        out, err = proc.communicate()
        return ("timeout", None, out, err)
    return ("ok", proc.returncode, out, err)


def run_cargo(root, args):
    cmd = [
        P11_LOCK, "./scripts/cargo.sh", "+1.99.1", "test",
        "-p", "scopekit-hostenv",
    ] + args
    status, code, out, err = run_with_timeout(cmd, root, RUN_TIMEOUT_S)
    # Scan stdout and stderr: an aborting test binary (double panic in
    # a `Drop`, e.g. L10) loses its block-buffered stdout, but the
    # unbuffered stderr keeps the panicking thread names.
    killers = set()
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.endswith("FAILED") or stripped.startswith("---- "):
            killers.add(stripped)
    for line in err.splitlines():
        stripped = line.strip()
        if stripped.startswith("thread '") and "panicked at" in stripped:
            killers.add(stripped.split("panicked")[0].strip() + " panicked")
    if status == "timeout":
        return None, sorted(killers)
    return code, sorted(killers)


def classify_run(code, killers):
    """Classify one cargo run: PASS (exit 0), TEST-FAILED (exit 101
    with test-failure lines), or NO-VERDICT (anything else: timeout,
    infra exit, or 101 without failure lines such as a build break —
    no test ran, so nothing may count as killed)."""
    if code == 0:
        return "PASS"
    if code == 101 and killers:
        return "TEST-FAILED"
    return "NO-VERDICT"


# Outstanding (path, original-bytes) for the SIGTERM handler: a kill in
# the middle of a mutant run must still restore the file.
_restoring = []


def _on_term(signum, _frame):
    for path, original in _restoring:
        try:
            restore_file(path, original)
        except OSError:
            pass
    sys.exit(128 + signum)


KNOWN_IDS = [m[0] for m in MUTANTS]


class SelectionError(Exception):
    pass


def expand_token(token):
    """Expand one --only/--skip token to mutant IDs.

    Either a declared ID (`U01`) or a same-prefix numeric range
    (`U01-U08`, zero-padded width preserved). Anything else raises
    SelectionError: unknown IDs, malformed ranges, and empty matches
    fail loudly — a selection that runs nothing is an error, never
    an empty pass.
    """
    if "-" not in token:
        if token not in KNOWN_IDS:
            raise SelectionError(
                f"unknown mutant {token!r} (known: {','.join(KNOWN_IDS)})")
        return [token]
    parts = token.split("-")
    if len(parts) != 2:
        raise SelectionError(f"malformed range {token!r}: want PREFIXnn-PREFIXmm")

    def split_id(s):
        i = 0
        while i < len(s) and not s[i].isdigit():
            i += 1
        return s[:i], s[i:]

    plo, nlo = split_id(parts[0])
    phi, nhi = split_id(parts[1])
    if not plo or plo != phi or not nlo or not nhi or len(nlo) != len(nhi):
        raise SelectionError(
            f"malformed range {token!r}: want same-prefix equal-width bounds")
    if int(nlo) > int(nhi):
        raise SelectionError(f"reversed range {token!r}")
    ids = [f"{plo}{n:0{len(nlo)}d}" for n in range(int(nlo), int(nhi) + 1)]
    unknown = [i for i in ids if i not in KNOWN_IDS]
    if unknown:
        raise SelectionError(
            f"range {token!r} names unknown mutants: {','.join(unknown)}")
    return ids


def select_mutants(only_tokens, skip_tokens):
    """Resolve --only/--skip token lists to MUTANTS entries in declared
    order. An empty selection raises: running zero mutants is red."""
    if only_tokens:
        wanted = []
        for tok in only_tokens:
            wanted.extend(expand_token(tok))
    else:
        wanted = list(KNOWN_IDS)
    skipped = set()
    for tok in skip_tokens:
        skipped.update(expand_token(tok))
    selected = [m for m in MUTANTS if m[0] in wanted and m[0] not in skipped]
    if not selected:
        raise SelectionError("empty selection: nothing would run")
    return selected


# Per-mutant outcome. Only KILLED (either flavor) counts as killed;
# SETUP-FAIL and NOT-RUN meet no expectation: an unrun mutant is red.
KILLED = ("KILLED", "KILLED-ELSEWHERE")


def meets_expectation(expect, verdict):
    if verdict in KILLED:
        return expect == "kill"
    if verdict == "SURVIVED":
        return expect != "kill"
    return False


def parse_cli(argv):
    """Parse argv into (results_path_or_None, only_tokens, skip_tokens,
    append).

    Split `--only U01` form is REFUSED (brief-literal compliance; a
    bare value would otherwise be mistaken for a results path): use
    `--only=X`. Unknown flags, missing values, and extra positionals
    also raise SelectionError. Pure parsing: no files opened, no cargo.
    """
    for token in argv:
        if token in ("--only", "--skip"):
            raise SelectionError(
                f"split form {token} <ids> refused; use {token}=<ids>")
    parser = argparse.ArgumentParser(
        prog="mutation-sweep.py", exit_on_error=False,
        description="Scopekit-hostenv mutation sweep.",
    )
    parser.add_argument("results", nargs="?")
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--skip", action="append", default=[])
    parser.add_argument("--append", action="store_true",
                        help="append to a non-empty results file")
    try:
        ns = parser.parse_args(argv)
    except argparse.ArgumentError as error:
        raise SelectionError(str(error))
    only_tokens = [t for group in ns.only for t in group.split(",")]
    skip_tokens = [t for group in ns.skip for t in group.split(",")]
    return ns.results, only_tokens, skip_tokens, ns.append


def resolve_results_path(results_arg, append):
    """Resolve the results path, refusing to mix runs: appending to a
    non-empty file without --append raises (stale rows would taint the
    new evidence)."""
    path = (
        results_arg
        if results_arg
        else os.path.join(
            os.environ.get("TMPDIR", "/tmp"),
            "scopekit-hostenv-mutation-results.txt",
        )
    )
    if (not append and os.path.isfile(path)
            and os.path.getsize(path) > 0):
        raise SelectionError(
            f"results file {path} is non-empty; pass --append or remove it")
    return path


ROW_RE = re.compile(
    r"^(\S+) expect=(\S+) verdict=(\S+) note=(.*?) :: (.*)$")
SUMMARY_RE = re.compile(r"^# \d+/\d+ as expected$")
VERDICTS = ("KILLED", "KILLED-ELSEWHERE", "SURVIVED", "SETUP-FAIL", "NOT-RUN")


def load_prior_rows(path):
    """Strictly parse an --append target's existing rows for the
    cumulative verdict. Malformed lines, unknown IDs, ill-formed
    expectations, unknown verdicts, and already-closed (summarized)
    files raise: --append continues interrupted runs only, and every
    counted row must validate. Returns [(mid, expect, verdict, detail,
    note)] in file order."""
    rows = []
    with open(path, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                raise SelectionError(f"{path}:{lineno}: blank line")
            if line.startswith("#"):
                if SUMMARY_RE.match(line):
                    raise SelectionError(
                        f"{path} already closed by a summary; start a new file")
                raise SelectionError(f"{path}:{lineno}: malformed comment line")
            match = ROW_RE.match(line)
            if not match:
                raise SelectionError(f"{path}:{lineno}: malformed row")
            mid, expect, verdict, note, detail = match.groups()
            if mid not in KNOWN_IDS:
                raise SelectionError(f"{path}:{lineno}: unknown mutant {mid!r}")
            if expect != "kill" and not expect.startswith("survive-"):
                raise SelectionError(
                    f"{path}:{lineno}: malformed expectation {expect!r}")
            if verdict not in VERDICTS:
                raise SelectionError(f"{path}:{lineno}: unknown verdict {verdict!r}")
            rows.append((mid, expect, verdict, detail, note))
    return rows


def apply_mutant(path, original, mutated, registry):
    """Write mutated bytes to path atomically: temp file in the same
    directory, registry entry appended BEFORE the target is touched,
    then an atomic rename. On any failure the temp file is unlinked
    and the exception propagates with the target still holding the
    original bytes (restoring over them later is a harmless no-op)."""
    tmp = f"{path}.mutant-{os.getpid()}.tmp"
    appended = False
    try:
        with open(tmp, "wb") as fh:
            fh.write(mutated)
        registry.append((path, original))
        appended = True
        os.replace(tmp, path)
    except BaseException:
        if appended:
            registry.remove((path, original))
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def restore_file(path, original):
    """Write original bytes back atomically (temp file + rename), so
    a failed restore can never truncate the target either."""
    tmp = f"{path}.restore-{os.getpid()}.tmp"
    with open(tmp, "wb") as fh:
        fh.write(original)
    os.replace(tmp, path)


def main():
    root = worktree_root()
    try:
        results_arg, only_tokens, skip_tokens, append = parse_cli(sys.argv[1:])
        selected = select_mutants(only_tokens, skip_tokens)
        results_path = resolve_results_path(results_arg, append)
        prior_rows = (load_prior_rows(results_path)
                      if os.path.isfile(results_path) else [])
    except SelectionError as error:
        print(f"FATAL: {error}", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, _on_term)
    log = open(results_path, "a")

    def record(mid, expect, verdict, detail, note):
        rows.append((mid, expect, verdict, detail, note))
        print(f"{mid} expect={expect} verdict={verdict} :: {detail}", flush=True)
        log.write(
            f"{mid} expect={expect} verdict={verdict} note={note} :: {detail}\n")
        log.flush()
        os.fsync(log.fileno())

    rows = list(prior_rows)
    for mid, rel, find, replace, expect, note in selected:
        path = os.path.join(LANE, rel)
        with open(path, "rb") as fh:
            original = fh.read()
        occurrences = original.count(find.encode())
        if occurrences != 1:
            # Logged like every other row: an unapplied mutant is red,
            # never silently expected.
            record(mid, expect, "SETUP-FAIL",
                   f"pattern occurs {occurrences}x, want 1x", note)
            continue
        mutated = original.replace(find.encode(), replace.encode(), 1)
        try:
            apply_mutant(path, original, mutated, _restoring)
        except OSError as error:
            record(mid, expect, "SETUP-FAIL",
                   f"apply failed: {error}", note)
            continue
        try:
            verdict, detail = "SURVIVED", "green"
            for selector in selectors_for(mid):
                code, killers = run_cargo(root, selector)
                outcome = classify_run(code, killers)
                if outcome == "TEST-FAILED":
                    verdict = "KILLED"
                    detail = "; ".join(killers[:4])
                    break
                if outcome == "NO-VERDICT":
                    verdict = "NOT-RUN"
                    detail = (f"exit {code} without test-failure lines "
                              "(build break, signal death, timeout, or infra)")
                    break
            else:
                code, killers = run_cargo(root, [])
                outcome = classify_run(code, killers)
                if outcome == "TEST-FAILED":
                    verdict = "KILLED-ELSEWHERE"
                    detail = "; ".join(killers[:4])
                elif outcome == "NO-VERDICT":
                    verdict = "NOT-RUN"
                    detail = (f"exit {code} without test-failure lines "
                              "(build break, signal death, timeout, or infra)")
                else:
                    detail = "full suite green"
        finally:
            restore_file(path, original)
            with open(path, "rb") as fh:
                assert fh.read() == original, f"{mid}: restore mismatch"
            _restoring.pop()
        record(mid, expect, verdict, detail, note)
    bad = [r for r in rows if not meets_expectation(r[1], r[2])]
    log.write(f"# {len(rows) - len(bad)}/{len(rows)} as expected\n")
    log.close()
    print(f"\n{len(rows) - len(bad)}/{len(rows)} as expected; "
          f"results at {results_path}")
    for mid, expect, verdict, detail, note in bad:
        print(f"UNEXPECTED: {mid} expect={expect} verdict={verdict} :: {detail}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
