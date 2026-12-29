#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Independent oracle for the installed `p11scope inventory` acceptance (Task 6 C8).

Ground truth is the per-process ledger printed by
tests/fixtures/public-cli/inventory-ledger.c, never p11scope state. The oracle
reads a run directory written by scripts/qualify-inventory-native.sh:

  RUNDIR/run.json        the run manifest (MANIFEST_ID): providers, cells, observer runs
  RUNDIR/<ledger files>  workload stdout (IDENT/MAPPED/LEDGER/HELD/RETURNED/EXEC/ZOMBIE/DONE)
  RUNDIR/<run outputs>   per observer run: -o JSON, --event-log JSONL, optional PTY bytes

and checks, per observer run, that every ledgered (process image, provider) use
INSIDE THAT RUN'S CAPTURE WINDOW appears on the right caller and module with
coverage consistent with what the lane could observe, that an image idle during
the window holds no positive, that nothing is cross-attributed (also not by a
foreign process on a workload-private module), and that the JSON, the JSONL
stream and the dashboard frames agree. Every expectation and every output
string the oracle parses is a table in the TABLES block below, keyed on the
documented semantics of docs/schema/inventory-v1.md and inventory-events-v1.md
(SCHEMAS): a schema or dashboard revision (Task 7) edits tables, not logic.

Statuses: pass | fail | absent | unbound | nonqualifying | skip.
  absent         a native-only assertion found no native lane: FAIL when the run
                 expects the native lane, otherwise non-qualifying.
  unbound        a ledgered use accepted only as a module-level unbound positive
                 (plan §3.3); allowed for the roles/exec steps that table permits.
  nonqualifying  the run is incomplete by declaration (e.g. dashboard skipped).
Exit codes (EXIT): 0 qualified (no fail, no absent, no nonqualifying); 1 any
fail; 2 no fail but non-qualifying (absent or nonqualifying rows, e.g. a
`--lane scan` plumbing run); 64 usage. A run with zero passing assertions fails.

Clock assumption: ledger t0/t1 and p11scope's *_ns are both CLOCK_MONOTONIC and
are compared directly, which holds only while workload and observer share one
time namespace (host, vng guest). A container lane with its own time namespace
must translate ledger times by the namespace offset before running this oracle.

usage:
  inventory-native-oracle.py check RUNDIR        full oracle (exit codes above)
  inventory-native-oracle.py capacity-check DIR independent capacity population oracle
  inventory-native-oracle.py demotion-segment DIR   private one-pair accounting proof
  inventory-native-oracle.py ledgers RUNDIR      ledger self-consistency only
  inventory-native-oracle.py count-kind JSONL KIND   events of KIND (EVENT_KINDS key) so far
  inventory-native-oracle.py probe-help          read `p11scope --help` on stdin, print FLAG=0|1
  inventory-native-oracle.py record-pty OUT ROWS COLS BUDGET_S STOP_AFTER_S -- ARGV...
  inventory-native-oracle.py --self-test         synthetic pass + must-fail fixtures
"""

import json
import hashlib
import errno
import os
import re
import sys
import stat
import tempfile
from dataclasses import dataclass, field

# ===========================================================================
# TABLES — every expectation and every parsed output string lives here.
# ===========================================================================

ORACLE_ID = "p11scope-c8-oracle/2"
MANIFEST_ID = "p11scope-c8-run/2"
SCHEMAS = {
    "inventory": "p11scope/inventory/v1",
    "events": "p11scope/inventory-events/v1",
}
EXIT = {"qualified": 0, "failed": 1, "nonqualifying": 2, "usage": 64}

# --- inventory-v1 snapshot ---------------------------------------------------
# Seven keys since Task 6 C3: `until_ns` is null while capture runs and, after a
# stop, the frozen end of a watched interval (`since_ns..until_ns`). Nine since
# v0.8.3: calls before the instant in EARLIER_CALLS_KEYS are missing, or may be.
# The last reading of the counters and what waits for it take at most this long.
LAST_READING_NS = 1_000_000_000
EARLIER_CALLS_KEYS = ("uncounted_before_ns", "maybe_uncounted_before_ns")
COVERAGE_KEYS = frozenset({"state", "since_ns", "until_ns", "first_ns", "lossy", "reason", "detail",
                           *EARLIER_CALLS_KEYS})
COVERAGE_STATES = frozenset({"counted", "witnessed", "watched_no_use", "unknown"})
WATCH_STATE = "watched_no_use"
UNKNOWN_STATE = "unknown"
SCAN_ONLY_REASON = "scan_only"
OBSERVATION_OBSERVED = "observed"
OBSERVATION_LOSSY_ZERO = "unknown (usage observation lossy)"
SEMANTICS_OBSERVED = "observed"
# The documented reasons no semantic claim exists (edges[].semantics).
SEMANTICS_UNKNOWN_LABELS = frozenset({
    "unknown (semantic capture withheld)",
    "unknown (unauthoritative module)",
    "unknown (ambiguous descriptor)",
    "unknown (count-only slot)",
    "unknown (no operation evidence)",
    "unknown (same-file double-load)",
})
CALLER_LIVE_LIFECYCLE = "mapped"
MAPPING_LIVE = "mapped"
MAPPING_ENDED = "ended"
# A counted feed that lost records must say so in gaps[] (plan §3.5 note_capture_loss).
LOSS_GAP = re.compile(r"\bloss\b|\blost\b|lossy", re.I)
# The native lane binds counts but never claims the exact-image contract
# (docs/schema/inventory-v1.md), so positives carry scan_pinned callers and
# the report discloses the missing BPF image identity with this standing gap.
AUTHORITY_DISCLOSURE_SUBJECT = "exact image authority unavailable"
# O1 partial attach (fix round 1): failed endpoints make their module
# undercount (PARTIAL_ATTACH_SUBJECT in
# src/discovery/inventory_coordinator.rs) — counted uses are lower
# bounds, so COUNT-EXACT over the module is explicitly nonqualifying
# and the COUNT-WINDOW lower bound is clamped (saturation-shaped).
# Deferred endpoints undercount the same way under their own subject
# (DEFERRED_ATTACH_SUBJECT); the old subject stays matched for
# recorded streams that predate the fold.
PARTIAL_ATTACH = re.compile(r"endpoint attach (fail|defer)", re.I)
# Demoted edge (fix round 4, R4-N2): a demoted placement marks its edge
# (DEMOTED_COUNT_PLACED in src/discovery/caller_registry.rs) — the
# count is segment-relative growth from the base read, so the window
# judges the upper bound only and COUNT-EXACT is explicitly
# nonqualifying. Distinct from the rejected-demoted-count disclosure
# subject ("rejected demoted count": no edge carries that growth).
DEMOTED_PLACED = re.compile(r"demoted count placed", re.I)
# Unbound positive (plan §3.3, "used by an unidentified caller image").
UNBOUND_GAP = re.compile(r"unidentified caller|unbound (caller|witness)", re.I)
# A gap field naming when the unbound use happened (first match wins).
UNBOUND_GAP_TIME_KEYS = ("first_ns", "t0_ns", "witness_ns")
# R-C51-2 (controller, 2026-10-03): an image whose use bound to no caller is
# covered by a pid-less unbound gap of its module plus one row of the pass
# markers' `unbound_rows` counts (the product names no pid for never-admitted
# processes), from a pass committed at or after the image's first call. A
# short-lived image's row is sighted with no live caller.
COUNTED_SHORT_LIVED_REASONS = ("no_live_caller",)
# R-C51-1: an image that used the module before its caller's admission leaves
# the pair's only row unbound (read before the admission: no_live_caller;
# after: before_admission); the product then reads its caller's edge unknown
# `use_before_admission`, never a positive or a watch.
USE_BEFORE_ADMISSION = "use_before_admission"
# DR-LIVE-LABEL-LAG: a read-but-undecided first use of a watched edge.
# Transient: the finish flush decides every row, so the final snapshot
# never carries it — only mid-run frames and edge_observed records do.
PENDING_FIRST_USE_REASON = "pending_first_use"
# C7 C4/C5: a CALLER_USE pair insert failed, so some pair has use but no
# row and absence proves nothing. The edge reads unknown/`uncounted`
# (never 0) with a zero no consumer reads as fact, and no watch starts
# again in the capture. Choice 1 (controller-accepted): the trigger is
# BPF PairInsertFailure evidence only, never the userspace pair
# precondition — so the reason requires the gap below plus evidence
# naming PairInsertFailure in its detail, while counted positives frozen
# before the evidence stand (the exact-count exception).
UNCOUNTED_REASON = "uncounted"
PAIRS_UNCOUNTED_SUBJECT = "usage coverage pair insert failure"
PAIR_INSERT_EVIDENCE = re.compile(r"PairInsertFailure")
SCAN_ONLY_REASON = "scan_only"
# The only unknown reasons a scan-lane document gives (an unadmitted module
# reads not_admitted in either lane).
SCAN_LANE_REASONS = frozenset({SCAN_ONLY_REASON, "not_admitted", None})
# Preference order (UnboundPool.claim): before_admission rows serve only
# pre-admission images.
COUNTED_PREADMISSION_REASONS = ("before_admission", "no_live_caller")
# An exec-chain image's row may stay unbound by the binder's documented exec
# rules (inventory-v1 `unbound_reasons`: Rule 4 `exec_after_admission`, and
# `exec_transition`, `exec_coverage_gap`, `cookie_mismatch` for a nonleader
# exec) - never a loss, never a pid. Exec-only reasons come first so the
# shared reasons' rows stay for short-lived and leader-exit images (L-4).
COUNTED_EXEC_REASONS = ("exec_after_admission", "exec_transition", "exec_coverage_gap", "cookie_mismatch")
COUNTED_EXEC_CHAIN_REASONS = COUNTED_EXEC_REASONS + ("before_admission", "no_live_caller")
COUNTED_EXEC_PREADMISSION_REASONS = ("before_admission",) + COUNTED_EXEC_REASONS + ("no_live_caller",)
# The --system deep-scan selection bound (inventory --max-scan-pids).
SCAN_LIMIT_GAP = re.compile(r"selected \d+ for deep scanning", re.I)
# Retirement settlement after a stop (plan C5: "retirement: unsettled";
# activation `terminal_unsettled`). Path -> {document value: verdict}.
SETTLEMENT_PATHS = [
    (("observation", "retirement"), {"unsettled": "unsettled", "settled": "settled", "complete": "settled"}),
    (("observation", "settlement"), {"unsettled": "unsettled", "settled": "settled", "complete": "settled"}),
    (("observation", "terminal_unsettled"), {True: "unsettled", False: "settled"}),
    (("retirement",), {"unsettled": "unsettled", "settled": "settled", "complete": "settled"}),
]
# An object-shaped settlement value (e.g. {"state": "unsettled", "reason": ...})
# carries its verdict under the first of these keys; any other shape is rejected.
SETTLEMENT_OBJECT_KEYS = ("state", "verdict", "status", "settlement")
SETTLEMENT_GAPS = [(re.compile(r"\bunsettled\b", re.I), "unsettled")]
# Under the current contract Inventory has no quiescence protocol: a stop with a
# call still held must read unsettled (plan §1 activation, §6).
HELD_STOP_REQUIRES = "unsettled"
STOP_OK_RC = frozenset({0})
RUN_OK_RC = frozenset({0})

# --- inventory-events-v1 stream ----------------------------------------------
EVENT_KINDS = {
    "started": "started",
    "ended": "ended",
    "gap": "gap_recorded",
    "gap_repeated": "gap_repeated",
    "pass": "pass_committed",
    "caller": "caller_event",
    "edge": "edge_observed",
    "rotated": "rotated",
    "evicted": "retention_evicted",
}
# caller_event sub-kind -> field naming the incarnation it mints.
CALLER_EVENT_MINTS = {"admitted": "caller", "exec_retired": "new", "reused": "new"}
# C7 C4/C5: a count change that is not a class change emits at most once
# per edge per 10 s (EDGE_COUNT_EMIT_INTERVAL_NS); class changes —
# including log2 bucket jumps (Choice 2, controller-accepted) — stay
# immediate, and the final sweep stays exact.
COUNT_EMIT_INTERVAL_NS = 10_000_000_000

# --- presentation: dashboard frames and edge_observed derived states ---------
ACTIVITY = {
    "recent": "recently observed",
    "inflight": "operation initialized / in flight",
    "used": "used (recency unknown)",
    "quiet": "quiet",
    "lossy": "unknown (lossy)",
    "uncovered": "not covered",
    "unknown": "unknown",
}
CAPTURE = {
    "armed": "armed", "scan_only": "scan only", "refused": "refused",
    "retired": "retired", "lost": "coverage lost", "ended": "watch ended",
}
PRESENCE = {"mapped": "mapped", "unloaded": "unloaded", "exited": "process exited", "unknown": "unknown"}
EDGE_STATES = ("presence", "capture", "activity")
# DR-C5-EDGE replay also skips the additive identity_context: an
# edge_observed record is the snapshot edge verbatim plus the three
# derived states plus additive context, and the snapshot edge never
# carries that context (inventory-events-v1 `edge_observed`).
EDGE_REPLAY_SKIP = EDGE_STATES + ("identity_context",)
# Choice 3 (ACT re-rule): the recorded activity signal is per-pass
# ("rose since previous pass"), window-free. The dashboard display
# keeps its own trailing window, but frames never reach this oracle
# with a frame time, so DASH-EDGE-LABELS admits base-or-recent there.
FRAME = {
    "repaint": b"\x1b[H",
    "alt_on": b"\x1b[?1049h",
    "alt_off": b"\x1b[?1049l",
    "coverage_marker": b"coverage:",
    "ansi": re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]"),
    "header": re.compile(r"^p11scope inventory (\S+) \| (\d+) passes \| (\d+) callers (\d+) modules (\d+) edges"),
    "coverage": re.compile(r"^coverage: (\d+) gaps"),
    "identity": re.compile(r"^(?:> )?(.*) \[(c\d+)\] -> (.*) \[(m\d+)\]$"),
    "item_indent": "  ",
    "item_sep": " | ",
    "section": "---",
}
# Frame item key -> how the oracle derives the expected value.
FRAME_ITEMS = ("capture", "activity", "entries", "semantics")

# O3: at_ns stamps are u64 CLOCK_MONOTONIC nanoseconds (the JSON writer
# emits Rust u64s): exact int type within 0..u64::MAX. isinstance is
# bool-blind and unbounded, so it must never gate a clock.
U64_MAX = 2**64 - 1


def is_u64_clock(value):
    """Whether `value` is a well-formed u64 clock stamp."""
    return type(value) is int and 0 <= value <= U64_MAX


def saturation_coherent(count, saturated, cap):
    """O7 coherence arithmetic: saturated holds exactly at the cap."""
    return saturated == (count == cap)


def count_window_ok(count, saturated, lo, hi):
    """O7 window arithmetic: a saturated feed is clamped at the cap, so
    the lower bound cannot hold it; the upper bound still can."""
    return (saturated or lo <= count) and count <= hi


def is_saturated_artifact(entries):
    """Whether the edge's saturation triple earns the saturated
    exemptions: production-shaped (fixed u64::MAX cap, u64 count,
    Boolean flag) and actually saturated at the cap. Anything else —
    a forged cap, a non-u64 count, a non-Boolean flag — earns no
    exemption (COUNT-SATURATED fails it separately)."""
    cap, count, saturated = entries.get("cap"), entries.get("count"), entries.get("saturated")
    return (type(cap) is int and cap == U64_MAX
            and type(count) is int and 0 <= count <= U64_MAX
            and type(saturated) is bool
            and saturated and count == cap)

# --- CLI probe ----------------------------------------------------------------
HELP_PROBE = {"usage": "p11scope inventory", "flags": {"capture": "--capture", "manifest": "--manifest"}}

# --- workload roles -------------------------------------------------------------
@dataclass(frozen=True)
class Role:
    bind: str  # required | optional: may a used image fall back to an unbound gap?
    scan_presence: str  # required: a scan document must hold the live edge
    native_states: frozenset  # coverage allowed on the role's in-window used edges
    require_counted_when_attested: bool
    what: str
    # C7 C5: the role's used edges read counted unconditionally (the P1/P2
    # ledger cells, Counted even for unattested B), whatever attested
    # delivery says. Since v0.3.0 the native lane counts every bound row.
    require_counted: bool = False


USED = frozenset({"counted", "witnessed"})
IDLE = frozenset({WATCH_STATE, UNKNOWN_STATE})
ROLES = {
    "P1": Role("required", "required", USED, True, "attested provider A with Digest/AES-GCM/HMAC",
               require_counted=True),
    "P2": Role("required", "required", USED, False, "byte-identical copy B, distinct inode, unattested",
               require_counted=True),
    "P3": Role("required", "required", IDLE, False, "maps A and C, never calls them"),
    "P4": Role("optional", "optional", USED, False, "~100 ms CLI calling A"),
    "P5": Role("optional", "optional", USED, False, "exec chain (bind per EXEC_HOW_BIND)"),
    "P6": Role("required", "required", USED, False, "held call in the held provider, SIGINT"),
    "P7": Role("required", "required", USED, True, "late dlopen of A after capture start"),
    "LX": Role("optional", "optional", USED, False, "leader pthread_exit, worker keeps calling"),
}
# Exec chain: how an image was reached decides whether it must bind (plan §3.3:
# a leader exec is an exact exec_id transition; a non-leader exec changes the
# cookie answer and may leave the row unbound).
EXEC_HOW_BIND = {"initial": "required", "leader": "required", "thread": "optional"}
# Optional-bind cells must still bind at least one image per run.
OPTIONAL_CELL_MIN_BOUND = 1
# Counted = a counting feed. Before C7 C4 only the Detailed subset for
# operator-attested providers counted; per-pair BPF counts shipped (C1
# entry_count, C4 publish), so the native lane counts every bound row and
# attestation no longer gates the state (flipped C7 C5).
COUNTED_NEEDS_ATTESTED = False
# C7 C5 (r1 T3.5): the P1/P2 ledger cells pin counted edges with exact
# entry counts — including Counted for the unattested byte-copy B — via
# Role.require_counted above, overriding COUNTED_NEEDS_ATTESTED for those
# roles; other roles still accept the witnessed/count distinction.
# Runs the qualification needs, and the roles each must cover.
REQUIRED_RUNS = {
    "system": frozenset({"P1", "P2", "P3", "P4", "P5", "P7", "LX"}),
    "stop": frozenset({"P6"}),
    "dashboard": frozenset({"P1", "P2", "P3", "P7"}),
}
# Runs whose absence the manifest may declare (then the run is non-qualifying).
SKIPPABLE_RUNS = frozenset({"dashboard"})

# --- ledger -----------------------------------------------------------------------
# C7 C5 ledger rule (binding): ledger `calls` counts ATTACH-side calls
# only. BPF increments entry_count on entry-probe fire, so only calls
# through attached function-table endpoints count; the dlsym C_GetFunctionList
# entry — the call that receipts the table, not a call through it — is
# excluded (Use.table_calls). Error-returning calls are included: entry,
# not return, is what both the ledger and BPF count.
# O8 receipt boundary: the exclusion is acquisition-only — the
# setup-phase dlsym call, never made through an attached slot. A dlsym
# name alone does not exempt a call made after the endpoint is armed:
# through-table calls count whatever they are named. LEDGER-COUNTS pins
# exactly one setup C_GetFunctionList per provider, so the fixture
# never holds an ambiguous second setup one.
SYMBOL_ENTRY_FUNCTIONS = frozenset({"C_GetFunctionList"})
WITNESS_SLACK_NS = 20_000_000
EXEC_GAP_MIN_NS = 4 * WITNESS_SLACK_NS
OP_CATEGORY = {
    "C_DigestInit": "digest", "C_EncryptInit": "encrypt", "C_DecryptInit": "decrypt",
    "C_SignInit": "sign", "C_VerifyInit": "verify", "C_GenerateKey": "generate_key",
}
MAIN_PLAN = [("C_DigestInit", "0x250"), ("C_Digest", "0x250"), ("C_GenerateKey", "0x1080"),
             ("C_EncryptInit", "0x1087"), ("C_Encrypt", "0x1087"), ("C_GenerateKey", "0x350"),
             ("C_SignInit", "0x251"), ("C_Sign", "0x251")]
SETUP_FNS = ["C_GetFunctionList", "C_Initialize", "C_GetSlotList", "C_OpenSession", "C_Login"]
TEARDOWN_FNS = ["C_Logout", "C_CloseSession", "C_Finalize"]
LEDGER_KINDS = ("IDENT", "MAPPED", "LEDGER", "HELD", "RETURNED", "EXEC", "ZOMBIE", "DONE", "READY",
                "LEDGER_UNFLUSHED")
ZOMBIE_STATE = "Z"

# ===========================================================================
# Results
# ===========================================================================

STATUSES = ("pass", "fail", "absent", "unbound", "nonqualifying", "skip")


class Results:
    def __init__(self, expect_lane):
        self.expect_lane = expect_lane
        self.rows = []

    def add(self, run, cell, check, status, detail):
        assert status in STATUSES, status
        if status == "absent" and self.expect_lane == "native":
            status, detail = "fail", "native lane absent: " + detail
        elif status == "absent":
            detail = "native lane absent (expected lane: scan): " + detail
        self.rows.append({"run": run, "cell": cell, "check": check, "status": status, "detail": detail})

    def ok(self, run, cell, check, cond, detail_fail, detail_pass="ok"):
        self.add(run, cell, check, "pass" if cond else "fail", detail_pass if cond else detail_fail)
        return cond

    def failed(self):
        return [r for r in self.rows if r["status"] == "fail"]

    def summary(self):
        counts = {}
        for r in self.rows:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        return counts

    def exit_code(self):
        if self.failed():
            return EXIT["failed"]
        if any(r["status"] in ("absent", "nonqualifying") for r in self.rows):
            return EXIT["nonqualifying"]
        return EXIT["qualified"]


# ===========================================================================
# Ledger
# ===========================================================================

@dataclass
class Image:
    cell: str
    pid: int
    start: int
    gen: int
    exe: str
    mapped: dict = field(default_factory=dict)
    entries: list = field(default_factory=list)
    done: str = ""
    held_t: int = None
    returned_t: int = None
    execs: list = field(default_factory=list)
    zombie: str = ""
    unflushed: bool = False


def parse_kv(line):
    parts = line.split()
    out = {}
    for token in parts[1:]:
        if "=" not in token:
            raise ValueError(f"malformed token {token!r}")
        k, v = token.split("=", 1)
        out[k] = v
    return parts[0], out


def parse_ledger(text, errors):
    images = {}
    for raw in text.splitlines():
        if not raw or raw.split(" ", 1)[0] not in LEDGER_KINDS:
            continue
        try:
            kind, kv = parse_kv(raw)
            if kind == "LEDGER_UNFLUSHED":
                errors.append(f"workload died with its ledger lock held: {raw!r}")
                continue
            key = (kv["cell"], int(kv["pid"]), int(kv["start"]), int(kv["gen"]))
        except (ValueError, KeyError) as error:
            errors.append(f"unparseable ledger line {raw!r}: {error}")
            continue
        image = images.get(key)
        if image is None:
            image = images[key] = Image(key[0], key[1], key[2], key[3], kv.get("exe", ""))
        if kind == "MAPPED":
            image.mapped[kv["module"]] = int(kv["ino"])
        elif kind == "LEDGER":
            image.entries.append({
                "module": kv["module"], "fn": kv["fn"], "mech": kv["mech"], "n": int(kv["n"]),
                "bad": int(kv["bad"]), "phase": kv["phase"], "t0": int(kv["t0"]), "t1": int(kv["t1"]),
            })
        elif kind == "HELD":
            image.held_t = int(kv["t"])
        elif kind == "RETURNED":
            image.returned_t = int(kv["t"])
        elif kind == "EXEC":
            image.execs.append((kv["how"], kv["next"]))
        elif kind == "ZOMBIE":
            image.zombie = kv["state"]
        elif kind == "DONE":
            image.done = kv["status"]
    return images


def legacy_table_call(fn, phase):
    """The phase-only classifier: every call through the function table
    except the setup-phase acquisition dlsym. The acquisition's arming
    question (below) is asked against this set — never against a set
    that already assumes the answer."""
    return fn not in SYMBOL_ENTRY_FUNCTIONS or phase != "setup"


def legacy_end_before_since(entries, since_ns):
    """The latest end stamp of a legacy attach-side line ending strictly
    before since_ns — the workload-side evidence of which line may hold
    the recording call. None when no legacy line ends before the first
    row. Only lines that made calls (n > 0, the counted population)
    qualify."""
    ends = [e["t1"] for e in entries
            if e["n"] > 0 and legacy_table_call(e["fn"], e.get("phase"))
            and type(e.get("t1")) is int and e["t1"] < since_ns]
    return max(ends) if ends else None


def is_table_call(fn, phase, entry=None, arming=None):
    """Whether the ledger line is a call through the function table (what
    BPF counts). The setup-phase acquisition dlsym is a possible
    recording call (round 2): it is excluded ONLY with evidence it
    missed — a legacy attach-side line ending at/after its own end but
    strictly before the edge's first BPF row, so that line (or a later
    one), not the acquisition, holds the recording call. `arming` is
    (since_ns, legacy_end_before): the edge's first BPF row and the
    latest legacy line end before it. Without timing context the
    legacy exclusion stands. The first-row time alone never proves
    pre-arming: an already-armed acquisition can itself create the
    first row ahead of the first ordinary table call (and then counts),
    and a predating row proves the acquisition executed after the row
    existed — through an armed endpoint (SoftHSM: export == table
    slot) — so it counts too."""
    if legacy_table_call(fn, phase):
        return True
    if entry is None or arming is None:
        return False
    since_ns, legacy_end_before = arming
    if type(since_ns) is not int:
        return False
    t1 = entry.get("t1")
    if type(t1) is not int:
        return False
    if t1 >= since_ns:
        # Overlapping or later: it may have traversed an armed endpoint
        # and counts.
        return True
    # Ended before the row: excluded only if a legacy line proves a
    # later recording call — otherwise the acquisition itself may hold
    # it and counts.
    return not (legacy_end_before is not None and legacy_end_before >= t1)


@dataclass
class Use:
    """One image's ledgered use of one provider, clipped to a capture window."""
    lines: list  # lines overlapping the window
    definite: list  # lines entirely inside the window
    t_first: int
    t_last: int
    mechs: dict

    @property
    def table_calls(self):
        return sum(e["n"] for e in self.lines if is_table_call(e["fn"], e.get("phase")))


def use_in(image, provider_path, window):
    """The image's use of the provider inside window=(start, end), or None."""
    start, end = window
    lines = [e for e in image.entries if e["module"] == provider_path and e["n"] > 0
             and e["t1"] >= start and e["t0"] <= end]
    if not lines:
        return None
    definite = [e for e in lines if e["t0"] >= start and e["t1"] <= end]
    mechs = {}
    for e in definite:
        if e["mech"] != "-" and e["fn"] in OP_CATEGORY:
            mechs.setdefault(int(e["mech"], 16), set()).add(OP_CATEGORY[e["fn"]])
    return Use(lines, definite, max(start, min(e["t0"] for e in lines)), min(end, max(e["t1"] for e in lines)),
               mechs)


def recording_before(use, since_ns):
    """The recording line (Case A) or None.

    since_ns is the first BPF row's insert stamp, taken during the
    recording call's probe: the recording call entered strictly before
    it, and every earlier call missed (no row existed yet). When no
    attach-side line straddles since_ns, the recording call is the last
    entry before it, i.e. it sits on the last attach-side line ending
    strictly before since_ns — which then contributes exactly one
    recorded call however many it ledgered. A straddling attach-side
    line (or a same-tick boundary) leaves the recording call's line
    ambiguous and there is no identified recording line."""
    arming = (since_ns, legacy_end_before_since(use.lines, since_ns))
    attach = [e for e in use.lines if is_table_call(e["fn"], e.get("phase"), e, arming)]
    if any(e["t0"] <= since_ns <= e["t1"] for e in attach):
        return None
    before = [e for e in attach if e["t1"] < since_ns]
    return max(before, key=lambda e: (e["t1"], e["t0"])) if before else None


def window_count(use, since_ns, window):
    """(lo, hi) calls a counting feed covering [max(since, start), end] must report.

    Lines completed strictly before since_ns missed (no row existed
    yet) — except the recording line itself (recording_before), whose
    recording call is always included: +1 in lo when fully inside the
    window (that call created the row, so it is counted), +n in hi.
    Lines starting strictly after since_ns are recorded (the row
    exists); same-tick boundaries are ambiguous (hi only). No entry
    timing proves the recording call contributed zero: the workload
    stamps t0/t1 before invocation, so admission or attachment may
    have landed between the stamp and the recorded entry."""
    start, end = max(since_ns, window[0]), window[1]
    lo = hi = 0
    arming = (since_ns, legacy_end_before_since(use.lines, since_ns))
    for e in use.lines:
        if e["t1"] < start or e["t0"] > end:
            continue
        hi += e["n"]
        if e["t0"] > since_ns and e["t0"] >= window[0] and e["t1"] <= end \
                and is_table_call(e["fn"], e.get("phase"), e, arming):
            lo += e["n"]
    rec = recording_before(use, since_ns)
    if rec is not None:
        hi += rec["n"]
        if rec["t0"] >= window[0] and rec["t1"] <= end:
            lo += 1
    return lo, hi


def demoted_window_count(use, since_ns, window):
    """Candidate demoted upper bound, without a first-insert recording call.

    A demoted base uses a PRE bound rather than the row's first insert.
    Aggregate coverage may retain an earlier since_ns across placement
    changes, and the count may include earlier edge history. These
    existing bounds cannot prove the later segment's base or equality;
    satisfying them must remain explicitly nonqualifying.
    """
    start, end = max(since_ns, window[0]), window[1]
    lo = hi = 0
    arming = (since_ns, legacy_end_before_since(use.lines, since_ns))
    for e in use.lines:
        if e["t1"] < start or e["t0"] > end:
            continue
        hi += e["n"]
        if e["t0"] > since_ns and e["t0"] >= window[0] and e["t1"] <= end \
                and is_table_call(e["fn"], e.get("phase"), e, arming):
            lo += e["n"]
    return lo, hi


def demoted_timing_uncertainty(edge, use, since_ns, window):
    """Explain why inventory-v1 cannot qualify a demoted aggregate count.

    first_seen_ns and coverage.since_ns are historical minima, not the
    later segment's first observation or base-read interval. No existing
    public field proves the receiving edge is new or separates its old
    count from later growth. A disjoint ledger against those aggregate
    timestamps therefore supplies no segment authority either.
    """
    return ("inventory-v1 omits segment/base-read provenance; aggregate first_seen_ns and "
            "coverage.since_ns cannot bound the later base read or prove the receiving edge is new")


def endpoint_coverage_ok(lines, admission_endpoints):
    """O1 pigeonhole: every distinctly-called endpoint needs an admitted
    endpoint. The caller proves the count is an int first: a missing
    or malformed admission count is explicitly nonqualifying (round
    2), never silently assumed sufficient."""
    return len({e["fn"] for e in lines}) <= admission_endpoints


def has_partial_attach(view, edge):
    """Whether a partial-attach gap clouds the edge's module (O1): a
    module-scoped gap naming the edge's module, or a run-wide
    (module-less) one — either voids endpoint coverage."""
    for gap in view.doc.get("gaps", []):
        if not PARTIAL_ATTACH.search(f"{gap.get('subject', '')} {gap.get('reason', '')}"):
            continue
        if gap.get("module") is None or gap.get("module") == edge.get("module"):
            return True
    return False


def has_demoted_edge(view, edge):
    """Whether a demotion marker clouds the edge (round 4, R4-N2): a
    caller-AND-module-scoped gap naming exactly this edge. Its count may
    combine historical edge counts with later growth; without segment
    provenance, satisfying the bounds remains explicitly nonqualifying.
    Sibling edges keep full judgment (no run-wide or module-wide poison).
    The marker matches the subject only (round
    5, sol-N2): reasons embed provider paths, so an adversarial path
    naming the marker must not demote an ordinary edge."""
    for gap in view.doc.get("gaps", []):
        subject = gap.get("subject")
        if not isinstance(subject, str) or not DEMOTED_PLACED.search(subject):
            continue
        if gap.get("caller") == edge.get("caller") and gap.get("module") == edge.get("module"):
            return True
    return False


def ledger_total_table_calls(image, provider_path, since_ns=None):
    """Every attach-side call the image ledgered for the provider, any time:
    the upper bound a count will never exceed (r1 T3.5 `count <= total`).
    `since_ns` arms the acquisition rule (None: the legacy exclusion)."""
    entries = [e for e in image.entries if e["module"] == provider_path]
    arming = (since_ns, legacy_end_before_since(entries, since_ns)) if since_ns is not None else None
    return sum(e["n"] for e in entries if is_table_call(e["fn"], e.get("phase"), e, arming))


def exact_window_count(use, since_ns, window, until_ns, caller_first_seen_ns,
                       mapping_first_seen_ns=None, admission_endpoints=None,
                       partial_attach=False):
    """(verdict, expected, detail): whether the ledger pins the count.

    Verdicts: "exact" (equality required over the proven covered
    workload segment), "inexact" (window bounds judge — frozen, empty,
    clipped, or unadmitted), "nonqualifying" (insufficient evidence to
    judge either way — recorded explicitly, never a pass or fail).

    The covered segment is BPF-side: lines completed strictly before
    since_ns missed (no row existed — certain zero); lines starting
    strictly after since_ns recorded (the row proves live probes). A
    line spanning since_ns splits unknowably (aggregation) — explicit
    nonqualifying. The recording line (last attach line ending before
    since_ns) is always row-possible: entry stamps precede invocation,
    so no entry timing proves it executed before attachment. It takes
    the legacy Case A (first attach line, singleton, admitted before
    it — full-sum equality, attachment-before-workload convention) or
    is insufficient evidence. Equality additionally requires endpoint
    coverage over the equated lines (every distinctly-called endpoint
    admitted — pigeonhole; no partial-attach gap clouds the module)
    and identity/mapping hold-safety (admission and mapping at or
    before the segment start, so rows bind immediately instead of
    risking hold eviction).

    since_ns is the first BPF row's insert stamp, NOT the attach time:
    entry.rs record_caller_use_with stamps recorded_at_ns = now()
    immediately before the first map insert
    (crates/ebpf-common/src/inventory_callers/entry.rs:90-91), which
    capture.rs absorb_rows copies into the witness row
    (src/attach/inventory/capture.rs:2598), which absorb_pair_counts
    keeps as PairCount.first_ns
    (src/discovery/inventory_coordinator.rs:1675,1680), which
    stage_pair_count publishes as Counted.since_ns
    (src/discovery/inventory_coordinator.rs:1727,1745). The workload
    stamps t0/t1 BEFORE the call
    (tests/fixtures/public-cli/inventory-ledger.c:229), so since_ns
    lands strictly after the recording call's entry stamp on every
    real run and since_ns <= t_first can never gate exactness.
    Demoted edges are the exception (round 4, R4-N2): their base uses
    a pass-resolution read rather than a BPF insert, but aggregate
    since_ns may retain earlier coverage and the count may retain prior
    edge history. Segment provenance is absent, so satisfying bounds
    and COUNT-EXACT stay nonqualifying (see has_demoted_edge), never
    equated by this function."""
    arming = (since_ns, legacy_end_before_since(use.lines, since_ns))
    attach = [e for e in use.lines if is_table_call(e["fn"], e.get("phase"), e, arming)]
    # Structural, legacy-verbatim: frozen, empty, or unadmitted (a
    # malformed admission stamp is unadmitted too — the shape checks
    # fail it elsewhere; the oracle never crashes on it).
    # NOTE (round 2): no entry timing proves the recording call
    # contributed zero, so there is no pre-attachment exact arm: the
    # workload stamps t0/t1 before invocation
    # (tests/fixtures/public-cli/inventory-ledger.c:236), and
    # admission/attachment may land between the stamp and the recorded
    # entry. A row-possible recording line takes the legacy Case A
    # below or is insufficient evidence.
    if until_ns is not None:
        return "inexact", 0, ""
    if not attach:
        return "inexact", 0, ""
    if type(caller_first_seen_ns) is not int:
        return "inexact", 0, ""
    # Round 2: the coverage and hold evidence must be present and
    # well-formed before it proves anything — a missing admission
    # count or mapping first-seen is explicitly nonqualifying, never
    # silently skipped or defaulted to admission alone.
    if type(admission_endpoints) is not int:
        return "nonqualifying", 0, "admission endpoint count missing or malformed: endpoint coverage unprovable"
    if type(mapping_first_seen_ns) is not int:
        return "nonqualifying", 0, "mapping first-seen missing or malformed: mapping-hold risk unprovable"
    if any(e["t0"] <= since_ns <= e["t1"] for e in attach):
        return "nonqualifying", 0, "an attach-side line spans the first row: recorded split unknowable"
    if partial_attach:
        return "nonqualifying", 0, "a partial-attach gap clouds the module: counted uses are lower bounds"
    first_attach_t0 = min(e["t0"] for e in attach)
    whole_in_window = not any(e["t0"] < window[0] or e["t1"] > window[1] for e in use.lines)
    # Legacy predating branch (verbatim + evidenced overrides): the row
    # predates every attach-side call (the synth counting convention —
    # real rows stamp during their recording call): all recorded.
    if since_ns < first_attach_t0:
        if caller_first_seen_ns > first_attach_t0 or not whole_in_window:
            return "inexact", 0, ""
        if mapping_first_seen_ns > first_attach_t0:
            return "nonqualifying", 0, "mapping first seen after the first call: mapping-hold risk"
        if not endpoint_coverage_ok(attach, admission_endpoints):
            return "nonqualifying", 0, "more distinct endpoints called than admitted"
        return "exact", sum(e["n"] for e in attach), ""
    # Segment branch: pre-since lines are known zero (no row); post-since
    # lines recorded (the row proves live probes).
    post = [e for e in attach if e["t0"] > since_ns]
    if post:
        first_post_t0 = min(e["t0"] for e in post)
        if caller_first_seen_ns > first_post_t0:
            return "nonqualifying", 0, "admission after the covered segment: hold/eviction risk"
        if mapping_first_seen_ns > first_post_t0:
            return "nonqualifying", 0, "mapping first seen after the covered segment: mapping-hold risk"
        if not endpoint_coverage_ok(post, admission_endpoints):
            return "nonqualifying", 0, "more distinct endpoints called than admitted"
    if any(e["t0"] < window[0] or e["t1"] > window[1] for e in post):
        return "inexact", 0, ""
    rec = recording_before(use, since_ns)
    if rec is None:
        # Unreachable (a missing recording line with a non-predating row
        # means the first line spans it — caught above), kept defensive:
        # every attach line starts after the row, and the recording call
        # sits ledgered inside the first one.
        return "exact", sum(e["n"] for e in post), ""
    # Row-possible recording line: legacy Case A verbatim (first attach
    # line, singleton, admitted before it — full-sum equality) or
    # insufficient evidence (held-then-bound or an aggregation split).
    # A recording line ending before admission/mapping is NOT known
    # zero: entry stamps precede invocation, so the recording call may
    # have executed after attachment and been counted.
    first_line = min(attach, key=lambda e: (e["t0"], e["t1"]))
    if rec is not first_line or rec["n"] != 1 \
            or caller_first_seen_ns > first_attach_t0 or not whole_in_window:
        return "nonqualifying", 0, "recording line neither pre-attachment nor first-singleton"
    if mapping_first_seen_ns > first_attach_t0:
        return "nonqualifying", 0, "mapping first seen after the first call: mapping-hold risk"
    if not endpoint_coverage_ok(attach, admission_endpoints):
        return "nonqualifying", 0, "more distinct endpoints called than admitted"
    return "exact", sum(e["n"] for e in attach), ""


def reached_by(images, image):
    """How this image was reached: initial, or the predecessor's EXEC how."""
    if image.gen == 0:
        return "initial"
    prev = images.get((image.cell, image.pid, image.start, image.gen - 1))
    return prev.execs[-1][0] if prev and prev.execs else "unknown"


def check_ledgers(manifest, images_by_cell, res, run="ledger"):
    providers = manifest["providers"]
    path_role = {p["path"]: role for role, p in providers.items()}
    for cell, spec in manifest["cells"].items():
        images = sorted(images_by_cell.get(cell, {}).values(), key=lambda i: (i.pid, i.gen))
        mode = spec["mode"]
        if not res.ok(run, cell, "LEDGER-PRESENT", bool(images), "no ledger image for the cell"):
            continue
        expected_images = spec.get("instances", 1) * (len(spec.get("chain", [])) + 1)
        res.ok(run, cell, "LEDGER-IMAGES", len(images) == expected_images,
               f"{len(images)} ledger images, expected {expected_images}")
        for image in images:
            tag = f"pid={image.pid} gen={image.gen}"
            finished = image.done == "ok" or (mode == "held" and image.held_t is not None)
            res.ok(run, cell, "LEDGER-DONE", finished, f"{tag}: image did not finish (DONE={image.done or 'missing'})")
            bad = [e for e in image.entries if e["bad"]]
            res.ok(run, cell, "LEDGER-RV", not bad,
                   f"{tag}: {len(bad)} ledger lines with rv != CKR_OK: {[(e['fn'], e['bad']) for e in bad][:4]}")
            stray = [m for m in image.mapped if m not in path_role or path_role[m] not in spec["providers"]]
            res.ok(run, cell, "LEDGER-MODULES", not stray, f"{tag}: undeclared modules mapped: {stray}")
            res.ok(run, cell, "LEDGER-MAPPED",
                   all(providers[r]["path"] in image.mapped for r in spec["providers"]),
                   f"{tag}: a declared provider was never mapped ({sorted(image.mapped)})")
            timing = [e for e in image.entries if e["t0"] > e["t1"]]
            res.ok(run, cell, "LEDGER-TIME", not timing, f"{tag}: t0 > t1 on {len(timing)} lines")
            if mode == "map":
                res.ok(run, cell, "LEDGER-UNUSED", not image.entries,
                       f"{tag}: map-only image made {len(image.entries)} ledgered calls")
                continue
            if mode == "held":
                held = [e for e in image.entries if e["phase"] == "held"]
                res.ok(run, cell, "LEDGER-HELD", len(held) == 1 and held[0]["n"] == 1 and image.held_t is not None,
                       f"{tag}: expected exactly one held C_WaitForSlotEvent entry and a HELD line")
                continue
            if mode == "leader-exit":
                res.ok(run, cell, "LEDGER-LX-ZOMBIE", image.zombie == ZOMBIE_STATE,
                       f"{tag}: worker saw leader state {image.zombie or 'missing'!r}, want {ZOMBIE_STATE!r}")
            for k, role in enumerate(spec["providers"]):
                path = providers[role]["path"]
                if mode == "mech":
                    iters = spec["iters"] * (k + 1)
                elif mode == "exec-chain":
                    iters = spec["iters"] * (image.gen + 1)
                else:
                    iters = spec["iters"]
                counts, phases = {}, {}
                for e in image.entries:
                    if e["module"] != path:
                        continue
                    key = (e["phase"], e["fn"], e["mech"])
                    counts[key] = counts.get(key, 0) + e["n"]
                    lo, hi = phases.get(e["phase"], (e["t0"], e["t1"]))
                    phases[e["phase"]] = (min(lo, e["t0"]), max(hi, e["t1"]))
                want = {("main", fn, mech): iters for fn, mech in MAIN_PLAN}
                want[("main", "C_DestroyObject", "-")] = 2 * iters
                want.update({("setup", fn, "-"): 1 for fn in SETUP_FNS})
                want.update({("teardown", fn, "-"): 1 for fn in TEARDOWN_FNS})
                res.ok(run, cell, "LEDGER-COUNTS", counts == want,
                       f"{tag} {role}: counts differ from the deterministic plan: "
                       f"{sorted(set(want.items()) ^ set(counts.items()))[:6]}")
                order = [phases.get(p) for p in ("setup", "main", "teardown")]
                res.ok(run, cell, "LEDGER-PHASES",
                       None not in order and order[0][1] <= order[1][0] and order[1][1] <= order[2][0],
                       f"{tag} {role}: phases overlap or are missing: {order}")
        if mode == "exec-chain":
            ordered = sorted(images, key=lambda i: i.gen)
            gens = [i.gen for i in ordered]
            same = len({(i.pid, i.start) for i in images}) == 1
            exes = [i.exe for i in ordered]
            steps = [s.split(":", 1) for s in spec["chain"]]
            want_exes = [spec["exe"]] + [exe for _how, exe in steps]
            hows = [reached_by(images_by_cell[cell], i) for i in ordered]
            want_hows = ["initial"] + [how for how, _exe in steps]
            res.ok(run, cell, "LEDGER-CHAIN",
                   same and gens == list(range(len(want_exes))) and exes == want_exes and hows == want_hows,
                   f"chain images gens={gens} one-process={same} exes={exes} hows={hows} "
                   f"want exes={want_exes} hows={want_hows}")
            gaps = []
            for a, b in zip(ordered, ordered[1:]):
                if a.entries and b.entries:
                    gaps.append(min(e["t0"] for e in b.entries) - max(e["t1"] for e in a.entries))
            res.ok(run, cell, "LEDGER-CHAIN-GAP", bool(gaps) and min(gaps) >= EXEC_GAP_MIN_NS,
                   f"inter-image quiet gaps {gaps} ns < {EXEC_GAP_MIN_NS}: the exec cross-attribution "
                   "check cannot discriminate (raise the chain --delay-ms)")


# ===========================================================================
# Documents
# ===========================================================================

def load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_jsonl(path):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def dig(doc, path):
    cur = doc
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def coverage(edge):
    return edge.get("entries", {}).get("coverage") or {}


def coverage_ok(edge):
    """The documented nine keys, a known state, and fields valid for the
    state (O5, grounded in inventory/mod.rs coverage_json: until_ns on a
    watched interval or a counted row that ended, since_ns on counted and
    watched, first_ns on witnessed, lossy on counted, at most one of the
    earlier-calls instants on counted and watched; anything else is
    an invented boundary). A counted feed whose sole loss cause is a clean
    PID-target exit carries that detail with lossy True; any other counted
    detail is malformed."""
    cov = edge.get("entries", {}).get("coverage")
    if not (isinstance(cov, dict) and set(cov) == COVERAGE_KEYS and cov.get("state") in COVERAGE_STATES):
        return False
    state = cov.get("state")
    since, until = cov.get("since_ns"), cov.get("until_ns")
    first, lossy = cov.get("first_ns"), cov.get("lossy")
    reason, detail = cov.get("reason"), cov.get("detail")
    earlier = [cov.get(key) for key in EARLIER_CALLS_KEYS if cov.get(key) is not None]
    if earlier and not (len(earlier) == 1 and type(earlier[0]) is int and earlier[0] > 0
                        and state in ("counted", WATCH_STATE)):
        return False
    if state == "counted":
        if not (isinstance(since, int) and (until is None or (isinstance(until, int) and until >= since))
                and first is None
                and isinstance(lossy, bool) and reason is None):
            return False
        if detail is None:
            return True
        return lossy is True and detail == "the PID target exited"
    if state == "witnessed":
        return (since is None and until is None and isinstance(first, int)
                and lossy is None and reason is None and detail is None)
    if state == WATCH_STATE:
        return (isinstance(since, int) and (until is None or (isinstance(until, int) and until > since))
                and first is None and lossy is None and reason is None and detail is None)
    # unknown: only the reason/detail carry meaning; no instant applies.
    return since is None and until is None and first is None and lossy is None


def doc_lane(doc):
    """native once any native producer speaks; scan when every (well-formed)
    edge reads unknown with a scan-lane reason and nothing states a native
    lane; malformed when any coverage object breaks the schema, or a stated
    native lane has a scan_only edge (C5.1: a native run states
    `observation.lane`, and its uncovered edges read not_attached)."""
    if any(not coverage_ok(e) for e in doc.get("edges", [])):
        return "malformed"
    stated = doc.get("observation", {}).get("lane")
    reasons = {coverage(e).get("reason") for e in doc.get("edges", []) if coverage(e)["state"] == UNKNOWN_STATE}
    if stated == "native":
        return "malformed" if SCAN_ONLY_REASON in reasons else "native"
    if any(coverage(e)["state"] != UNKNOWN_STATE for e in doc.get("edges", [])):
        return "native"
    # Every edge unknown: a reason only a native producer gives (loss,
    # not_attached, use_before_admission, ...) still names the native lane.
    if reasons - SCAN_LANE_REASONS:
        return "native"
    if doc.get("observation", {}).get("usage_feed"):
        return "native"
    if any(c.get("image", {}).get("authority") == "native_exact" for c in doc.get("callers", [])):
        return "native"
    return "scan"


def positive(edge):
    cov = coverage(edge)
    if cov.get("state") == "witnessed":
        return True
    return cov.get("state") == "counted" and edge["entries"].get("count", 0) > 0


def positive_first_ns(edge):
    cov = coverage(edge)
    if cov.get("state") == "witnessed":
        return cov.get("first_ns")
    return edge["entries"].get("first_seen_ns")


def expected_capture(caller, module, edge):
    """inventory-events-v1 `capture`, re-derived from the snapshot record."""
    adm = module.get("admission", {}).get("state")
    mapping = edge.get("mapping", {}).get("state")
    cov = coverage(edge)
    if adm == "refused":
        return CAPTURE["refused"]
    if caller.get("retired") or mapping == MAPPING_ENDED:
        return CAPTURE["retired"]
    if adm == "unresolved" or mapping == "uncertain" or caller.get("lifecycle") == "unknown" \
            or module.get("lifecycle") == "unknown":
        return CAPTURE["lost"]
    if frozen_watch(edge):
        # A frozen watch: a fact about since..until only (C5.2 M-2, review fix 2).
        return CAPTURE["ended"]
    if cov.get("state") in ("counted", "witnessed", WATCH_STATE):
        return CAPTURE["armed"]
    if cov.get("reason") == SCAN_ONLY_REASON:
        return CAPTURE["scan_only"]
    return CAPTURE["lost"]


def expected_presence(caller, module, edge):
    """inventory-events-v1 `presence`, re-derived from the snapshot record
    (inventory/present.rs Presence::for_edge): an exited caller, then an
    unloaded module, then a live mapping on two live endpoints; anything
    else (exec_retired, uncertain mapping, unknown lifecycles) is unknown."""
    if caller.get("lifecycle") == "exited":
        return PRESENCE["exited"]
    if module.get("lifecycle") == "unloaded":
        return PRESENCE["unloaded"]
    if caller.get("lifecycle") == "mapped" and module.get("lifecycle") == "mapped" \
            and edge.get("mapping", {}).get("state") == MAPPING_LIVE:
        return PRESENCE["mapped"]
    return PRESENCE["unknown"]


def expected_activity_base(payload):
    """The activity base label for an edge-shaped payload (a snapshot
    edge or an edge_observed record's event): everything except the
    per-pass rise. `recent` is never the base — EDGE-ACTIVITY admits it
    only where a rise allows it."""
    cov = coverage(payload)
    if (payload.get("operations") or {}).get("active"):
        return ACTIVITY["inflight"]
    if cov.get("state") == "witnessed":
        return ACTIVITY["used"]
    if payload.get("mapping", {}).get("state") != MAPPING_LIVE or frozen_watch(payload):
        return ACTIVITY["unknown"]
    if cov.get("state") == UNKNOWN_STATE and cov.get("reason") == PENDING_FIRST_USE_REASON:
        # DR-LIVE-LABEL-LAG: the edge is watched, so "not covered" would
        # lie — a read-but-undecided first use reads unknown.
        return ACTIVITY["unknown"]
    if (cov.get("state") == "counted" and not cov.get("lossy")) or cov.get("state") == WATCH_STATE:
        return ACTIVITY["quiet"]
    if cov.get("state") == "counted":
        return ACTIVITY["lossy"]
    return ACTIVITY["uncovered"]


def per_pass_recent_allowed(payload, prev_count):
    """Whether `recent` is legal on this counted record, matching
    production precedence (Activity::for_edge): a rise since the edge's
    previous record allows it (the emission may lag the rising pass),
    as does a first record (emission-cap deferral may delay it past
    the rising pass) — even over lossy coverage (a fresh rise beats
    lossy). An unchanged count forbids it — that is the Choice 3 pin —
    and so does an active operation (production reads it over a rise).
    Non-counted payloads never allow it."""
    cov = coverage(payload)
    entries = payload.get("entries") or {}
    if cov.get("state") != "counted":
        return False
    if (payload.get("operations") or {}).get("active"):
        return False
    count = entries.get("count")
    if prev_count is None or not isinstance(count, int) or not isinstance(prev_count, int):
        return True
    return count > prev_count


def frozen_watch(edge):
    """A watch that ended (until_ns set): a fact about since..until only."""
    cov = coverage(edge)
    return cov.get("state") == WATCH_STATE and cov.get("until_ns") is not None


def expected_entries_display(edge):
    cov = coverage(edge)
    count = edge["entries"].get("count", 0)
    if cov.get("state") == "counted" and cov.get("lossy") and count > 0:
        return f"{count}+"
    if (cov.get("state") == "counted" and not cov.get("lossy")) or \
            (cov.get("state") == WATCH_STATE and not frozen_watch(edge)):
        return str(count)
    return str(count) if count > 0 else "?"


def count_bucket(count):
    """The count's power-of-two bucket (EdgeClass): 0, 1, 2-3, 4-7, ..."""
    return 0 if count == 0 else count.bit_length()


def edge_class_key(record):
    """An edge_observed record's emit class (inventory-events-v1): the
    count bucket plus saturated/observation, the full coverage,
    and the three derived states. Choice 2 (controller-accepted): the
    bucket stays in the class, so a bucket jump is an immediate class
    change while other count drift waits out the 10 s channel."""
    entries = record.get("entries", {})
    cov = entries.get("coverage") or {}
    return (count_bucket(entries.get("count", 0)), entries.get("saturated"),
            entries.get("observation"), cov.get("state"), cov.get("since_ns"), cov.get("until_ns"),
            cov.get("first_ns"), cov.get("lossy"), cov.get("reason"), cov.get("detail"),
            record.get("presence"), record.get("capture"), record.get("activity"))


def settlement_verdict(doc):
    """(verdict, source); verdict is settled | unsettled | None, or `malformed`
    for a settlement value of an unrecognized shape (never a crash)."""
    for path, values in SETTLEMENT_PATHS:
        value = dig(doc, path)
        if value is None:
            continue
        where = ".".join(path)
        if isinstance(value, dict):
            inner = next((value[k] for k in SETTLEMENT_OBJECT_KEYS if isinstance(value.get(k), (str, bool))), None)
            if inner is None or inner not in values:
                return "malformed", f"{where} is an object without a known {SETTLEMENT_OBJECT_KEYS} value: {value!r}"
            return values[inner], f"{where}={value!r}"
        if not isinstance(value, (str, bool)):
            return "malformed", f"{where} has unsupported shape {type(value).__name__}: {value!r}"
        if value in values:
            return values[value], f"{where}={value!r}"
    text = " ".join(f"{g.get('subject', '')} {g.get('reason', '')}" for g in doc.get("gaps", []))
    for pattern, verdict in SETTLEMENT_GAPS:
        if pattern.search(text):
            return verdict, f"gap matching {pattern.pattern!r}"
    return None, "no settlement statement"


def edge_payload_problems(view, key, ev):
    """Problems ([]) when the edge_observed payload `ev` disagrees with the
    decided snapshot edge for `key`: DR-C5-EDGE replay minus the three
    derived states and the additive identity_context (which no snapshot
    edge carries). Presence and capture must match the oracle's own
    derivation here; activity is per-pass and judged record-by-record
    (with its previous record) by EDGE-ACTIVITY instead."""
    edge = view.edges.get(key)
    if edge is None:
        return [(key, "not in snapshot")]
    caller, module = view.callers.get(key[0], {}), view.modules.get(key[1], {})
    problems = []
    replayed = {k: v for k, v in ev.items() if k not in EDGE_REPLAY_SKIP}
    if replayed != edge:
        fields = sorted(k for k in set(replayed) | set(edge) if replayed.get(k) != edge.get(k))
        problems.append((key, f"fields {fields}"))
    if ev.get("presence") != expected_presence(caller, module, edge):
        problems.append((key, f"presence {ev.get('presence')!r} != {expected_presence(caller, module, edge)!r}"))
    if ev.get("capture") != expected_capture(caller, module, edge):
        problems.append((key, f"capture {ev.get('capture')!r}"))
    return problems


class RunView:
    def __init__(self, manifest, run, rundir):
        self.manifest = manifest
        self.run = run
        self.name = run["name"]
        self.doc = None
        self.events = None
        self.errors = []
        for key, loader, attr in (("json", load_json, "doc"), ("jsonl", load_jsonl, "events")):
            path = run.get(key) and os.path.join(rundir, run[key])
            if path and os.path.exists(path):
                try:
                    setattr(self, attr, loader(path))
                except (OSError, ValueError) as error:
                    self.errors.append(f"{key} unreadable: {error}")
        self.frames_path = os.path.join(rundir, run["frames"]) if run.get("frames") else None
        self.callers, self.modules, self.edges = {}, {}, {}
        if isinstance(self.doc, dict):
            self.callers = {c["id"]: c for c in self.doc.get("callers", [])}
            self.modules = {m["id"]: m for m in self.doc.get("modules", [])}
            self.edges = {(e["caller"], e["module"]): e for e in self.doc.get("edges", [])}
            obs = self.doc.get("observation", {})
            self.window = (obs.get("started_ns") or 0, obs.get("ended_ns") or 0)

    def kind(self, name):
        return [e for e in self.events or [] if e.get("kind") == EVENT_KINDS[name]]


def check_streams(view, res):
    run, doc = view.name, view.doc
    res.ok(run, "*", "DOC-SCHEMA", doc.get("schema") == SCHEMAS["inventory"],
           f"schema {doc.get('schema')!r} != {SCHEMAS['inventory']!r} (oracle tables need review)")
    malformed = [k for k, e in view.edges.items() if not coverage_ok(e)]
    res.ok(run, "*", "COVERAGE-SHAPE", not malformed,
           f"{len(malformed)} edges lack the coverage keys {sorted(COVERAGE_KEYS)}, a known state, or "
           f"until_ns > since_ns: {malformed[:4]}")
    # C7 C5 extends the C2 DR-LIVE-LABEL-LAG oracle (which judges mid-run
    # frames and records): the finish flush decides every row, so the
    # final snapshot itself never carries pending_first_use.
    pending = [k for k, e in view.edges.items() if coverage(e).get("reason") == PENDING_FIRST_USE_REASON]
    res.ok(run, "*", "PENDING-TRANSIENT", not pending,
           f"{len(pending)} snapshot edges read {PENDING_FIRST_USE_REASON}: {pending[:4]} "
           "(mid-run records and frames may; the decided snapshot never does)")
    if view.events is None:
        res.add(run, "*", "STREAM", "fail", "no --event-log JSONL to compare")
        return
    events = view.events
    res.ok(run, "*", "STREAM-SCHEMA", all(e.get("schema") == SCHEMAS["events"] for e in events),
           "a JSONL line carries a different schema id")
    rotated = view.kind("rotated") + view.kind("evicted")
    if not res.ok(run, "*", "STREAM-ROTATED", not rotated,
                  f"the stream rotated or evicted ({len(rotated)} markers): the run must pass a rotate bound "
                  "larger than the stream, or its agreement checks would read a partial stream"):
        return
    seqs = [e.get("seq") for e in events]
    res.ok(run, "*", "STREAM-SEQ", seqs == list(range(len(seqs))), f"seq not contiguous from 0: {seqs[:5]}..")
    kinds = [e.get("kind") for e in events]
    if not res.ok(run, "*", "STREAM-ENDED",
                  bool(kinds) and kinds[0] == EVENT_KINDS["started"] and kinds[-1] == EVENT_KINDS["ended"],
                  f"stream must open with started and close with ended: {kinds[:1]}..{kinds[-1:]}"):
        return
    ended = events[-1]["event"]
    res.ok(run, "*", "AGREE-BUDGETS", ended.get("budgets") == doc.get("budgets"),
           "ended.budgets differs from the snapshot budgets")
    res.ok(run, "*", "AGREE-PASSES", ended.get("passes") == doc.get("observation", {}).get("passes"),
           f"ended.passes {ended.get('passes')} != observation.passes {doc.get('observation', {}).get('passes')}")
    res.ok(run, "*", "AGREE-SUPPRESSED", ended.get("gaps_suppressed") == doc.get("gaps_suppressed"),
           "gaps_suppressed differs between stream and snapshot")
    # Retention mirrors the snapshot pass for pass: past the bound new gaps are
    # suppressed, never emitted, so the lists stay equal.
    # gap_recorded is the snapshot gap minus repeats plus its ordinal `index`;
    # repeats ride gap_repeated{index, repeats}. Mid-stream values are lower
    # bounds (power-of-two crossings); the final flush before `ended` makes
    # the LAST value per index equal the snapshot's, which is all that is
    # compared. Order, index and monotonicity are validated too.
    stream_gaps = []
    bad_gap_events = []
    for e in view.events or []:
        ev = e.get("event") if isinstance(e.get("event"), dict) else {}
        if e.get("kind") == EVENT_KINDS["gap"]:
            if type(ev.get("index")) is not int or ev["index"] != len(stream_gaps):
                bad_gap_events.append(f"gap_recorded index {ev.get('index')!r} != ordinal {len(stream_gaps)}")
            g = {k: v for k, v in ev.items() if k != "index"}
            g["repeats"] = 1
            stream_gaps.append(g)
        elif e.get("kind") == EVENT_KINDS["gap_repeated"]:
            index, repeats = ev.get("index"), ev.get("repeats")
            if type(index) is not int or not 0 <= index < len(stream_gaps):
                bad_gap_events.append(f"gap_repeated index {index!r} has no earlier gap_recorded")
            elif type(repeats) is not int or repeats < 2 or repeats < stream_gaps[index]["repeats"]:
                bad_gap_events.append(f"gap_repeated[{index}] repeats {repeats!r} not >=2 and non-decreasing")
            else:
                stream_gaps[index]["repeats"] = repeats
    passes = [e["event"] for e in view.kind("pass")]
    res.ok(run, "*", "AGREE-GAPS", stream_gaps == doc.get("gaps", []) and not bad_gap_events,
           f"stream gaps ({len(stream_gaps)}) != snapshot gaps ({len(doc.get('gaps', []))}) "
           f"or malformed gap events: {bad_gap_events[:3]}")
    new = sum(p.get("new_gaps", 0) for p in passes)
    suppressed = sum(p.get("suppressed_delta", 0) for p in passes)
    res.ok(run, "*", "AGREE-GAP-ACCOUNTING", new == len(stream_gaps) and suppressed == doc.get("gaps_suppressed"),
           f"pass accounting new_gaps={new} suppressed={suppressed} vs {len(stream_gaps)} streamed, "
           f"{doc.get('gaps_suppressed')} suppressed")
    minted = set()
    for e in view.kind("caller"):
        field_name = CALLER_EVENT_MINTS.get(e["event"].get("event"))
        if field_name:
            minted.add(e["event"].get(field_name))
    # A rendered, proven-exited caller row may be retired after it was
    # shown: the mint stays in the stream while the final snapshot drops
    # the row and budgets.callers.retired counts it. A retired ID must
    # back no final edge or instance.
    snapshot = set(view.callers)
    retired = minted - snapshot
    retired_budget = ((doc.get("budgets") or {}).get("callers") or {}).get("retired", 0)
    referenced = {e.get("caller") for e in doc.get("edges", [])}
    referenced |= {row.get("caller") for row in doc.get("instances", [])
                   if isinstance(row, dict)}
    caller_ok = (not (snapshot - minted)
                 and type(retired_budget) is int and retired_budget >= 0
                 and len(retired) == retired_budget
                 and not (retired & referenced))
    res.ok(run, "*", "AGREE-CALLERS", caller_ok,
           f"snapshot-only {sorted(snapshot - minted)[:5]} / recovered {len(retired)} "
           f"(budget {retired_budget!r}) / retired still referenced "
           f"{sorted(retired & referenced)[:5]}")
    want = {"callers": len(view.callers), "modules": len(view.modules), "edges": len(view.edges)}
    totals = passes[-1].get("totals") if passes else None
    res.ok(run, "*", "AGREE-TOTALS", totals == want, f"last pass totals {totals} != snapshot {want}")
    # DR-C5-EDGE: production streams carry edge_observed (change-driven, capped
    # per pass, plus one exact sweep before `ended`). The LAST record per edge,
    # minus the three derived states, must equal the snapshot edge verbatim;
    # every snapshot edge needs one; the derived states must match the oracle's
    # own derivation; pass markers plus `ended` account every record.
    edge_events = view.kind("edge")
    if not edge_events and view.edges:
        res.add(run, "*", "AGREE-EDGE-EVENTS", "fail",
                f"the stream carries no edge_observed records for {len(view.edges)} snapshot edges")
        return
    last = {}
    for e in edge_events:
        ev = e.get("event") if isinstance(e.get("event"), dict) else {}
        last[(ev.get("caller"), ev.get("module"))] = ev
    # A streamed edge may be absent from the final snapshot when the
    # departed fold removed it after it was shown: the missing stream
    # keys must then count exactly into budgets.edges.folded (each
    # folded edge streamed at least its birth record). Anything else
    # missing is a silent loss — including a positive budget with no
    # matching stream record at all.
    folded_budget = ((doc.get("budgets") or {}).get("edges") or {}).get("folded", 0)
    streamed_missing = sorted(set(last) - set(view.edges))
    bad = []
    if not (type(folded_budget) is int and len(streamed_missing) == folded_budget):
        bad.append(("*", f"{len(streamed_missing)} streamed edges are absent from the snapshot "
                         f"but budgets.edges.folded is {folded_budget!r}"))
    # A folded edge's last record must match its module's departed
    # aggregate exactly (unrotated): the fold carries the terminal
    # row, so a stale last record is a silent terminal loss. Every
    # module with a departed summary is compared, including one with
    # zero matching stream records; modules without a departed
    # summary keep the count-only excuse above. Saturated aggregates
    # cannot prove exactness and skip the sum.
    by_module = {}
    for key in streamed_missing:
        by_module.setdefault(key[1], []).append(key)
    for mid, module in (view.modules or {}).items():
        if isinstance((module or {}).get("departed_use"), dict):
            by_module.setdefault(mid, [])
    for mid, keys in sorted(by_module.items()):
        summary = (view.modules.get(mid) or {}).get("departed_use")
        if not isinstance(summary, dict):
            continue
        if summary.get("edges") != len(keys):
            bad.append((mid, f"{len(keys)} streamed folded edges for module {mid} "
                             f"but its departed summary counts {summary.get('edges')!r}"))
            continue
        entries = summary.get("entries") or {}
        if entries.get("saturated"):
            continue
        want = entries.get("count")
        got = 0
        for key in keys:
            count = ((last.get(key) or {}).get("entries") or {}).get("count")
            # A streamed count must be a valid u64 before the
            # saturating sum: clipping an out-of-range count would
            # falsely agree with a saturated aggregate.
            if type(count) is not int or not 0 <= count <= (1 << 64) - 1:
                got = None
                break
            # The producer adds saturating at u64::MAX while its
            # saturated flag counts only saturated inputs, so two
            # unsaturated inputs can legitimately sum past the max.
            got = min(got + count, (1 << 64) - 1)
        if type(want) is not int or got != want:
            bad.append((mid, f"folded last entries sum {got!r} != departed aggregate {want!r} "
                             f"for module {mid}"))
    for key, ev in last.items():
        if key in view.edges:
            bad.extend(edge_payload_problems(view, key, ev))
    missing = sorted(set(view.edges) - set(last))
    if missing:
        bad.append((missing[:4], f"{len(missing)} snapshot edges have no edge_observed"))
    # Accounting per commit: each pass marker's edge_events counts exactly the
    # edge_observed lines since the previous marker, ended.edge_events the
    # lines after the last one (the sweep); deferred is a count of waiting
    # edges, so a non-negative int no larger than the snapshot's edges. (A
    # deferred tail need not force a sweep record: a change that reverted
    # while it waited is already carried.)
    since, split = 0, []
    for e in events:
        if e.get("kind") == EVENT_KINDS["edge"]:
            since += 1
        elif e.get("kind") in (EVENT_KINDS["pass"], EVENT_KINDS["ended"]):
            ev = e.get("event") if isinstance(e.get("event"), dict) else {}
            stated = ev.get("edge_events")
            if type(stated) is not int or stated != since:
                split.append(f"{e.get('kind')} seq {e.get('seq')} edge_events {stated!r} != {since} lines")
            if e.get("kind") == EVENT_KINDS["pass"]:
                deferred = ev.get("edge_events_deferred")
                if type(deferred) is not int or not 0 <= deferred <= len(view.edges):
                    split.append(f"pass seq {e.get('seq')} edge_events_deferred {deferred!r} "
                                 f"not an int in 0..{len(view.edges)}")
            since = 0
    if split:
        bad.append(("*", f"edge accounting: {split[:3]}"))
    if ended.get("edges_unretained") != 0 or type(ended.get("edges_unretained")) is not int:
        bad.append(("*", f"ended.edges_unretained {ended.get('edges_unretained')!r} != 0"))
    res.ok(run, "*", "AGREE-EDGE-EVENTS", not bad, f"edge_observed disagrees with the snapshot: {bad[:4]}",
           f"{len(last)} edge_observed replays agree ({len(edge_events)} records)")
    # C7 C5 (Choice 2): a mid-run record that follows its edge's previous
    # record by less than the 10 s count channel must carry a class change
    # (bucket jumps included) — anything else is a spurious fast emit.
    # First records per edge and the exact final sweep (records after the
    # last pass marker) are exempt. Rotated streams never reach here
    # (STREAM-ROTATED returns early), so retention re-sends cannot fail it.
    sweep_seq = max([e.get("seq", -1) for e in events if e.get("kind") == EVENT_KINDS["pass"]], default=-1)
    by_edge = {}
    for e in edge_events:
        ev = e.get("event") if isinstance(e.get("event"), dict) else {}
        by_edge.setdefault((ev.get("caller"), ev.get("module")), []).append(e)
    rushed = []
    for key in sorted(by_edge, key=str):
        rows = sorted(by_edge[key], key=lambda e: e.get("seq", 0))
        for prev, cur in zip(rows, rows[1:]):
            if cur.get("seq", 0) > sweep_seq:
                continue
            prev_at, cur_at = prev.get("at_ns"), cur.get("at_ns")
            prev_ev = prev.get("event") if isinstance(prev.get("event"), dict) else None
            cur_ev = cur.get("event") if isinstance(cur.get("event"), dict) else None
            if not isinstance(prev_at, int) or not isinstance(cur_at, int) or cur_at < prev_at \
                    or prev_ev is None or cur_ev is None:
                continue
            if cur_at - prev_at < COUNT_EMIT_INTERVAL_NS and edge_class_key(prev_ev) == edge_class_key(cur_ev):
                rushed.append((key, f"seq {prev.get('seq')}->{cur.get('seq')} dt {cur_at - prev_at} ns"))
    res.ok(run, "*", "EDGE-CADENCE", not rushed,
           f"{len(rushed)} edge_observed records re-emit an unchanged class within 10 s: {rushed[:4]}")
    # O3: invalid clocks fail closed. A missing/non-integer/out-of-range
    # at_ns, or a regressing per-edge stamp, makes its pair unjudgeable
    # for cadence (which keeps skipping it above) — but the stream must
    # fail here instead of passing silently. Monotonicity judges valid
    # clocks only; anything else already failed above.
    clock_bad = []
    for key in sorted(by_edge, key=str):
        rows = sorted(by_edge[key], key=lambda e: e.get("seq", 0))
        for row in rows:
            at = row.get("at_ns")
            if not is_u64_clock(at):
                clock_bad.append((key, f"seq {row.get('seq')} at_ns {at!r} is not a u64 clock"))
        stamps = [(row.get("seq"), row.get("at_ns")) for row in rows]
        for (pseq, prev_at), (cseq, cur_at) in zip(stamps, stamps[1:]):
            if is_u64_clock(prev_at) and is_u64_clock(cur_at) and cur_at < prev_at:
                clock_bad.append((key, f"seq {pseq}->{cseq} clock regresses {prev_at}->{cur_at}"))
    # Round 2: cross-edge order. Per-edge monotonicity cannot see a
    # reversal across edges, so edge records must also read
    # nondecreasing in global sequence order. Equal stamps stay
    # permitted (production reuses commit timestamps); invalid clocks
    # already failed per-row above and are skipped here.
    last_at = None
    for row in sorted(edge_events, key=lambda e: e.get("seq", 0)):
        at = row.get("at_ns")
        if not is_u64_clock(at):
            continue
        if last_at is not None and at < last_at:
            clock_bad.append(("*", f"seq {row.get('seq')} clock {at} regresses across edges "
                                   f"(previous {last_at})"))
        last_at = at
    res.ok(run, "*", "EDGE-CLOCK", not clock_bad,
           f"{len(clock_bad)} edge_observed records carry invalid or regressing clocks: {clock_bad[:4]}")
    # ACT (Choice 3 pin): activity is per-pass. Every record (middle,
    # last, and terminal — no sweep exemption: an unchanged terminal
    # re-emission reads quiet too) is judged against its own coverage
    # plus its edge's previous record: published counts never decrease
    # (a strict product invariant), an unchanged counted record reads
    # its base (a window echo fails), and a rise — or a first record,
    # whose emission the per-pass cap may have deferred past the rising
    # pass — admits recent-or-base. Non-counted records read base.
    # Proven comparison (fix round 1): consecutive records in ADJACENT
    # pass segments with zero deferred records on the proving markers
    # show what each pass saw — a rise across them must read recent
    # (or in-flight where recent is forbidden), never base. Non-adjacent
    # records stay lenient: the rise may predate the latest pass.
    markers = [e for e in events if e.get("kind") in (EVENT_KINDS["pass"], EVENT_KINDS["ended"])]
    markers.sort(key=lambda e: e.get("seq", 0))
    after = {}
    for cur, nxt in zip(markers, markers[1:] + [None]):
        after[cur.get("seq")] = nxt
    before = {}
    for prev, cur in zip([None] + markers, markers):
        before[cur.get("seq")] = prev

    def closing_marker(row_seq):
        for marker in markers:
            if marker.get("seq", 0) > row_seq:
                return marker
        return None

    def deferred_is_zero(marker):
        return type(marker.get("event", {}).get("edge_events_deferred")) is int \
            and marker["event"]["edge_events_deferred"] == 0

    def proven_rise(prev_row, row):
        """Whether consecutive records prove a pass-to-pass rise: they
        close in adjacent marker segments, the earlier record is fresh
        (no wait past its previous marker — or the first marker, where
        it is the edge's first record), the later one is fresh (no wait
        past the earlier segment's marker — or a sweep record, which is
        always exact-final), and the exact-int counts rise."""
        if prev_row is None:
            return False
        m1, m2 = closing_marker(prev_row.get("seq", 0)), closing_marker(row.get("seq", 0))
        if m1 is None or m2 is None or after.get(m1.get("seq")) is not m2:
            return False
        m0 = before.get(m1.get("seq"))
        if m0 is not None and not deferred_is_zero(m0):
            return False
        if m2.get("kind") != EVENT_KINDS["ended"] and not deferred_is_zero(m1):
            return False
        prev_ev = prev_row.get("event") if isinstance(prev_row.get("event"), dict) else {}
        cur_ev = row.get("event") if isinstance(row.get("event"), dict) else {}
        prev_seen = (prev_ev.get("entries") or {}).get("count")
        seen = (cur_ev.get("entries") or {}).get("count")
        return type(prev_seen) is int and type(seen) is int and seen > prev_seen

    activity_bad = []
    for key in sorted(by_edge, key=str):
        rows = sorted(by_edge[key], key=lambda e: e.get("seq", 0))
        prev_count = None
        prev_row = None
        for row in rows:
            ev = row.get("event") if isinstance(row.get("event"), dict) else None
            if ev is None or not isinstance(ev.get("entries"), dict):
                prev_count = None
                prev_row = row
                continue
            count = ev["entries"].get("count")
            base = expected_activity_base(ev)
            if isinstance(count, int) and isinstance(prev_count, int) and count < prev_count:
                activity_bad.append((key, f"seq {row.get('seq')} count decreases {prev_count}->{count}"))
            elif proven_rise(prev_row, row):
                want = ACTIVITY["recent"] if per_pass_recent_allowed(ev, prev_count) else base
                if ev.get("activity") != want:
                    activity_bad.append((key, f"seq {row.get('seq')} reads {ev.get('activity')!r}, "
                                              f"want {want!r}: consecutive passes prove "
                                              f"{prev_count}->{count}"))
            elif ev.get("activity") != base and not per_pass_recent_allowed(ev, prev_count):
                activity_bad.append((key, f"seq {row.get('seq')} reads {ev.get('activity')!r}, "
                                          f"want {base!r} (count {prev_count}->{count})"))
            elif ev.get("activity") not in {base, ACTIVITY["recent"]}:
                activity_bad.append((key, f"seq {row.get('seq')} reads {ev.get('activity')!r}, "
                                          f"want {base!r} or {ACTIVITY['recent']!r}"))
            prev_count = count if isinstance(count, int) else None
            prev_row = row
    res.ok(run, "*", "EDGE-ACTIVITY", not activity_bad,
           f"{len(activity_bad)} edge_observed records misread per-pass activity: {activity_bad[:4]}",
           f"{sum(len(v) for v in by_edge.values())} edge_observed records read per-pass activity")
    # O2: the final sweep is exact but not exempt from scrutiny. Past the
    # last pass marker every edge carries at most one terminal record —
    # production's sweep re-emits only uncarried edges (zero when the
    # pre-marker record already carries the state), so duplicates are
    # never legitimate in an unrotated stream — and every terminal
    # payload must equal the decided snapshot. First records stay
    # cadence-exempt; rotated streams never reach here (STREAM-ROTATED
    # returns early); a stream with no pass marker is already failed by
    # AGREE-TOTALS and has no sweep to judge.
    if sweep_seq >= 0:
        terminal = [e for e in edge_events if e.get("seq", 0) > sweep_seq]
        by_terminal = {}
        for e in terminal:
            ev = e.get("event") if isinstance(e.get("event"), dict) else {}
            by_terminal.setdefault((ev.get("caller"), ev.get("module")), []).append((e, ev))
        sweep_bad = []
        for key in sorted(by_terminal, key=str):
            recs = by_terminal[key]
            if len(recs) > 1:
                sweep_bad.append((key, f"{len(recs)} terminal records past pass seq {sweep_seq} "
                                      "(want at most 1)"))
            for _, ev in recs:
                sweep_bad.extend(edge_payload_problems(view, key, ev))
        res.ok(run, "*", "TERMINAL-SWEEP", not sweep_bad,
               f"{len(sweep_bad)} terminal sweep problems: {sweep_bad[:4]}",
               f"{len(terminal)} terminal records agree ({len(by_terminal)} edges)")


def resolve_providers(view, res, needed):
    """provider role -> module id, by (inode, path or sha256); never by path alone."""
    out = {}
    for role, prov in view.manifest["providers"].items():
        hits = [m["id"] for m in view.modules.values()
                if m.get("identity", {}).get("inode") == prov["ino"]
                and (prov["path"] in m.get("paths", []) or m.get("identity", {}).get("sha256") == prov.get("sha256"))]
        if len(hits) > 1:
            res.add(view.name, role, "PROV-RESOLVE", "fail", f"provider {role} matches modules {hits}")
        if hits:
            out[role] = hits[0]
        elif role in needed:
            res.add(view.name, role, "PROV-RESOLVE", "fail",
                    f"provider {role} ({prov['path']}) is mapped by a live cell but is not a module"
                    + scan_limit_note(view))
    a, b = out.get("A"), out.get("B")
    if a and b:
        res.ok(view.name, "A/B", "PROV-DISTINCT", a != b, f"byte-identical copies merged into one module {a}")
    return out


def scan_limit_note(view):
    hit = next((g for g in (view.doc or {}).get("gaps", []) if SCAN_LIMIT_GAP.search(g.get("reason", ""))), None)
    return f"; the run hit the --system deep-scan bound ({hit['reason'][:120]})" if hit else ""


def candidates(view, image):
    return [c for c in view.callers.values() if c.get("pid") == image.pid and c.get("start_time") == image.start]


def in_window(ns, use):
    return ns is not None and use.t_first <= ns <= use.t_last + WITNESS_SLACK_NS


def edge_interval(view, edge):
    """The claimed coverage interval: since_ns (not before the caller existed) up
    to the frozen until_ns and/or the edge's end, whichever comes first."""
    caller = view.callers[edge["caller"]]
    cov = coverage(edge)
    start = max(cov.get("since_ns") or 0, caller.get("first_seen_ns") or 0)
    mapping = edge.get("mapping", {})
    ends = [cov.get("until_ns"), mapping.get("last_seen_ns") if mapping.get("state") == MAPPING_ENDED else None]
    ends = [e for e in ends if e is not None]
    return start, (min(ends) if ends else None)


def unbound_gap_for(view, mid, image, use, consumed):
    for index, gap in enumerate(view.doc.get("gaps", [])):
        if index in consumed or gap.get("module") != mid:
            continue
        if not UNBOUND_GAP.search(f"{gap.get('subject', '')} {gap.get('reason', '')}"):
            continue
        when = next((gap[k] for k in UNBOUND_GAP_TIME_KEYS if isinstance(gap.get(k), int)), None)
        if gap.get("pid") == image.pid or (when is not None and in_window(when, use)):
            consumed.add(index)
            return gap
    return None


class UnboundPool:
    """The pass markers' per-pass unbound row counts (R-C51-2), consumed
    one row per covered image: the earliest pass committed at or after the
    image's first call with a row of an allowed reason left (the eligible
    passes of every image are a suffix, so earliest-fit is a maximum
    matching in any order)."""

    def __init__(self, view):
        self.rows = []  # [at_ns, module, reason, left]
        for ev in view.kind("pass"):
            for item in (ev.get("event") or {}).get("unbound_rows") or []:
                if isinstance(item, dict) and isinstance(item.get("rows"), int) and item["rows"] > 0:
                    self.rows.append([ev.get("at_ns") or 0, item.get("module"), item.get("reason"), item["rows"]])
        self.rows.sort(key=lambda row: row[0])

    def claim(self, mid, reasons, first_call_ns):
        """`reasons` in preference order: a reason only one kind of image
        may use comes first, so a shared reason's rows stay for the others
        (review L-4); earliest-fit within each reason."""
        for reason in reasons:
            for row in self.rows:
                if row[1] == mid and row[2] == reason and row[0] >= first_call_ns and row[3] > 0:
                    row[3] -= 1
                    return row
        return None


def pidless_unbound_gap(view, mid, reasons):
    """The module's pid-less unbound statement: its gap, or — when gap
    retention dropped that gap — the module's own `unbound_use` counting a
    row of one of `reasons` (never a pid either)."""
    gap = next((g for g in view.doc.get("gaps", []) if g.get("module") == mid and g.get("pid") is None
                and UNBOUND_GAP.search(f"{g.get('subject', '')} {g.get('reason', '')}")), None)
    if gap is not None:
        return gap
    # The fallback stands in for a gap only when gap retention provably
    # dropped gaps (review L-5).
    if not view.doc.get("gaps_suppressed"):
        return None
    unbound = (view.modules.get(mid) or {}).get("unbound_use") or {}
    if any((unbound.get("reasons") or {}).get(reason, 0) > 0 for reason in reasons):
        return {"subject": f"modules[{mid}].unbound_use", "pid": None}
    return None


def image_began_ns(images, image):
    """A lower bound of when `image` began: 0 for an initial image, else the
    predecessor's last ledgered instant (its exec followed it)."""
    if image.gen == 0:
        return 0
    prev = next((i for i in images.values() if i.pid == image.pid and i.gen == image.gen - 1), None)
    stamps = [e["t1"] for e in (prev.entries if prev else [])]
    return max(stamps) if stamps else 0


def first_call_ns(image, provider_path):
    calls = [e["t0"] for e in image.entries if e["module"] == provider_path and e["n"] > 0]
    return min(calls) if calls else None


def preadmission_edge(view, edges, exe_ids, first_ns):
    """R-C51-1: the image's own caller edge reads unknown use_before_admission
    and the ledger shows a call before that caller's admission."""
    for e in edges:
        cov = coverage(e)
        caller = view.callers.get(e["caller"], {})
        if (e["caller"] in exe_ids and cov.get("state") == UNKNOWN_STATE and cov.get("reason") == USE_BEFORE_ADMISSION
                and first_ns is not None and first_ns < (caller.get("first_seen_ns") or 0)):
            return e
    return None


class CellPass:
    """Per-run bookkeeping shared by the cell checks."""

    def __init__(self, view=None):
        self.pool = UnboundPool(view) if view is not None else None
        self.counted_by_cell = {}  # images covered by R-C51-1/-2 counts
        self.exec_counted = {}  # cell -> {gen}
        self.justified = set()  # positive (caller, module) edges a ledgered in-window use accounts for
        self.consumed_gaps = set()
        self.bound_by_cell = {}
        self.used_by_cell = {}
        self.exec_bound = {}  # cell -> [(gen, how, caller, first_seen)]
        self.used_modules = set()


def check_cells(view, images_by_cell, res):
    run, man = view.name, view.manifest
    lane = doc_lane(view.doc)
    expect = man["expect_lane"]
    if expect == "native":
        res.ok(run, "*", "LANE", lane == "native",
               f"native lane absent: document lane is {lane!r} (every edge unknown/scan_only, or malformed coverage)")
    else:
        res.ok(run, "*", "LANE", lane == "scan", f"expected the scan lane but the document lane is {lane!r}")
    settle = view.run.get("settle_passes")
    if settle is not None:
        res.ok(run, "*", "WINDOW-SETTLED", settle >= 2,
               f"the observer committed only {settle} passes after the last cell settled (need 2: one full "
               "pass must start after every exit/dlopen); widen DURATION")
    win = view.window
    res.ok(run, "*", "WINDOW", 0 < win[0] < win[1], f"observation window {win} is not a capture window")
    run_cells = view.run["cells"]
    needed = set()
    for cell in run_cells:
        spec = man["cells"][cell]
        for image in images_by_cell.get(cell, {}).values():
            alive = spec.get("hold", False) and image.gen == len(spec.get("chain", []))
            for prole in spec["providers"]:
                if alive or use_in(image, man["providers"][prole]["path"], win):
                    needed.add(prole)
    mod = resolve_providers(view, res, needed)
    attested_delivery = bool(man.get("attested_delivery"))
    if any(p.get("attested") for p in man["providers"].values()) and not attested_delivery:
        res.add(run, "*", "ATTESTED-DELIVERY", "absent",
                "an attested provider exists but the run could not pass its manifest "
                f"({man.get('attested_note', 'no inventory --manifest')}); attested cells are judged unattested")
    state = CellPass(view)
    for cell in run_cells:
        spec = man["cells"][cell]
        role = ROLES[spec["role"]]
        images = images_by_cell.get(cell, {})
        for image in sorted(images.values(), key=lambda i: (i.pid, i.gen)):
            check_image(view, cell, spec, role, images, image, mod, lane, attested_delivery, state, res)
        if lane == "native" and role.bind == "optional" and state.used_by_cell.get(cell):
            bound, counted = state.bound_by_cell.get(cell, 0), state.counted_by_cell.get(cell, 0)
            # A pid-naming gap excuses an instance, never a whole cell; a
            # cell whose every used image is bound or count-covered (R-C51-2)
            # is fully accounted.
            res.ok(run, cell, "BOUND-INSTANCE",
                   bound >= OPTIONAL_CELL_MIN_BOUND or (counted > 0 and bound + counted >= state.used_by_cell[cell]),
                   f"{state.used_by_cell[cell]} in-window used images, {bound} bound and {counted} count-covered: "
                   "an unbound gap may excuse an instance, never a whole cell")
        if spec["mode"] == "exec-chain" and state.used_by_cell.get(cell):
            if lane == "native":
                check_exec_split(view, cell, state.exec_bound.get(cell, []), images, man, mod, res,
                                 state.exec_counted.get(cell, set()))
            else:
                res.add(run, cell, "EXEC-SPLIT", "absent",
                        "same-binary re-exec and non-leader exec are invisible to exe-identity scan pins")
    check_positives(view, images_by_cell, mod, state, res)
    check_counted_nonzero(view, res)
    check_saturated(view, res)
    check_unbound_pids(view, res)
    check_unbound_exes(view, res)
    check_uncounted(view, res)


def check_image(view, cell, spec, role, images, image, mod, lane, attested_delivery, state, res):
    run, man, win = view.name, view.manifest, view.window
    tag = f"pid={image.pid} gen={image.gen}"
    cands = candidates(view, image)
    exe_ids = {c["id"] for c in cands if c.get("image", {}).get("exe", {}).get("path") == image.exe}
    alive_at_end = spec.get("hold", False) and image.gen == len(spec.get("chain", []))
    how = reached_by(images, image)
    bind = EXEC_HOW_BIND.get(how, "required") if spec["mode"] == "exec-chain" else role.bind
    for prole in spec["providers"]:
        prov = man["providers"][prole]
        mid = mod.get(prole)
        use = use_in(image, prov["path"], win)
        ctag = f"{tag} {prole}"
        edges = [view.edges[(c["id"], mid)] for c in cands if mid and (c["id"], mid) in view.edges]
        if lane != "native":
            if role.scan_presence == "required" and alive_at_end:
                res.ok(run, cell, "EDGE-PRESENT", bool(edges),
                       f"{ctag}: live mapping of {prov['path']} has no edge (callers {[c['id'] for c in cands]})"
                       + scan_limit_note(view))
            for e in edges:
                cov = coverage(e)
                res.ok(run, cell, "SCAN-ONLY",
                       cov.get("state") == UNKNOWN_STATE and e["entries"].get("observation") != OBSERVATION_OBSERVED,
                       f"{ctag}: scan-lane edge claims usage coverage {cov}")
            if use and use.definite:
                state.used_by_cell[cell] = state.used_by_cell.get(cell, 0) + 1
                res.add(run, cell, "USED-POSITIVE", "absent",
                        f"{ctag}: {use.table_calls} in-window ledgered calls; the scan lane observes no use")
                if prov.get("attested") and attested_delivery:
                    res.add(run, cell, "SEMANTICS-ATTESTED", "absent",
                            f"{ctag}: attested mechanisms {sorted(hex(m) for m in use.mechs)} need native capture")
            continue
        if mid is None:
            continue
        for e in edges:
            if use and coverage(e).get("state") == WATCH_STATE:
                s, end = edge_interval(view, e)
                overlaps = s <= use.t_last and (end is None or end >= use.t_first)
                res.ok(run, cell, "USED-NOT-WATCHED", not overlaps,
                       f"{ctag}: edge {e['caller']}->{mid} reads watched_no_use since {s} over ledgered "
                       f"in-window use {use.t_first}..{use.t_last}")
        if use is None:
            # Never called, or idle for the whole window (e.g. --hold cells of a later run).
            what = "never-called" if not any(e["module"] == prov["path"] for e in image.entries) else "idle-in-window"
            for e in edges:
                cov = coverage(e)
                res.ok(run, cell, "IDLE-NOT-POSITIVE",
                       not positive(e) and e["entries"].get("count", 0) == 0
                       and cov.get("state") in IDLE and e.get("semantics") != SEMANTICS_OBSERVED,
                       f"{ctag}: {what} edge {e['caller']}->{mid} claims use: {cov}")
            if alive_at_end and role.scan_presence == "required":
                res.ok(run, cell, "EDGE-PRESENT", bool(edges), f"{ctag}: live mapped provider has no edge"
                       + scan_limit_note(view))
            continue
        state.used_modules.add(mid)
        if not use.definite:
            res.add(run, cell, "USED-POSITIVE", "skip",
                    f"{ctag}: ledgered use straddles the window edge; a positive is allowed, not required")
            for e in edges:
                if positive(e) and in_window(positive_first_ns(e), use) and e["caller"] in exe_ids:
                    state.justified.add((e["caller"], e["module"]))
            continue
        state.used_by_cell[cell] = state.used_by_cell.get(cell, 0) + 1
        bound = [e for e in edges if positive(e) and in_window(positive_first_ns(e), use) and e["caller"] in exe_ids]
        if len(bound) > 1:
            res.add(run, cell, "NO-DOUBLE-BIND", "fail",
                    f"{ctag}: one image's use bound to {len(bound)} callers {[e['caller'] for e in bound]}")
        check = "USED-POSITIVE" if alive_at_end else "RETAINED"
        if bound:
            e = bound[0]
            state.justified.add((e["caller"], e["module"]))
            state.bound_by_cell[cell] = state.bound_by_cell.get(cell, 0) + 1
            if spec["mode"] == "exec-chain":
                state.exec_bound.setdefault(cell, []).append(
                    (image.gen, how, e["caller"], view.callers[e["caller"]].get("first_seen_ns") or 0))
            res.add(run, cell, check, "pass", f"{ctag}: bound to {e['caller']} ({coverage(e).get('state')})")
            check_bound_edge(view, cell, ctag, role, prov, e, use, image, attested_delivery, res)
            check_no_preadmission_positive(view, cell, ctag, e, res)
            if not alive_at_end:
                caller = view.callers[e["caller"]]
                res.ok(run, cell, "RETIRED-LIFECYCLE",
                       caller.get("lifecycle") != CALLER_LIVE_LIFECYCLE or caller.get("retired"),
                       f"{ctag}: exited image's caller {caller['id']} still reads mapped")
            continue
        gap = unbound_gap_for(view, mid, image, use, state.consumed_gaps) if bind == "optional" else None
        counted = None
        if gap is None and state.pool is not None:
            first_ns = first_call_ns(image, prov["path"])
            early = preadmission_edge(view, edges, exe_ids, first_ns)
            exec_chain = spec["mode"] == "exec-chain"
            short_reasons = COUNTED_EXEC_CHAIN_REASONS if exec_chain else COUNTED_SHORT_LIVED_REASONS
            early_reasons = COUNTED_EXEC_PREADMISSION_REASONS if exec_chain else COUNTED_PREADMISSION_REASONS
            pidless = pidless_unbound_gap(view, mid, short_reasons)
            # R-C51-2 covers never-admitted images only: one whose caller was
            # admitted at or before its first call must bind (review M-1).
            # The image began at its exec (after the predecessor's last
            # ledgered call): an earlier image's caller of the same binary
            # is not this image's.
            began = image_began_ns(images, image)
            admitted = first_ns is not None and any(
                (c.get("first_seen_ns") is not None and began <= c["first_seen_ns"] <= first_ns)
                for c in candidates(view, image) if c["id"] in exe_ids)
            if early is not None:
                row = state.pool.claim(mid, early_reasons, first_ns)
                if row is not None:
                    counted = (f"{ctag} (reached by {how}): used before its caller {early['caller']} was admitted; "
                               f"edge reads unknown/{USE_BEFORE_ADMISSION}, row counted {row[2]} in the pass at {row[0]}")
            elif pidless is not None and first_ns is not None and not admitted:
                row = state.pool.claim(mid, short_reasons, first_ns)
                if row is not None:
                    counted = (f"{ctag} (reached by {how}): pid-less {pidless.get('subject')!r} covered by an "
                               f"unbound_rows {row[2]} count in the pass at {row[0]}")
        if gap is not None:
            res.add(run, cell, check, "unbound",
                    f"{ctag} (reached by {how}): module-level unbound positive {gap.get('subject')!r} pid={gap.get('pid')}")
        elif counted is not None:
            state.counted_by_cell[cell] = state.counted_by_cell.get(cell, 0) + 1
            if spec["mode"] == "exec-chain":
                state.exec_counted.setdefault(cell, set()).add(image.gen)
            res.add(run, cell, check, "unbound", counted)
        else:
            res.add(run, cell, check, "fail",
                    f"{ctag} (reached by {how}, bind {bind}): {use.table_calls} in-window ledgered calls in "
                    f"{use.t_first}..{use.t_last} have no positive edge on this image's caller "
                    f"({sorted(exe_ids)}) and no unbound gap naming this pid or this window")


def attested_semantic_evidence(view, edge):
    """Select one S1 witness without rolling child history into a parent.

    The schema permits retained positive mechanisms on a lossy instance.
    This checks their presence, never complete semantic coverage or entries.
    """
    if edge.get("semantics") == SEMANTICS_OBSERVED:
        return edge, "ok"
    withheld = "unknown (per-edge summary withheld; see semantic children)"
    if (edge.get("semantics") != withheld or edge.get("mechanisms") is not None
            or edge.get("operations") is not None):
        return None, "parent has no observed or explicitly child-owned semantic claim"
    children, instances = view.doc.get("semantic_edges"), view.doc.get("instances")
    if (not isinstance(children, list) or not all(isinstance(row, dict) for row in children)
            or not isinstance(instances, list) or not all(isinstance(row, dict) for row in instances)):
        return None, "missing or malformed semantic child/instance arrays"
    candidates = [row for row in children if (row.get("caller"), row.get("module"))
                  == (edge["caller"], edge["module"])]
    if len(candidates) != 1:
        return None, "expected one semantic child for this exact caller/module; no sibling merging"
    child = candidates[0]
    instance = child.get("instance")
    if not isinstance(instance, str) or not re.fullmatch(r"i[0-9]+", instance):
        return None, "invalid registered instance reference"
    registrations = [row for row in instances if row.get("id") == instance]
    if (len(registrations) != 1
            or sum(row.get("instance") == instance for row in children) != 1
            or (registrations[0].get("caller"), registrations[0].get("module"))
            != (edge["caller"], edge["module"])
            or registrations[0].get("state") not in {"observed", "uncertain", "retired"}):
        return None, "missing, conflicting or differently owned instance registration"
    if child.get("semantics") != SEMANTICS_OBSERVED:
        return None, "semantic child is unknown; populated fields cannot authorize it"
    if child.get("entries") != {"unit": "api_entries", "count": None, "observation": "unavailable"}:
        return None, "semantic child must not claim physical entries"
    returns, operations = child.get("api_returns"), child.get("operations")
    if (not isinstance(returns, dict) or returns.get("unit") != "api_returns"
            or type(returns.get("count")) is not int or not 0 < returns["count"] <= U64_MAX
            or type(returns.get("saturated")) is not bool
            or type(returns.get("historical_only_returns")) is not int
            or not 0 <= returns["historical_only_returns"] <= returns["count"]
            or not isinstance(operations, dict) or type(operations.get("calls")) is not int
            or not 0 < operations["calls"] <= U64_MAX):
        return None, "semantic child lacks observed API-return/operation evidence"
    coverage = child.get("coverage")
    if not isinstance(coverage, dict) or type(coverage.get("lossy")) is not bool:
        return None, "semantic child lacks typed coverage disclosure"
    reasons = coverage.get("reasons")
    if (not isinstance(reasons, list) or not all(isinstance(reason, str) and reason for reason in reasons)
            or reasons != sorted(set(reasons)) or coverage["lossy"] != bool(reasons)):
        return None, "semantic child loss/reasons are missing or inconsistent"
    mechanisms = child.get("mechanisms")
    if not isinstance(mechanisms, list) or not mechanisms:
        return None, "semantic child has no mechanism evidence"
    seen = set()
    for mechanism in mechanisms:
        if (not isinstance(mechanism, dict) or type(mechanism.get("mechanism")) is not int
                or not 0 <= mechanism["mechanism"] <= U64_MAX
                or mechanism["mechanism"] in seen):
            return None, "invalid or duplicate semantic child mechanism"
        seen.add(mechanism["mechanism"])
        operations = mechanism.get("operations")
        if (not isinstance(operations, list) or not operations
                or not all(isinstance(operation, str) and operation for operation in operations)
                or len(operations) != len(set(operations))):
            return None, "invalid semantic child mechanism operations"
    detail = (f"registered child {instance}: mechanism presence only; "
              f"{'partial; ' if coverage['lossy'] else ''}lossy={str(coverage['lossy']).lower()}; reasons={reasons}")
    return child, detail


def check_bound_edge(view, cell, ctag, role, prov, edge, use, image, attested_delivery, res):
    run = view.name
    cov = coverage(edge)
    st = cov.get("state")
    allowed = set(role.native_states)
    attested = bool(prov.get("attested")) and attested_delivery
    if COUNTED_NEEDS_ATTESTED and not attested:
        allowed.discard("counted")
    if role.require_counted_when_attested and attested:
        allowed = {"counted"}
    if role.require_counted:
        allowed = {"counted"}
    res.ok(run, cell, "COVERAGE-ALLOWED", st in allowed,
           f"{ctag}: coverage {st} not in {sorted(allowed)} (attested={attested})")
    if st == "counted":
        until = cov.get("until_ns")
        # A counted row says through when it is complete. It may end before
        # calls the ledger holds only in the last reading of the counters,
        # or where a gap gives the number of the calls that were not added.
        if until is not None and all(e["t1"] <= until or e["t0"] > view.window[1] for e in use.lines):
            until = None
        if until is not None:
            ended = view.doc.get("observation", {}).get("counting_ended_ns")
            named = any(g.get("caller") == edge["caller"] and "unattributed calls" in (g.get("reason") or "")
                        for g in view.doc.get("gaps", []))
            res.ok(run, cell, "COUNT-UNTIL",
                   named or (isinstance(ended, int) and ended - LAST_READING_NS <= until <= ended),
                   f"{ctag}: counted until {until}, calls followed, the counting ended at {ended} "
                   "and no gap gives their number")
        window = (view.window[0], min(view.window[1], until)) if until is not None else view.window
        admitted = view.callers.get(edge["caller"], {}).get("first_seen_ns")
        mapping_first = edge.get("mapping", {}).get("first_seen_ns")
        since = cov.get("since_ns") or 0
        demoted = has_demoted_edge(view, edge)
        lo, hi = (demoted_window_count if demoted else window_count)(use, since, window)
        uncertainty = demoted_timing_uncertainty(edge, use, since, window) if demoted else None
        count = edge["entries"].get("count", 0)
        total = ledger_total_table_calls(image, prov["path"], cov.get("since_ns"))
        res.ok(run, cell, "COUNT-TOTAL", count <= total,
               f"{ctag}: count {count} above the ledger total {total} attach-side calls")
        if cov.get("lossy"):
            loss_gaps = [g for g in view.doc.get("gaps", [])
                         if LOSS_GAP.search(f"{g.get('subject', '')} {g.get('reason', '')}")]
            label = edge["entries"].get("observation")
            valid = bool(loss_gaps) and count <= hi and (count > 0 or label == OBSERVATION_LOSSY_ZERO)
            if valid and uncertainty:
                res.add(run, cell, "COUNT-LOSSY", "nonqualifying",
                        f"{ctag}: demoted count {count} is below upper bound {hi}, but {uncertainty}")
            else:
                res.ok(run, cell, "COUNT-LOSSY", valid,
                       f"{ctag}: lossy count {count} (upper bound {hi}) needs a loss gap "
                       f"({len(loss_gaps)} found) and, at zero, observation {OBSERVATION_LOSSY_ZERO!r} (got {label!r})")
        else:
            # O7: only a production-shaped saturated triple (fixed
            # u64::MAX cap, u64 count, Boolean flag, saturated at the
            # cap) earns the clamped-bound exemption; a forged triple
            # is judged unclamped (and fails COUNT-SATURATED). O1: a
            # partial-attach gap clamps the lower bound the same way —
            # missed endpoints void it; the upper bound still holds.
            # Round 2 (S4): the gap list is bounded, so when any gap
            # was suppressed a partial-attach gap may have been
            # concealed — the lower bound clamps and exactness is
            # explicitly nonqualifying rather than trusted or failed.
            saturated = is_saturated_artifact(edge["entries"])
            partial = has_partial_attach(view, edge)
            suppressed = view.doc.get("gaps_suppressed") or 0
            # A malformed counter fails closed (F3-07, F2-08 style): a
            # concealment may hide behind it — never raises.
            concealed = suppressed > 0 if type(suppressed) is int else True
            valid = count_window_ok(count, saturated or partial or concealed or demoted, lo, hi)
            if valid and uncertainty:
                res.add(run, cell, "COUNT-WINDOW", "nonqualifying",
                        f"{ctag}: demoted count {count} is below upper bound {hi}, but {uncertainty}")
            else:
                res.ok(run, cell, "COUNT-WINDOW", valid,
                       f"{ctag}: count {count} outside ledger window [{lo}, {hi}] since {cov.get('since_ns')}"
                       + (" (saturated: lower bound clamped at the cap)" if saturated else "")
                       + (" (partial attach: lower bound clamped; counted uses are lower bounds)"
                          if partial and not saturated else "")
                       + (" (demoted: lower bound clamped; segment/base-read provenance unavailable)"
                          if demoted and not saturated and not partial else "")
                       + (f" ({suppressed} gaps suppressed: a partial-attach gap may be concealed; "
                           "lower bound clamped)"
                          if concealed and not saturated and not partial and not demoted else ""))
            doc_module = view.modules.get(edge["module"], {})
            verdict, expected, detail = exact_window_count(
                use, cov.get("since_ns") or 0, window, until, admitted,
                mapping_first, doc_module.get("admission", {}).get("endpoints"), partial)
            if demoted and not saturated:
                res.add(run, cell, "COUNT-EXACT", "nonqualifying",
                        f"{ctag}: insufficient evidence for exactness: a demoted edge may retain "
                        f"historical counts alongside later growth; segment/base-read provenance unavailable")
            elif verdict == "exact" and not saturated and concealed:
                res.add(run, cell, "COUNT-EXACT", "nonqualifying",
                        f"{ctag}: insufficient evidence for exactness: {suppressed} gaps suppressed, "
                        "a partial-attach gap may be concealed")
            elif verdict == "exact" and not saturated:
                # Ledger exactness = 0 error over the proven covered
                # workload segment (pre-since lines missed for certain;
                # post-since lines recorded; the recording line the
                # legacy first-singleton): the count equals the segment
                # sum — not a range. A saturated feed stays a lower
                # bound (COUNT-TOTAL).
                res.ok(run, cell, "COUNT-EXACT", count == expected,
                       f"{ctag}: count {count} != ledger {expected} attach-side calls "
                       f"(feed covers every in-window call since {cov.get('since_ns')})")
            elif verdict == "nonqualifying" and not saturated:
                res.add(run, cell, "COUNT-EXACT", "nonqualifying",
                        f"{ctag}: insufficient evidence for exactness: {detail}")
    if st == "witnessed":
        res.ok(run, cell, "WITNESS-COUNT", edge["entries"].get("count", 0) == 0
               and edge["entries"].get("observation") != OBSERVATION_OBSERVED,
               f"{ctag}: witnessed edge claims a count/observation {edge['entries'].get('count')}")
    if attested:
        semantic, detail = attested_semantic_evidence(view, edge)
        mechs = {m.get("mechanism"): set(m.get("operations") or []) for m in (semantic or {}).get("mechanisms") or []}
        missing = {hex(k): sorted(v - mechs.get(k, set())) for k, v in use.mechs.items() if not v <= mechs.get(k, set())}
        extra = sorted(hex(k) for k in mechs if k not in use.mechs)
        extra_ops = {hex(k): sorted(ops - use.mechs[k]) for k, ops in mechs.items()
                     if semantic is not edge and k in use.mechs and ops - use.mechs[k]}
        res.ok(run, cell, "SEMANTICS-ATTESTED",
               semantic is not None and not missing and not extra and not extra_ops,
               f"{ctag}: semantics {edge.get('semantics')!r}; {detail}; "
               f"missing mechanism/ops {missing}; unledgered {extra}; unledgered operations {extra_ops}", detail)


def check_no_preadmission_positive(view, cell, ctag, edge, res):
    """R-C51-1: a row recorded before its caller's admission never binds
    (Rule 3, native_binding.rs:777: row.recorded_at_ns < first_seen_ns),
    so the edge reads unknown/use_before_admission — never a positive.
    The judged event is the ROW (the edge's first-seen: the earliest
    insert stamp), not the ledger's first call: a table obtained before
    the observer started (the acquisition dlsym) with use recorded
    after admission and attachment binds legitimately. A counted (or
    witnessed) positive over a row recorded before admission is the
    DR-C51-PREADMIT upgrade, which v0.3.0 does not build (must-fail:
    counted-on-preadmission). This only narrows failures: a true
    pre-admission row implies a pre-admission ledger call (the entry
    precedes the insert on the same clock)."""
    row_ns = positive_first_ns(edge)
    admitted = view.callers.get(edge["caller"], {}).get("first_seen_ns")
    if row_ns is None or admitted is None:
        return
    res.ok(view.name, cell, "PREADMISSION-POSITIVE", row_ns >= admitted,
           f"{ctag}: edge {edge['caller']} reads {coverage(edge).get('state')} but its row was recorded "
           f"({row_ns}) before its caller's admission ({admitted}): a pre-admission row never binds")


def check_exec_split(view, cell, bound, images, man, mod, res, counted=frozenset()):
    """Leader-reached images bind to distinct callers minted in exec order; a
    required image whose row is count-covered (R-C51-1/-2) is accounted
    without a caller (never merged into another's)."""
    run = view.name
    required = []
    for image in sorted(images.values(), key=lambda i: i.gen):
        how = reached_by(images, image)
        used = any(use_in(image, man["providers"][p]["path"], view.window) for p in man["cells"][cell]["providers"])
        if used and EXEC_HOW_BIND.get(how, "required") == "required":
            required.append(image.gen)
    by_gen = {gen: (caller, first) for gen, _how, caller, first in bound}
    missing = [g for g in required if g not in by_gen and g not in counted]
    callers = [by_gen[g][0] for g in sorted(by_gen)]
    order = [by_gen[g][1] for g in sorted(by_gen)]
    res.ok(run, cell, "EXEC-SPLIT",
           not missing and len(set(callers)) == len(callers) and order == sorted(order),
           f"exec images must each bind to their own incarnation in order: required gens {required}, "
           f"unbound {missing}, bound (gen->caller) {dict((g, c) for g, (c, _f) in sorted(by_gen.items()))}",
           f"bound (gen->caller): {dict((g, c) for g, (c, _f) in sorted(by_gen.items()))}")


def check_counted_nonzero(view, res):
    """C7 C5: an edge reads `counted` only with a count >= 1 — a published
    0 is never a positive fact (r1 T3.5 must-fail). A counted-0 edge never
    binds, so this sweeps every edge rather than riding the bound path."""
    for key in sorted(view.edges):
        edge = view.edges[key]
        if coverage(edge).get("state") != "counted":
            continue
        count = edge["entries"].get("count", 0)
        res.ok(view.name, "*", "COUNTED-NONZERO", count >= 1,
               f"edge {key[0]}->{key[1]} reads counted with count {count}: "
               "a counted edge publishes its entry count, never 0")


def check_saturated(view, res):
    """O7: the saturation triple is production-shaped on every edge and
    coherent — production always publishes the fixed cap u64::MAX
    (MAX_EDGE_ENTRY_COUNT, src/inventory/mod.rs edge_json), a u64 count,
    and a Boolean saturated set exactly when the count reached the cap.
    A forged cap, a non-u64 count, or a non-Boolean flag fails: the
    document can never invent its own saturation exemption."""
    for key in sorted(view.edges):
        entries = view.edges[key]["entries"]
        cap, count, saturated = entries.get("cap"), entries.get("count"), entries.get("saturated")
        wellformed = (type(cap) is int and cap == U64_MAX
                      and type(count) is int and 0 <= count <= U64_MAX
                      and type(saturated) is bool)
        ok = wellformed and saturation_coherent(count, saturated, cap)
        res.ok(view.name, "*", "COUNT-SATURATED", ok,
               f"edge {key[0]}->{key[1]} reads count {count!r} saturated {saturated!r} cap {cap!r}: "
               "production publishes cap=u64::MAX, a u64 count, and saturated exactly at the cap")


def check_unbound_pids(view, res):
    """Slice 1 + Part C: module-level unidentified use is
    production-shaped (src/inventory/mod.rs module_json) — one pid
    entry per image, oldest first call first, saturation coherent,
    images never outnumbering rows, and no identity on a pid entry
    (exactly pid_host + first_call_ns). Absent `unbound_use` (no
    rows) needs nothing."""
    for mid in sorted(view.modules):
        use = (view.modules[mid] or {}).get("unbound_use")
        if use is None:
            continue
        images, saturated = use.get("images"), use.get("images_saturated")
        pids, dropped, rows = use.get("pids"), use.get("pids_dropped"), use.get("rows")
        wellformed = (
            type(images) is int and 0 <= images <= U64_MAX
            and type(saturated) is bool
            and type(pids) is list
            and type(dropped) is int and 0 <= dropped <= U64_MAX
            and type(rows) is int and 0 <= rows <= U64_MAX
            and all(type(p) is dict and set(p) == {"pid_host", "first_call_ns"}
                    and type(p["pid_host"]) is int and 0 <= p["pid_host"] <= 0xFFFFFFFF
                    and type(p["first_call_ns"]) is int and 0 <= p["first_call_ns"] <= U64_MAX
                    for p in pids)
        )
        keys = [(p["first_call_ns"], p["pid_host"]) for p in pids] if wellformed else []
        ok = (wellformed and len(pids) == images and (dropped > 0) == saturated
              and images <= rows and keys == sorted(keys))
        res.ok(view.name, "*", "UNBOUND-PIDS", ok,
               f"module {mid} reads images {images!r} saturated {saturated!r} "
               f"pids {pids!r} dropped {dropped!r} rows {rows!r}: production publishes one "
               "pid entry per image oldest-first, saturation exactly when pids drop, "
               "images within rows, and no identity on a pid entry")


UNBOUND_EXE_RESOLUTIONS = frozenset({
    "proc_alive", "scan_learned", "system_index", "path_unknown",
    "exe_unavailable", "no_exec_record", "exec_record_lost",
})
# The producer's exact executable-record key set (src/inventory/mod.rs
# module_json `executables` emission; docs/schema/inventory-v1.md
# `executables` paragraph): the identity pair rides every record, so a
# record without it is not producer output. Never a bare key count.
UNBOUND_EXE_KEYS = frozenset({
    "exe", "dev", "ino", "resolution", "identity_ambiguous",
    "identity_candidates", "pid_host", "first_call_ns", "calls_at_least",
})
UNBOUND_EXE_RESOLVED = frozenset({"proc_alive", "scan_learned", "system_index"})
UNBOUND_EXE_JOINED = frozenset(
    {"proc_alive", "scan_learned", "system_index", "path_unknown"})


def check_unbound_exes(view, res):
    """Unidentified-caller executables: the optional `executables`
    array (absent in captures that predate exe naming) carries one
    complete record per image — exe path, dev {major, minor}, ino,
    resolution, the identity pair, pid, first call, call lower bound —
    in the same order as `pids`, with the finite resolution vocabulary.
    A path reads exactly on the resolved verdicts; a nonzero triple reads
    exactly when an EXEC joined (resolved or path-unknown). The identity
    pair mirrors the resolver (src/discovery/unbound_exe.rs): candidates
    are the sorted distinct verified spellings, present exactly when a
    path shows with the shown path among them, and the flag reads
    ambiguous exactly past one candidate."""
    for mid in sorted(view.modules):
        use = (view.modules[mid] or {}).get("unbound_use")
        if use is None or "executables" not in use:
            continue
        exes, images = use.get("executables"), use.get("images")
        pids = use.get("pids")
        wellformed = (
            type(exes) is list
            and type(images) is int and 0 <= images <= U64_MAX
            and type(pids) is list
            and all(type(e) is dict
                    and set(e) == UNBOUND_EXE_KEYS
                    and (e["exe"] is None or type(e["exe"]) is str)
                    and type(e["identity_ambiguous"]) is bool
                    and type(e["identity_candidates"]) is list
                    and all(type(c) is str for c in e["identity_candidates"])
                    and e["identity_candidates"] == sorted(e["identity_candidates"])
                    and len(set(e["identity_candidates"])) == len(e["identity_candidates"])
                    and e["identity_ambiguous"] == (len(e["identity_candidates"]) > 1)
                    and (len(e["identity_candidates"]) == 0) == (e["exe"] is None)
                    and (e["exe"] in e["identity_candidates"]) == (e["exe"] is not None)
                    and type(e["dev"]) is dict and set(e["dev"]) == {"major", "minor"}
                    and type(e["dev"]["major"]) is int and 0 <= e["dev"]["major"] <= 0xFFF
                    and type(e["dev"]["minor"]) is int and 0 <= e["dev"]["minor"] <= 0xFFFFF
                    and type(e["ino"]) is int and 0 <= e["ino"] <= U64_MAX
                    and type(e["resolution"]) is str
                    and e["resolution"] in UNBOUND_EXE_RESOLUTIONS
                    and type(e["pid_host"]) is int and 0 <= e["pid_host"] <= 0xFFFFFFFF
                    and type(e["first_call_ns"]) is int and 0 <= e["first_call_ns"] <= U64_MAX
                    and type(e["calls_at_least"]) is int and 0 <= e["calls_at_least"] <= U64_MAX
                    for e in exes)
        )
        pairs = [(e["pid_host"], e["first_call_ns"]) for e in exes] if wellformed else []
        want = ([(p["pid_host"], p["first_call_ns"]) for p in pids]
                if wellformed and all(type(p) is dict and "pid_host" in p
                                       and "first_call_ns" in p for p in pids)
                else None)
        ok = (
            wellformed
            and len(exes) == images
            and want is not None and pairs == want
            and all((e["exe"] is not None) == (e["resolution"] in UNBOUND_EXE_RESOLVED)
                    and ((e["dev"]["major"], e["dev"]["minor"], e["ino"]) != (0, 0, 0)) == (e["resolution"] in UNBOUND_EXE_JOINED)
                    for e in exes)
        )
        res.ok(view.name, "*", "UNBOUND-EXES", ok,
               f"module {mid} reads images {images!r} exes {exes!r}: production publishes one "
               "complete executable record per image in pid order, a path exactly on resolved "
               "verdicts, and a nonzero pair exactly when an EXEC joined")


def check_uncounted(view, res):
    """C7 C5 (Choice 1): every unknown/`uncounted` edge carries BPF
    PairInsertFailure evidence — the gap plus the evidence name in its
    detail — and publishes no count as fact (zero with the unavailable
    observation). Userspace-only saturation withholds watches but never
    reads uncounted, so an uncounted edge without the BPF evidence fails.
    Counted positives are excepted (they stand beside the gap); only the
    uncounted edges themselves are judged here. O6: the registry's
    bounded output can suppress the gap (past --max-gaps) while the
    edge keeps valid uncounted coverage plus its PairInsertFailure
    detail (NotePairsUncounted demotes edges regardless) — that case
    is explicitly nonqualifying, never a pass or a fail. The detail
    itself is never suppressed, so a missing detail still fails."""
    run = view.name
    gaps = [g for g in view.doc.get("gaps", []) if g.get("subject") == PAIRS_UNCOUNTED_SUBJECT]
    suppressed = view.doc.get("gaps_suppressed") or 0
    for key in sorted(view.edges):
        edge = view.edges[key]
        cov = coverage(edge)
        if cov.get("reason") != UNCOUNTED_REASON:
            continue
        entries = edge["entries"]
        core = (cov.get("state") == UNKNOWN_STATE and entries.get("count", 0) == 0
                and entries.get("observation") == "unknown (usage observation unavailable)"
                and bool(PAIR_INSERT_EVIDENCE.search(cov.get("detail") or "")))
        if core and gaps:
            res.add(run, "*", "UNCOUNTED-EVIDENCE", "pass", "ok")
        elif core and suppressed:
            res.add(run, "*", "UNCOUNTED-EVIDENCE", "nonqualifying",
                    f"edge {key[0]}->{key[1]} reads unknown/uncounted with the BPF PairInsertFailure detail "
                    f"but the {PAIRS_UNCOUNTED_SUBJECT!r} gap is absent while gaps_suppressed={suppressed}: "
                    "bounded output may have suppressed the gap, so the evidence can neither pass nor fail")
        else:
            res.ok(run, "*", "UNCOUNTED-EVIDENCE", False,
                   f"edge {key[0]}->{key[1]} reads {cov.get('state')}/{cov.get('reason')} with count "
                   f"{entries.get('count', 0)} {entries.get('observation')!r} detail {cov.get('detail')!r} "
                   f"and {len(gaps)} {PAIRS_UNCOUNTED_SUBJECT!r} gaps: uncounted needs the BPF "
                   "PairInsertFailure evidence and publishes no count as fact")


def check_positives(view, images_by_cell, mod, state, res):
    """Every positive edge is in the window, and none is unjustified where the
    ledger is the whole truth: ledgered processes and workload-private modules."""
    run, man, win = view.name, view.manifest, view.window
    ledgered = {}
    for cell in view.run["cells"]:
        for image in images_by_cell.get(cell, {}).values():
            ledgered.setdefault((image.pid, image.start), cell)
    private = {mod[r]: r for r, p in man["providers"].items() if p.get("private") and r in mod}
    for edge in view.edges.values():
        if not positive(edge):
            continue
        first = positive_first_ns(edge)
        caller = view.callers.get(edge["caller"], {})
        res.ok(run, "*", "POSITIVE-IN-WINDOW", first is not None and win[0] <= first <= win[1],
               f"positive edge {edge['caller']}->{edge['module']} dated {first}, outside the capture window {win}")
        owner = ledgered.get((caller.get("pid"), caller.get("start_time")))
        justified = (edge["caller"], edge["module"]) in state.justified
        if owner:
            res.ok(run, owner, "NO-CROSS-ATTRIBUTION", justified,
                   f"positive edge {edge['caller']}->{edge['module']} (first {first}) on pid {caller.get('pid')} "
                   "is not justified by any in-window ledgered use of that provider by that image")
        elif edge["module"] in private:
            res.add(run, private[edge["module"]], "FOREIGN-POSITIVE", "fail",
                    f"workload-private provider {private[edge['module']]} has a positive edge from "
                    f"non-ledgered caller {edge['caller']} (pid {caller.get('pid')})")
        if edge["module"] not in state.used_modules and edge["module"] in private:
            res.add(run, private[edge["module"]], "NEVER-CALLED-POSITIVE", "fail",
                    f"provider {private[edge['module']]} has no in-window ledgered use but edge "
                    f"{edge['caller']}->{edge['module']} is positive")
    for prole, prov in man["providers"].items():
        mid = mod.get(prole)
        if mid is None or (prov.get("attested") and man.get("attested_delivery")):
            continue
        claims = [e for e in view.edges.values() if e["module"] == mid and (
            e.get("semantics") not in SEMANTICS_UNKNOWN_LABELS or e.get("mechanisms") or e.get("operations"))]
        res.ok(run, prole, "SEMANTICS-WITHHELD", not claims,
               f"unattested provider {prole}: edges outside the documented unknown labels or with claims "
               f"{[(e['caller'], e.get('semantics')) for e in claims][:4]}")


def check_stop(view, images_by_cell, res):
    stop = view.run.get("stop")
    if not stop:
        return
    run, rc = view.name, view.run.get("rc")
    held = [i for cell in view.run["cells"] for i in images_by_cell.get(cell, {}).values() if i.held_t is not None]
    sent = stop.get("sent_ns") or 0
    for image in held:
        entry = min((e["t0"] for e in image.entries if e["phase"] == "held"), default=None)
        still = entry is not None and entry <= sent and (image.returned_t is None or image.returned_t > sent)
        res.ok(run, image.cell, "STOP-HELD-AT-SIGINT", still,
               f"pid={image.pid}: held entry {entry}, returned {image.returned_t}, SIGINT at {sent}: the fixture "
               "did not hold the call across the stop", f"held from {entry} past SIGINT {sent}")
    committed = isinstance(view.doc, dict) and bool(view.events) and view.events[-1].get("kind") == EVENT_KINDS["ended"]
    latency = (stop.get("exited_ns") or 0) - sent
    if not committed and (view.doc is None or doc_lane(view.doc) != "native"):
        res.add(run, "*", "STOP-COMMIT", "absent",
                f"SIGINT stop left rc={rc}, JSON={'yes' if view.doc else 'no'}, ended={'yes' if committed else 'no'} "
                f"after {latency} ns: the classic loop's stop handling is a C5 deliverable")
        return
    res.ok(run, "*", "STOP-COMMIT", committed and rc in STOP_OK_RC,
           f"SIGINT stop: rc={rc} (want {sorted(STOP_OK_RC)}), JSON={'yes' if view.doc else 'no'}, "
           f"stream ended={'yes' if committed else 'no'}", f"committed, rc={rc}, stop latency {latency} ns")
    if doc_lane(view.doc) != "native":
        res.add(run, "*", "STOP-SETTLEMENT", "absent", "no native retirement to settle")
        return
    verdict, source = settlement_verdict(view.doc)
    if held:
        res.ok(run, "*", "STOP-SETTLEMENT", verdict == HELD_STOP_REQUIRES,
               f"a call was held across the stop, so retirement must read {HELD_STOP_REQUIRES!r}; got "
               f"{verdict!r} ({source})", f"{verdict} ({source})")
    else:
        res.ok(run, "*", "STOP-SETTLEMENT", verdict is not None, f"a native stop must state its settlement ({source})")


# ===========================================================================
# Dashboard frames
# ===========================================================================

def parse_frames(data):
    body = data.split(FRAME["alt_off"], 1)[0]
    frames = []
    for chunk in body.split(FRAME["repaint"])[1:]:
        text = FRAME["ansi"].sub(b"", chunk).replace(b"\r", b"").decode("utf-8", "replace")
        lines = text.split("\n")
        if lines and FRAME["header"].match(lines[0]):
            frames.append(lines)
    return frames


def frame_edges(lines):
    edges, current = {}, None
    indent = FRAME["item_indent"]
    for line in lines:
        m = FRAME["identity"].match(line)
        if m:
            current = (m.group(2), m.group(4))
            # Identity lines carry no pid; ledger matching joins the snapshot.
            edges[current] = {"pid": None, "items": {}}
            continue
        if current and line.startswith(indent) and not line.startswith(indent + " "):
            for item in line.strip().split(FRAME["item_sep"]):
                key, _, value = item.partition(" ")
                edges[current]["items"].setdefault(key, value)
        elif line.startswith(FRAME["section"]) or not line.strip():
            current = None
    return edges


def check_dashboard(view, images_by_cell, res):
    if not view.frames_path:
        return
    run = view.name
    try:
        with open(view.frames_path, "rb") as handle:
            data = handle.read()
    except OSError as error:
        res.add(run, "*", "DASH-FRAME", "fail", f"pty transcript unreadable: {error}")
        return
    frames = parse_frames(data)
    if not res.ok(run, "*", "DASH-FRAME",
                  bool(frames) and FRAME["alt_on"] in data and FRAME["alt_off"] in data
                  and FRAME["coverage_marker"] in data,
                  f"{len(frames)} full frames; alternate screen entered/exited and coverage header required"):
        return
    pass_events = [e["event"] for e in view.kind("pass")]

    def records_as_of(frame_pass):
        """Each edge's last `edge_observed` record before that pass's
        (non-final) marker, or None when the stream has no such marker
        (the frame predates retention and cannot be judged)."""
        if not any(p.get("pass") == frame_pass and not p.get("final") for p in pass_events):
            return None
        as_of = {}
        for ev in view.events or []:
            if ev.get("kind") == EVENT_KINDS["pass"] and ev["event"].get("pass") == frame_pass \
                    and not ev["event"].get("final"):
                break
            if ev.get("kind") == "edge_observed":
                as_of[(ev["event"].get("caller"), ev["event"].get("module"))] = ev["event"]
        return as_of

    last = frames[-1]
    head = FRAME["header"].match(last[0])
    passes, ncallers, nmodules, nedges = (int(head.group(i)) for i in (2, 3, 4, 5))
    at = next((p for p in pass_events if p.get("pass") == passes - 1), None)
    gaps_line = next((FRAME["coverage"].match(line) for line in last if FRAME["coverage"].match(line)), None)
    if at is None:
        res.add(run, "*", "DASH-TOTALS", "fail", f"final frame claims {passes} passes; the stream has no such pass")
    else:
        cumulative = sum(p.get("new_gaps", 0) for p in pass_events if p.get("pass", 0) <= passes - 1)
        got = (ncallers, nmodules, nedges, int(gaps_line.group(1)) if gaps_line else None)
        want = (at["totals"]["callers"], at["totals"]["modules"], at["totals"]["edges"], cumulative)
        res.ok(run, "*", "DASH-TOTALS", got == want,
               f"final frame (callers, modules, edges, gaps) {got} != stream pass {passes - 1} {want}")
    mine = {}
    for cell in view.run["cells"]:
        for image in images_by_cell.get(cell, {}).values():
            mine[(image.pid, image.start)] = cell

    def want_for(caller, module, edge):
        # Frames show the dashboard display (window recency at the frame's
        # own time, which the oracle cannot see): a counted edge may
        # legally read either its base or recent on screen.
        activity = {expected_activity_base(edge)}
        cov = coverage(edge)
        if cov.get("state") == "counted" and not cov.get("lossy"):
            activity.add(ACTIVITY["recent"])
        return {"capture": {expected_capture(caller, module, edge)},
                "entries": {expected_entries_display(edge)},
                "semantics": {edge.get("semantics")},
                "activity": activity}

    # DR-ORACLE-GATE: every frame is compared with the edge state at its
    # own pass from the event stream. A frame rendered before the stop
    # that froze the watches, or while a first-use row was pending, must
    # show that pass's labels — armed/quiet/0 for a then-ongoing watch,
    # unknown/? for a then-pending edge — never the snapshot's. An edge
    # the stream had not carried yet (deferred emission) cannot be
    # judged, except on the final frame, which still falls back to the
    # snapshot.
    compared = 0
    for index, lines in enumerate(frames):
        final = index == len(frames) - 1
        frame_pass = int(FRAME["header"].match(lines[0]).group(2)) - 1
        as_of = records_as_of(frame_pass)
        for key, frame_edge in frame_edges(lines).items():
            edge = view.edges.get(key)
            if edge is None:
                res.add(run, "*", "DASH-EDGE-LABELS", "fail", f"frame edge {key} is not in the snapshot")
                continue
            caller, module = view.callers[key[0]], view.modules[key[1]]
            items = frame_edge["items"]
            record = (as_of or {}).get(key)
            if record is not None:
                want = want_for(caller, module, record)
                where = f"frame {index} (pass {frame_pass}) {key} disagrees with the stream at that pass"
            elif not final:
                continue
            else:
                want = want_for(caller, module, edge)
                where = f"frame {key} disagrees with the snapshot"
            wrong = {k: (items.get(k), sorted(v)) for k, v in want.items() if items.get(k) not in v}
            if final and (caller.get("pid"), caller.get("start_time")) in mine:
                compared += 1
            res.ok(run, "*", "DASH-EDGE-LABELS", not wrong, f"{where}: {wrong}")
    shown = frame_edges(last)
    missing = [k for k, e in view.edges.items()
               if (view.callers[k[0]].get("pid"), view.callers[k[0]].get("start_time")) in mine and k not in shown]
    res.ok(run, "*", "DASH-VISIBLE", compared > 0 and not missing,
           f"{compared} ledgered cell edges compared; not visible in the final frame: {missing[:6]} "
           "(enlarge the pty or narrow with --module)", f"{compared} ledgered cell edges compared")


# ===========================================================================
# Driver
# ===========================================================================

def load_images(manifest, rundir, res):
    images_by_cell = {}
    for cell, spec in manifest["cells"].items():
        errors = []
        try:
            with open(os.path.join(rundir, spec["ledger"]), encoding="utf-8") as handle:
                parsed = parse_ledger(handle.read(), errors)
        except OSError as error:
            errors.append(f"ledger unreadable: {error}")
            parsed = {}
        for error in errors:
            res.add("ledger", cell, "LEDGER-PARSE", "fail", error)
        images_by_cell[cell] = {k: v for k, v in parsed.items() if k[0] == cell}
    return images_by_cell


def check_completeness(manifest, res):
    roles = {spec["role"] for spec in manifest["cells"].values()}
    res.ok("manifest", "*", "ROLES-COMPLETE", roles >= set(ROLES),
           f"cells cover roles {sorted(roles)}; missing {sorted(set(ROLES) - roles)}")
    runs = {r["name"]: r for r in manifest.get("runs", [])}
    for name, need in REQUIRED_RUNS.items():
        if name not in runs:
            if name in SKIPPABLE_RUNS and name in manifest.get("skipped_runs", []):
                res.add("manifest", "*", "RUNS-COMPLETE", "nonqualifying",
                        f"run {name!r} was skipped by the operator: the qualification is incomplete")
            else:
                res.add("manifest", "*", "RUNS-COMPLETE", "fail", f"required run {name!r} is missing")
            continue
        got = {manifest["cells"][c]["role"] for c in runs[name]["cells"] if c in manifest["cells"]}
        res.ok("manifest", "*", "RUNS-COMPLETE", got >= need,
               f"run {name!r} covers roles {sorted(got)}; missing {sorted(need - got)}")


def oracle(rundir, ledgers_only=False):
    manifest = load_json(os.path.join(rundir, "run.json"))
    if manifest.get("manifest") != MANIFEST_ID:
        raise SystemExit(f"run.json manifest {manifest.get('manifest')!r} != {MANIFEST_ID!r}")
    res = Results(manifest["expect_lane"])
    for cell, spec in manifest["cells"].items():
        if spec["role"] not in ROLES:
            res.add("ledger", cell, "ROLE", "fail", f"unknown role {spec['role']!r}")
    images_by_cell = load_images(manifest, rundir, res)
    check_ledgers(manifest, images_by_cell, res)
    if ledgers_only:
        return res
    check_completeness(manifest, res)
    for run in manifest.get("runs", []):
        view = RunView(manifest, run, rundir)
        for error in view.errors:
            res.add(view.name, "*", "DOC-READ", "fail", error)
        if isinstance(view.doc, dict):
            gaps = view.doc.get("gaps", [])
            if not isinstance(gaps, list) or any(not isinstance(gap, dict) for gap in gaps):
                res.add(view.name, "*", "DOC-INPUT", "fail",
                        "gaps must be an array of objects when present")
                continue
        if run.get("stop"):
            check_stop(view, images_by_cell, res)
            if not isinstance(view.doc, dict):
                continue
        elif not isinstance(view.doc, dict):
            res.add(view.name, "*", "DOC-READ", "fail", f"no -o JSON (rc={run.get('rc')})")
            continue
        else:
            res.ok(view.name, "*", "RUN-RC", run.get("rc") in RUN_OK_RC, f"observer exited rc={run.get('rc')}")
        check_streams(view, res)
        check_cells(view, images_by_cell, res)
        check_dashboard(view, images_by_cell, res)
        if not any(r["status"] == "pass" and r["run"] == view.name and r["check"] not in ("DOC-SCHEMA",)
                   for r in res.rows):
            res.add(view.name, "*", "NON-VACUOUS", "fail", "no assertion passed for this run")
    return res


def report(res, out_path=None, ledgers_only=False):
    if out_path:
        with open(out_path, "w", encoding="utf-8") as handle:
            for row in res.rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
    for row in res.rows:
        if row["status"] != "pass":
            print(f"{row['status'].upper():13} {row['run']}/{row['cell']} {row['check']}: {row['detail']}")
    code = res.exit_code()
    verdict = {0: "QUALIFIED", 1: "FAILED", 2: "NON-QUALIFYING"}[code]
    if ledgers_only:
        verdict = "LEDGERS-FAILED" if code == EXIT["failed"] else "LEDGERS-CONSISTENT"
    print(f"{ORACLE_ID} expect_lane={res.expect_lane} verdict={verdict} summary={json.dumps(res.summary(), sort_keys=True)}")
    return code


def count_kind(path, kind):
    want = EVENT_KINDS[kind]
    count = 0
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    count += json.loads(line).get("kind") == want
                except ValueError:
                    pass  # a line being written right now
    except OSError:
        pass
    print(count)
    return 0


def probe_help(text):
    usage = "\n".join(line for line in text.splitlines() if HELP_PROBE["usage"] in line)
    for name, flag in HELP_PROBE["flags"].items():
        print(f"{name}={1 if flag in usage else 0}")
    return 0


def record_pty(argv):
    """record-pty OUT ROWS COLS BUDGET_S STOP_AFTER_S -- ARGV...: run ARGV on a pty sized
    ROWS x COLS, keep every byte in OUT, send `q` after STOP_AFTER_S (0 = never), kill
    at BUDGET_S. Prints `rc=<exit code>` (128+signal when killed)."""
    import fcntl
    import pty
    import select
    import struct
    import termios
    import time

    out, rows, cols, budget, stop_after = argv[0], int(argv[1]), int(argv[2]), float(argv[3]), float(argv[4])
    if argv[5] != "--":
        raise SystemExit("record-pty: expected -- before the command")
    command = argv[6:]
    child, master = pty.fork()
    if child == 0:
        os.execv(command[0], command)
        os._exit(127)
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    data = bytearray()
    start = time.monotonic()
    sent_q = False
    status = None

    def drain(timeout):
        ready, _, _ = select.select([master], [], [], timeout)
        if not ready:
            return False
        try:
            chunk = os.read(master, 65536)
        except OSError:
            return False
        data.extend(chunk)
        return bool(chunk)

    while time.monotonic() - start < budget:
        done, code = os.waitpid(child, os.WNOHANG)
        if done:
            status = code
            break
        if stop_after > 0 and not sent_q and time.monotonic() - start >= stop_after:
            try:
                os.write(master, b"q")
            except OSError:
                pass
            sent_q = True
        drain(0.2)
    if status is None:
        os.kill(child, 9)
        _, status = os.waitpid(child, 0)
    while drain(0.2):
        pass
    os.close(master)
    with open(out, "wb") as handle:
        handle.write(bytes(data))
    rc = os.waitstatus_to_exitcode(status)
    print(f"rc={rc if rc >= 0 else 128 - rc}")
    return 0


# ===========================================================================
# Self-test: synthetic fixtures (no root, no p11scope, no SoftHSM2)
# ===========================================================================

T0 = 1_000_000_000_000
MS = 1_000_000


def _deep(value):
    return json.loads(json.dumps(value))


DEMOTION_INPUT_CAPS = {"receipt.json": 1048576, "inventory.json": 8388608,
                      "ledger.jsonl": 262144, "run-manifest.json": 1048576}
DEMOTION_PLACED_REASON = (
    "a demoted count placed post-demotion growth on this edge: the edge's count covers "
    "a workload segment starting at the base read, never the whole workload, so "
    "per-segment exactness is unverifiable and only the ledger window's upper bound applies")
DEMOTION_HEALTH_KEYS = {"native", "read", "lifecycle", "clock", "recorder"}


class DemotionFault(Exception):
    """Closed reason codes only: private input bytes never enter diagnostics."""
    def __init__(self, reason, status="fail", **values):
        self.reason, self.status, self.values = reason, status, values


def demotion_require(condition, reason="invalid_schema", status="fail", **values):
    if not condition:
        raise DemotionFault(reason, status, **values)


def demotion_result(status, reason, **values):
    return {"pass": 0, "fail": 1, "nonqualifying": 2}[status], {
        "check": "DEMOTION-SEGMENT", "status": status,
        "qualification": "controlled-one-pair-one-new-owner", "reason": reason, **values}


def demotion_fields(obj, required, optional=()):
    required, optional = set(required), set(optional)
    demotion_require(type(obj) is dict and required <= obj.keys() and obj.keys() <= required | optional)


def demotion_uint(value, maximum=U64_MAX, minimum=0):
    demotion_require(type(value) is int and minimum <= value <= maximum)
    return value


def demotion_id(value):
    return demotion_uint(value, 512, 1)


def demotion_text(value, limit=256):
    demotion_require(type(value) is str and 0 < len(value) <= limit)


def demotion_bool(value):
    demotion_require(type(value) is bool)


def demotion_hex(value, size):
    demotion_require(type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None)


def demotion_pairs(pairs):
    obj = {}
    for key, value in pairs:
        demotion_require(key not in obj, "duplicate_json_key")
        obj[key] = value
    return obj


def demotion_number(token):
    # Check the decimal token before conversion, including leading sign/zeros.
    demotion_require(len(token) <= 20 and re.fullmatch(r"0|[1-9][0-9]*", token) is not None, "invalid_integer")
    value = int(token)
    demotion_require(value <= U64_MAX, "invalid_integer")
    return value


def demotion_bad_number(_token):
    raise DemotionFault("invalid_integer")


def demotion_parse(data):
    try:
        return json.loads(data, object_pairs_hook=demotion_pairs, parse_int=demotion_number,
                          parse_float=demotion_bad_number, parse_constant=demotion_bad_number)
    except (ValueError, UnicodeError, RecursionError):
        raise DemotionFault("malformed_json") from None


def demotion_open_regular(directory, relative):
    """Open without blocking/following links, then validate that same FD.

    Directory components use anchored FDs too: a path swap cannot turn a
    successful preflight into a blocking FIFO open or an outside-file read.
    """
    demotion_text(relative, 255)
    parts = relative.split("/")
    demotion_require(not os.path.isabs(relative) and all(part not in ("", ".", "..") for part in parts), "artifact_binding_mismatch")
    directory_fd, fd = None, None
    try:
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        directory_fd = os.open(directory, directory_flags)
        for part in parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd)
        demotion_require(stat.S_ISREG(os.fstat(fd).st_mode), "unsupported_artifact_type")
        result, fd = fd, None
        return result
    except FileNotFoundError:
        raise DemotionFault("missing_artifact", "nonqualifying") from None
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENXIO, errno.EISDIR):
            raise DemotionFault("unsupported_artifact_type") from None
        raise DemotionFault("unreadable_artifact", "nonqualifying") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory_fd is not None:
            os.close(directory_fd)


def demotion_file_bytes(path, cap):
    try:
        fd = demotion_open_regular(os.path.dirname(path), os.path.basename(path))
        with os.fdopen(fd, "rb") as f:
            before = os.fstat(f.fileno())
            demotion_require(before.st_size <= cap, "input_limit_exceeded")
            data = f.read(cap + 1)
            after = os.fstat(f.fileno())
    except OSError:
        raise DemotionFault("unreadable_artifact", "nonqualifying") from None
    demotion_require(len(data) <= cap, "input_limit_exceeded")
    demotion_require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                     (after.st_size, after.st_mtime_ns, after.st_ctime_ns) and len(data) == before.st_size, "artifact_changed")
    return data


def demotion_file_hash(root, relative):
    h = hashlib.sha256()
    with os.fdopen(demotion_open_regular(root, relative), "rb") as f:
        before = os.fstat(f.fileno())
        remaining = before.st_size
        # No arbitrary binary size ceiling: memory is 64 KiB and work is
        # proportional to the opened regular file's initial finite size.
        while remaining:
            chunk = f.read(min(65536, remaining))
            demotion_require(bool(chunk), "artifact_changed")
            h.update(chunk)
            remaining -= len(chunk)
        demotion_require(not f.read(1), "artifact_changed")
        after = os.fstat(f.fileno())
        demotion_require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                         (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "artifact_changed")
    return h.hexdigest()


def demotion_bindings(receipt, manifest):
    demotion_fields(receipt["run"], {"nonce", "source_commit", "source_tree", "hashes"})
    run = receipt["run"]
    for field_name, size in (("nonce", 32), ("source_commit", 40), ("source_tree", 40)):
        demotion_hex(run[field_name], size)
        demotion_require(run[field_name] == manifest[field_name], "artifact_binding_mismatch")
    keys = {"observer_binary", "bpf_object", "fixture_source", "fixture_binaries", "checker"}
    demotion_fields(manifest["artifacts"], keys)
    demotion_fields(run["hashes"], keys | {"inventory", "ledger", "manifest"})
    for key in keys - {"fixture_binaries"} | {"inventory", "ledger", "manifest"}:
        demotion_hex(run["hashes"][key], 64)
    binaries = manifest["artifacts"]["fixture_binaries"]
    demotion_fields(binaries, {"workload", "provider_A", "provider_B", "common"})
    demotion_require(type(run["hashes"]["fixture_binaries"]) is dict and run["hashes"]["fixture_binaries"].keys() == binaries.keys())
    for key in binaries:
        demotion_text(key, 32)
        demotion_hex(run["hashes"]["fixture_binaries"][key], 64)


def demotion_segment(directory):
    """Bounded offline consumer. Hash the actual saved bytes before arithmetic."""
    try:
        raw = {name: demotion_file_bytes(os.path.join(directory, name), cap)
               for name, cap in DEMOTION_INPUT_CAPS.items()}
        lines = raw["ledger.jsonl"].splitlines(keepends=True)
        demotion_require(len(lines) <= 256 and all(len(line) <= 1024 for line in lines), "ledger_limit_exceeded")
        receipt, inventory, manifest = (demotion_parse(raw[name]) for name in
                                       ("receipt.json", "inventory.json", "run-manifest.json"))
        ledger = [demotion_parse(line) for line in lines]
        demotion_require(sum(type(row) is dict and row.get("kind") == "call" for row in ledger) <= 64, "ledger_limit_exceeded")
        demotion_require(type(receipt) is dict and type(manifest) is dict)
        demotion_bindings(receipt, manifest)
        hashes = receipt["run"]["hashes"]
        for key, name in (("inventory", "inventory.json"), ("ledger", "ledger.jsonl"), ("manifest", "run-manifest.json")):
            demotion_require(hashlib.sha256(raw[name]).hexdigest() == hashes[key], "artifact_binding_mismatch")
        for key, relative in manifest["artifacts"].items():
            if key == "fixture_binaries":
                for mode, path in relative.items():
                    demotion_require(demotion_file_hash(directory, path) == hashes[key][mode], "artifact_binding_mismatch")
            else:
                demotion_require(demotion_file_hash(directory, relative) == hashes[key], "artifact_binding_mismatch")
        with open(__file__, "rb") as f:
            demotion_require(hashlib.sha256(f.read()).hexdigest() == hashes["checker"], "artifact_binding_mismatch")
        demotion_require(len(raw["receipt.json"]) <= receipt["limits"]["serialized_bytes"], "input_limit_exceeded")
        return check_demotion_segment(receipt, inventory, ledger, manifest)
    except DemotionFault as fault:
        return demotion_result(fault.status, fault.reason, **fault.values)
    except (KeyError, TypeError, IndexError, OSError, ValueError, RecursionError):
        return demotion_result("fail", "invalid_schema")


def demotion_table(values, fields, cap):
    demotion_require(type(values) is list and len(values) <= cap)
    out = {}
    for value in values:
        demotion_fields(value, fields)
        ident = demotion_id(value["id"])
        demotion_require(ident not in out, "duplicate_identity")
        out[ident] = value
    return out


def demotion_union(ranges):
    """Sort/sweep at most 512 endpoints; work never depends on counter size."""
    merged = []
    for lo, hi in sorted(ranges):
        demotion_uint(lo)
        demotion_uint(hi)
        demotion_require(lo <= hi, "invalid_range")
        if hi == lo:
            continue
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    total = sum(hi - lo for lo, hi in merged)
    demotion_require(total <= U64_MAX, "invalid_range")
    return merged, total


def demotion_public_health(inventory):
    """Read the existing exporter's health counters, including absent evidence."""
    obs, budgets = inventory.get("observation"), inventory.get("budgets")
    required_obs = {"lane", "settlement", "retirement", "lifecycle", "native_witnesses"}
    budget_tables = {"callers", "modules", "edges", "endpoints", "inventory_endpoints", "inventory_attach_modules",
                     "counters", "semantic_state", "retained_history", "native_preadmission", "native_departed"}
    if type(obs) is not dict or not required_obs <= obs.keys() or type(budgets) is not dict or not budget_tables <= budgets.keys():
        return ["missing_public_health"]
    problems = []
    if obs["lane"] != "native" or obs["settlement"] != "unsettled" or obs["retirement"] != "closed" or obs.get("usage_feed") is not True:
        problems.append("unhealthy_public_capture")
    lifecycle, census = obs["lifecycle"], obs["native_witnesses"]
    demotion_fields(lifecycle, {"records", "ring_loss", "malformed", "failed_quanta", "recovery_rescans"})
    for key, value in lifecycle.items():
        demotion_uint(value)
        if key != "records" and value:
            problems.append("unhealthy_public_capture")
    demotion_fields(census, {"rows", "bound", "unbound", "pending", "integrity", "unbound_reasons", "placement",
                             "unbound_images", "unbound_images_saturated", "identity_unavailable",
                             "identity_budget_exhausted"})
    for key in ("rows", "bound", "unbound", "pending", "integrity"):
        demotion_uint(census[key])
    demotion_uint(census["unbound_images"])
    demotion_require(type(census["unbound_images_saturated"]) is bool)
    demotion_uint(census["identity_unavailable"])
    demotion_require(type(census["identity_budget_exhausted"]) is bool)
    # Slice 1: distinct images count committed single-module unbound
    # rows, so they never outnumber unbound decisions.
    demotion_require(census["unbound_images"] <= census["unbound"], "public_census_mismatch")
    demotion_require(type(census["unbound_reasons"]) is dict)
    for value in census["unbound_reasons"].values():
        demotion_uint(value)
    # inventory/mod.rs exports unbound_total() and these very same reason counts;
    # native_binding.rs accounts each offered row as decided or pending.
    demotion_require(sum(census["unbound_reasons"].values()) == census["unbound"] and
                     all(value > 0 for value in census["unbound_reasons"].values()) and
                     census["rows"] == census["bound"] + census["unbound"] + census["pending"], "public_census_mismatch")
    supported_reasons = {"no_live_caller", "caller_exited", "cookie_unavailable", "cookie_mismatch",
                         "before_admission", "exec_after_admission", "lifecycle_loss", "clocks_incomparable",
                         "exec_ambiguous", "exec_transition", "exec_coverage_gap", "evidence_incomplete", "capacity"}
    if not census["unbound_reasons"].keys() <= supported_reasons:
        problems.append("unsupported_public_health")
    demotion_fields(census["placement"], {"edge", "module", "ambiguous", "unresolved"})
    for value in census["placement"].values():
        demotion_uint(value)
    demotion_require(sum(census["placement"].values()) == census["bound"] + census["unbound"], "public_census_mismatch")
    if any(census[key] for key in ("unbound", "pending", "integrity")) or any(census["placement"][key] for key in ("module", "ambiguous", "unresolved")):
        problems.append("unhealthy_public_capture")
    shapes = {key: {"limit", "occupied", "refused"} for key in budget_tables - {"callers", "counters", "semantic_state", "retained_history", "native_preadmission", "native_departed"}}
    shapes.update(callers={"limit", "occupied", "refused", "retired", "late_refused"},
                  counters={"cap", "observed_edges", "saturated_edges"},
                  semantic_state={"limit", "occupied", "status", "unknown_edges", "refused"},
                  retained_history={"limit", "retained", "suppressed"},
                  native_preadmission={"limit", "occupied", "refused", "pruned"},
                  native_departed={"pair_dropped_rows", "pair_dropped_base",
                                   "pair_prune_overflow", "pair_fold_memory_overflow",
                                   "exec_prune_overflow"})
    for name, shape in shapes.items():
        table = budgets[name]
        if name == "native_preadmission" and table is None:
            problems.append("missing_public_health")
            continue
        demotion_fields(table, shape)
        for key, value in table.items():
            if key == "status":
                demotion_require(value in ("withheld", "observed"))
            else:
                demotion_uint(value)
            if key in ("refused", "suppressed", "saturated_edges", "pruned") and value:
                problems.append("unhealthy_public_capture")
    demotion_require(budgets["counters"]["cap"] == U64_MAX)
    if set(budgets) != budget_tables:
        problems.append("missing_public_health")
    return problems


def check_demotion_segment(receipt, inventory, ledger, manifest):
    """Private integer/range proof; ordinary public COUNT-EXACT is unchanged."""
    try:
        return _check_demotion_segment(receipt, inventory, ledger, manifest)
    except DemotionFault as fault:
        return demotion_result(fault.status, fault.reason, **fault.values)
    except (KeyError, TypeError, IndexError, ValueError, RecursionError):
        return demotion_result("fail", "invalid_schema")


def _check_demotion_segment(receipt, inventory, ledger, manifest):
    demotion_fields(receipt, {"schema", "run", "limits", "identities", "records", "terminal"})
    demotion_require(receipt["schema"] == "p11scope/demotion-qualification/v1")
    demotion_fields(manifest, {"schema", "nonce", "source_commit", "source_tree", "artifacts", "clock",
                             "caller_id", "target_id", "observer", "command", "selector", "start_ns", "stop_ns",
                             "ready_ns", "completed_ns", "observer_exit", "workload_exit", "kernel"})
    demotion_require(manifest["schema"] == "p11scope/demotion-run/v1")
    demotion_bindings(receipt, manifest)
    demotion_fields(manifest["clock"], {"basis"}, {"time_namespace", "observer_time_namespace"})
    demotion_fields(manifest["observer"], {"pid", "start_ticks"})
    demotion_id(manifest["caller_id"])
    demotion_id(manifest["target_id"])
    for value in manifest["observer"].values():
        demotion_uint(value, minimum=1)
    demotion_fields(manifest["kernel"], {"release", "capability_evidence"})
    for value in manifest["kernel"].values():
        demotion_text(value, 1024)
    demotion_text(manifest["selector"])
    demotion_require(type(manifest["command"]) is list and 1 <= len(manifest["command"]) <= 32)
    for arg in manifest["command"]:
        demotion_text(arg, 1024)
    for key in ("start_ns", "stop_ns", "ready_ns", "completed_ns", "observer_exit", "workload_exit"):
        demotion_uint(manifest[key])
    limits = receipt["limits"]
    demotion_fields(limits, {"pairs", "records", "allocated_bytes", "serialized_bytes", "pairs_high_water",
                            "records_high_water", "allocated_high_water"})
    for key, cap in (("pairs", 64), ("records", 512), ("allocated_bytes", 262144), ("serialized_bytes", 1048576)):
        demotion_uint(limits[key], cap, 1)
    for used, configured in (("pairs_high_water", "pairs"), ("records_high_water", "records"), ("allocated_high_water", "allocated_bytes")):
        demotion_uint(limits[used], limits[configured])
    terminal = receipt["terminal"]
    demotion_fields(terminal, {"sealed", "incomplete_reason", "record_count", "last_seq", "publication_id",
                              "final_read_id", "observer_exit", "workload_exit", "history_complete", "health"})
    demotion_bool(terminal["sealed"])
    demotion_bool(terminal["history_complete"])
    demotion_require(terminal["incomplete_reason"] in (None, "missing_origin", "missing_post", "capacity", "serialization", "ordinal_exhaustion", "unsupported_contributor"))
    demotion_fields(terminal["health"], DEMOTION_HEALTH_KEYS)
    for state in terminal["health"].values():
        demotion_require(state in ("healthy", "loss", "unavailable", "saturated", "backwards"))
    for key in ("record_count", "last_seq"):
        demotion_uint(terminal[key], 512)
    for key in ("publication_id", "final_read_id"):
        if terminal[key] is not None:
            demotion_id(terminal[key])
    for key in ("observer_exit", "workload_exit"):
        demotion_uint(terminal[key])
        demotion_require(terminal[key] == manifest[key], "artifact_binding_mismatch")
    ids = receipt["identities"]
    demotion_fields(ids, {"callers", "targets", "modules", "edges", "pairs"})
    callers = demotion_table(ids["callers"], {"id", "public_id", "pid", "start_ticks", "incarnation", "exe_sha256", "exe"}, 64)
    targets = demotion_table(ids["targets"], {"id", "dev_major", "dev_minor", "ino", "sha256", "offset", "endpoints"}, 64)
    modules = demotion_table(ids["modules"], {"id", "public_id", "dev_major", "dev_minor", "ino", "sha256"}, 128)
    edges = demotion_table(ids["edges"], {"id", "caller_id", "module_id"}, 128)
    pairs = demotion_table(ids["pairs"], {"id", "caller_id", "target_id", "domain_id", "object_id", "generation", "old_edge_id", "new_edge_id"}, 64)
    for c in callers.values():
        demotion_text(c["public_id"], 32)
        for key in ("pid", "start_ticks", "incarnation"):
            demotion_uint(c[key])
        demotion_hex(c["exe_sha256"], 64)
        demotion_fields(c["exe"], {"dev", "ino", "mtime_secs", "mtime_nanos"})
        for value in c["exe"].values():
            demotion_uint(value)
        demotion_uint(c["exe"]["mtime_nanos"], 999999999)
    for obj in list(targets.values()) + list(modules.values()):
        for key in ("dev_major", "dev_minor", "ino"):
            demotion_uint(obj[key])
        demotion_hex(obj["sha256"], 64)
    for t in targets.values():
        demotion_uint(t["offset"])
        demotion_require(type(t["endpoints"]) is list and len(t["endpoints"]) <= 512)
        for endpoint in t["endpoints"]:
            demotion_uint(endpoint)
    for m in modules.values():
        demotion_text(m["public_id"], 32)
    for e in edges.values():
        demotion_id(e["caller_id"])
        demotion_id(e["module_id"])
        demotion_require(e["caller_id"] in callers and e["module_id"] in modules, "identity_mismatch")
    for p in pairs.values():
        for key in ("caller_id", "target_id", "domain_id", "object_id", "old_edge_id", "new_edge_id"):
            demotion_id(p[key])
        demotion_uint(p["generation"])
        demotion_require(p["caller_id"] in callers and p["target_id"] in targets and p["old_edge_id"] in edges and p["new_edge_id"] in edges, "identity_mismatch")
    records = receipt["records"]
    demotion_require(type(records) is list and len(records) <= limits["records"])
    demotion_require(len(pairs) == limits["pairs_high_water"] and len(records) == limits["records_high_water"] and len(records) == terminal["record_count"] == terminal["last_seq"], "history_mismatch")
    demotion_require(len(pairs) == len(callers) == len(targets) == 1 and len(modules) == len(edges) == 2, "unsupported_topology", "nonqualifying")
    pair = next(iter(pairs.values()))
    caller, target = callers[pair["caller_id"]], targets[pair["target_id"]]
    demotion_require(target["endpoints"] == [target["offset"]], "unsupported_topology", "nonqualifying")
    old, new = edges[pair["old_edge_id"]], edges[pair["new_edge_id"]]
    demotion_require(old != new and old["caller_id"] == new["caller_id"] == caller["id"] and old["module_id"] != new["module_id"], "identity_mismatch")
    demotion_require(manifest["caller_id"] == caller["id"] and manifest["target_id"] == target["id"], "identity_mismatch")
    binary_hashes = receipt["run"]["hashes"]["fixture_binaries"]
    demotion_require((caller["exe_sha256"], target["sha256"], modules[old["module_id"]]["sha256"], modules[new["module_id"]]["sha256"]) ==
                     (binary_hashes["workload"], binary_hashes["common"], binary_hashes["provider_A"], binary_hashes["provider_B"]), "identity_mismatch")
    # Match public identities by incarnation and physical content, never paths.
    demotion_require(type(inventory) is dict and inventory.get("schema") == SCHEMAS["inventory"])
    public_callers, public_modules = {}, {}
    for table, dest in ((inventory["callers"], public_callers), (inventory["modules"], public_modules)):
        demotion_require(type(table) is list)
        for item in table:
            demotion_require(type(item) is dict and item["id"] not in dest, "duplicate_identity")
            dest[item["id"]] = item
    pc = public_callers.get(caller["public_id"])
    demotion_require(pc is not None, "identity_mismatch")
    for key in ("pid", "start_time", "incarnation"):
        demotion_uint(pc[key])
    demotion_require((pc["pid"], pc["start_time"], pc["incarnation"]) ==
                     (caller["pid"], caller["start_ticks"], caller["incarnation"]), "identity_mismatch")
    demotion_fields(pc["image"]["exe"], {"dev", "ino", "mtime_secs", "mtime_nanos", "path"})
    for key, value in caller["exe"].items():
        demotion_uint(pc["image"]["exe"][key])
        demotion_require(pc["image"]["exe"][key] == value, "identity_mismatch")
    demotion_require(pc["start_time_unit"] == "clock_ticks_since_boot" and pc["image"]["authority"] == "native_exact", "identity_mismatch")
    for m in modules.values():
        pm = public_modules.get(m["public_id"])
        demotion_require(pm is not None, "identity_mismatch")
        mi = pm["identity"]
        for value in (mi["device"]["major"], mi["device"]["minor"], mi["inode"]):
            demotion_uint(value)
        demotion_require((mi["device"]["major"], mi["device"]["minor"], mi["inode"], mi["sha256"]) ==
                         (m["dev_major"], m["dev_minor"], m["ino"], m["sha256"]), "identity_mismatch")
    public_edges = {}
    for e in inventory["edges"]:
        key = (e["caller"], e["module"])
        demotion_require(key not in public_edges, "duplicate_identity")
        public_edges[key] = e
    selected = {name: public_edges.get((caller["public_id"], modules[e["module_id"]]["public_id"]))
                for name, e in (("A", old), ("B", new))}
    demotion_require(all(e is not None for e in selected.values()), "identity_mismatch")
    demotion_require(len(public_edges) == 2, "unsupported_topology", "nonqualifying")
    for e in selected.values():
        ent = e["entries"]
        demotion_uint(ent["count"])
        demotion_uint(ent["cap"])
        demotion_require(ent["cap"] == U64_MAX)
        demotion_bool(ent["saturated"])
        demotion_require(ent["count"] <= ent["cap"] and saturation_coherent(ent["count"], ent["saturated"], ent["cap"]), "invalid_schema")
    reads, scans, stages, decisions, publications, withholds, record_by_seq = {}, {}, {}, {}, {}, [], {}
    selected_fences, cancelled_fences, read_previous, pending_handles = [], [], {}, set()
    max_count = 0
    uncertainties = []
    def remember(table, key, rec):
        demotion_id(rec[key])
        demotion_require(rec[key] not in table, "duplicate_record_id")
        table[rec[key]] = rec
    common = {"seq", "pair_id", "kind"}
    payloads = {
        "read": {"read_id", "origin", "count", "pre_ns", "post_ns", "health"},
        "scan": {"scan_id", "generation", "domain_id", "caller_id", "target_id", "eligibility_epoch", "attach_revision", "pre_ns", "post_ns", "owners", "disposition"},
        "fence": {"scan_id", "epoch", "read_id", "disposition"},
        "stage": {"allocation_id", "base", "base_read_id", "absolute_read_id", "base_count", "absolute_count", "growth", "pending_handle", "destination", "epoch", "placement_generation"},
        "decision": {"allocation_id", "pending_handle", "disposition", "destination", "reason", "publication_id"},
        "withhold": {"base_count", "absolute_count", "read_id", "scan_id", "epoch", "reason", "allocation_id", "publication_id", "supersedes_seq"},
        "publication": {"publication_id", "at_ns", "old_edge_id", "new_edge_id", "count_A", "count_B", "lifecycle_A", "lifecycle_B", "status", "diagnostics"}}
    for seq, rec in enumerate(records, 1):
        demotion_require(type(rec) is dict and rec.get("kind") in payloads)
        kind = rec["kind"]
        demotion_fields(rec, common | payloads[kind], {"supersedes_allocation_id"} if kind == "stage" else ())
        demotion_uint(rec["seq"], 512, 1)
        demotion_id(rec["pair_id"])
        demotion_require(rec["seq"] == seq and rec["pair_id"] == pair["id"], "history_mismatch")
        record_by_seq[seq] = rec
        for key in payloads[kind]:
            if key.endswith("_id") or key in ("epoch", "pending_handle", "supersedes_seq"):
                if rec[key] is not None:
                    demotion_id(rec[key])
        if kind == "read":
            for key in ("count", "pre_ns", "post_ns"):
                demotion_uint(rec[key])
            demotion_require(rec["origin"] in ("initial_row", "refresh") and rec["health"] in ("healthy", "stale", "backwards", "saturated", "unavailable"))
            demotion_require(rec["pre_ns"] <= rec["post_ns"], "invalid_range")
            remember(reads, "read_id", rec)
            read_previous[rec["read_id"]] = max_count
            if rec["health"] == "healthy":
                demotion_require(rec["count"] >= max_count, "read_history_mismatch")
                max_count = rec["count"]
            else:
                uncertainties.append("read_health_unavailable")
        elif kind == "scan":
            demotion_id(rec["eligibility_epoch"])
            for key in ("generation", "attach_revision", "pre_ns", "post_ns"):
                demotion_uint(rec[key])
            demotion_require(rec["pre_ns"] <= rec["post_ns"], "invalid_range")
            demotion_require(rec["disposition"] in ("accepted", "cancelled") and type(rec["owners"]) is list)
            demotion_require((rec["generation"], rec["domain_id"], rec["caller_id"], rec["target_id"]) ==
                             (pair["generation"], pair["domain_id"], caller["id"], target["id"]), "identity_mismatch")
            for owner in rec["owners"]:
                demotion_id(owner)
                demotion_require(owner in modules, "identity_mismatch")
            demotion_require(len(set(rec["owners"])) == len(rec["owners"]), "duplicate_identity")
            remember(scans, "scan_id", rec)
        elif kind == "fence":
            demotion_require(rec["disposition"] in ("selected", "cancelled", "provisional"))
            demotion_require(rec["scan_id"] in scans and rec["read_id"] in reads, "stale_baseline_identity")
            demotion_require(rec["epoch"] == scans[rec["scan_id"]]["eligibility_epoch"], "stale_baseline_identity")
            if rec["disposition"] == "cancelled":
                cancelled_fences.append(rec)
            if rec["disposition"] == "selected":
                selected_fences.append(rec)
                s, r = scans[rec["scan_id"]], reads[rec["read_id"]]
                demotion_require(not any(c["epoch"] == rec["epoch"] for c in cancelled_fences), "invalid_retirement_fence")
                epoch_scans = [x for x in scans.values() if x["eligibility_epoch"] == rec["epoch"]]
                demotion_require(epoch_scans[0]["scan_id"] == s["scan_id"], "original_scan_mismatch")
                demotion_require(not any(x["seq"] > s["seq"] and
                    (x["disposition"] != "accepted" or x["eligibility_epoch"] != rec["epoch"] or
                     x["attach_revision"] != s["attach_revision"] or x["owners"] != s["owners"])
                    for x in scans.values()), "invalid_retirement_fence")
                demotion_require(s["disposition"] == "accepted" and s["eligibility_epoch"] == rec["epoch"] and s["owners"] == [new["module_id"]] and
                                 r["seq"] > s["seq"] and r["origin"] == "refresh" and r["health"] == "healthy" and r["pre_ns"] > s["post_ns"], "invalid_retirement_fence")
                eligible = [x for x in reads.values() if s["seq"] < x["seq"] <= r["seq"] and x["origin"] == "refresh" and x["health"] == "healthy" and x["pre_ns"] > s["post_ns"] and x["count"] > read_previous[x["read_id"]]]
                demotion_require(not eligible or eligible[0]["read_id"] == r["read_id"], "first_retirement_fence_mismatch")
                demotion_require(r["count"] > read_previous[r["read_id"]], "non_advancing_retirement_fence")
        elif kind == "stage":
            for key in ("base_count", "absolute_count", "growth", "placement_generation"):
                demotion_uint(rec[key])
            demotion_require(rec["base_count"] <= rec["absolute_count"] and rec["growth"] == rec["absolute_count"] - rec["base_count"], "allocation_arithmetic_mismatch")
            demotion_require(rec["absolute_read_id"] in reads and reads[rec["absolute_read_id"]]["count"] == rec["absolute_count"], "stale_baseline_identity")
            demotion_require(rec["placement_generation"] == pair["generation"], "identity_mismatch")
            demotion_require(rec["destination"] in (None, "A", "B") and rec["base"] in ("initial_zero", "read_id"))
            demotion_require((rec["pending_handle"] is None) == (rec["destination"] is not None))
            if rec["pending_handle"] is not None:
                demotion_require(rec["pending_handle"] not in pending_handles, "duplicate_record_id")
                pending_handles.add(rec["pending_handle"])
            if rec["base"] != "initial_zero" and rec["epoch"] is not None:
                demotion_require(any(s["eligibility_epoch"] == rec["epoch"] for s in scans.values()), "stale_baseline_identity")
            if rec["base"] == "initial_zero":
                demotion_require(rec["epoch"] is None)
                demotion_require(rec["base_read_id"] is None and rec["base_count"] == 0 and rec["destination"] == "A" and reads[rec["absolute_read_id"]]["origin"] == "initial_row", "stale_baseline_identity")
            else:
                demotion_require(rec["base_read_id"] in reads and reads[rec["base_read_id"]]["count"] == rec["base_count"] and reads[rec["base_read_id"]]["seq"] < reads[rec["absolute_read_id"]]["seq"], "stale_baseline_identity")
            if "supersedes_allocation_id" in rec:
                demotion_id(rec["supersedes_allocation_id"])
                demotion_require(rec["supersedes_allocation_id"] in stages, "decision_mismatch")
            remember(stages, "allocation_id", rec)
        elif kind == "decision":
            demotion_require(rec["allocation_id"] in stages, "decision_mismatch")
            stage = stages[rec["allocation_id"]]
            demotion_require(stage["pending_handle"] == rec["pending_handle"], "decision_mismatch")
            demotion_require(rec["disposition"] in ("placed", "rejected", "unadmitted", "stale") and rec["destination"] in (None, "A", "B") and rec["reason"] in (None, "shared", "no_edge", "stale", "unadmitted"))
            if rec["disposition"] == "placed":
                demotion_require(rec["destination"] in ("A", "B") and rec["reason"] is None and stage["destination"] in (None, rec["destination"]) and rec["publication_id"] is not None, "decision_mismatch")
            else:
                demotion_require(rec["destination"] is None and rec["reason"] is not None, "decision_mismatch")
            # Validate the discriminator tuple before any retry/supersession
            # can remove an unresolved attempt from qualification accounting.
            reasons = {"placed": {None}, "rejected": {"shared", "no_edge"},
                       "unadmitted": {"unadmitted"}, "stale": {"stale"}}
            demotion_require(rec["reason"] in reasons[rec["disposition"]] and
                             (rec["disposition"] not in ("placed", "rejected") or rec["publication_id"] is not None),
                             "decision_mismatch")
            remember(decisions, "allocation_id", rec)
        elif kind == "withhold":
            demotion_uint(rec["base_count"])
            demotion_uint(rec["absolute_count"])
            demotion_require(rec["base_count"] < rec["absolute_count"], "invalid_range")
            demotion_require(rec["read_id"] in reads and reads[rec["read_id"]]["count"] == rec["absolute_count"], "stale_baseline_identity")
            demotion_require(rec["reason"] in ("retirement_prefix", "shared"))
            if rec["reason"] == "retirement_prefix":
                demotion_require(rec["scan_id"] in scans and selected_fences and rec["read_id"] == selected_fences[0]["read_id"] and rec["scan_id"] == selected_fences[0]["scan_id"] and rec["epoch"] == selected_fences[0]["epoch"] and rec["allocation_id"] is None, "stale_baseline_identity")
            else:
                # Shared rejection is justified by its actual pending
                # decision; scan/retirement authority is inapplicable here.
                demotion_require(rec["scan_id"] is None and rec["epoch"] is None)
                demotion_require(rec["allocation_id"] in decisions, "decision_mismatch")
                d, a = decisions[rec["allocation_id"]], stages[rec["allocation_id"]]
                demotion_require(rec["read_id"] == a["absolute_read_id"], "stale_baseline_identity")
                demotion_require(d["disposition"] == "rejected" and d["reason"] == "shared" and
                                 d["publication_id"] == rec["publication_id"] and
                                 (a["base_count"], a["absolute_count"]) == (rec["base_count"], rec["absolute_count"]), "decision_mismatch")
            if rec["supersedes_seq"] is not None:
                earlier = record_by_seq.get(rec["supersedes_seq"])
                demotion_require(earlier is not None and earlier["kind"] == "withhold" and earlier["seq"] < rec["seq"] and earlier["reason"] == rec["reason"] and rec["base_count"] <= earlier["base_count"] and earlier["absolute_count"] <= rec["absolute_count"], "decision_mismatch")
            withholds.append(rec)
        elif kind == "publication":
            for key in ("at_ns", "count_A", "count_B"):
                demotion_uint(rec[key])
            demotion_require(rec["old_edge_id"] == old["id"] and rec["new_edge_id"] == new["id"], "identity_mismatch")
            demotion_require(rec["lifecycle_A"] in ("mapped", "ended") and rec["lifecycle_B"] == "mapped" and rec["status"] in ("COMPLETE", "PARTIAL"))
            demotion_require(type(rec["diagnostics"]) is list and len(rec["diagnostics"]) <= 512)
            for diagnostic in rec["diagnostics"]:
                demotion_fields(diagnostic, {"gap_index", "kind", "record_seq"})
                demotion_uint(diagnostic["gap_index"], 511)
                demotion_id(diagnostic["record_seq"])
                demotion_require(diagnostic["kind"] in ("retirement_prefix", "shared", "demoted_placed"))
            remember(publications, "publication_id", rec)
    demotion_require(len(selected_fences) <= 1, "unsupported_topology", "nonqualifying")
    if not terminal["history_complete"] or not terminal["sealed"] or terminal["incomplete_reason"] is not None:
        uncertainties.append("incomplete_receipt")
    if not selected_fences or terminal["final_read_id"] not in reads or terminal["publication_id"] not in publications:
        raise DemotionFault("incomplete_receipt", "nonqualifying")
    fence = selected_fences[0]
    baseline, final_read = reads[fence["read_id"]], reads[terminal["final_read_id"]]
    demotion_require(final_read["origin"] == "refresh" and final_read["seq"] > baseline["seq"] and final_read["count"] >= baseline["count"], "read_history_mismatch")
    initial = [a for a in stages.values() if a["base"] == "initial_zero"]
    demotion_require(len(initial) == 1, "history_mismatch")
    initial_read = reads[initial[0]["absolute_read_id"]]
    demotion_require(initial_read["seq"] < scans[fence["scan_id"]]["seq"], "history_mismatch")
    if set(stages) != set(decisions):
        uncertainties.append("unresolved_allocation")
    # An unpublished pending attempt can be replaced by a later containing
    # attempt with the same base/authority. A published rejection is final:
    # its ordinals stay withheld and cannot be reassigned by a later retry.
    superseded = set()
    for a in stages.values():
        previous_id = a.get("supersedes_allocation_id")
        if previous_id is None:
            continue
        previous, prior_decision = stages[previous_id], decisions.get(previous_id)
        demotion_require(previous_id not in superseded and previous["seq"] < a["seq"] and
                         all(previous[k] == a[k] for k in ("base", "base_read_id", "base_count", "epoch", "placement_generation")) and
                         previous["absolute_count"] <= a["absolute_count"], "decision_mismatch")
        if prior_decision is None or prior_decision["publication_id"] is None:
            demotion_require(prior_decision is None or prior_decision["disposition"] in ("stale", "unadmitted"), "decision_mismatch")
            superseded.add(previous_id)
        elif prior_decision["disposition"] == "unadmitted":
            # PendingCountOutcome::Unadmitted publishes no count and keeps
            # the pair pending. Only a later advance re-stages that same base.
            demotion_require(prior_decision["reason"] == "unadmitted" and
                             prior_decision["publication_id"] in publications and
                             publications[prior_decision["publication_id"]]["seq"] < a["seq"] and
                             previous["absolute_count"] < a["absolute_count"], "decision_mismatch")
            superseded.add(previous_id)
        else:
            demotion_require(prior_decision["disposition"] == "placed", "conflicting_allocation")
    for d in decisions.values():
        if d["publication_id"] is None:
            if d["allocation_id"] not in superseded:
                uncertainties.append("unresolved_allocation")
            continue
        if d["disposition"] not in ("placed", "rejected") and d["allocation_id"] not in superseded:
            uncertainties.append("unresolved_allocation")
        demotion_require(d["publication_id"] in publications and d["seq"] < publications[d["publication_id"]]["seq"], "decision_mismatch")
        a, p = stages[d["allocation_id"]], publications[d["publication_id"]]
        demotion_require(p["at_ns"] >= reads[a["absolute_read_id"]]["post_ns"], "decision_mismatch")
        if d["destination"] == "B":
            demotion_require(not any(c["epoch"] == fence["epoch"] and c["seq"] < p["seq"] for c in cancelled_fences), "invalid_retirement_fence")
            original_scan = scans[fence["scan_id"]]
            demotion_require(not any(s["seq"] > original_scan["seq"] and s["seq"] < p["seq"] and
                (s["disposition"] != "accepted" or s["eligibility_epoch"] != fence["epoch"] or
                 s["attach_revision"] != original_scan["attach_revision"] or s["owners"] != original_scan["owners"]) for s in scans.values()), "invalid_retirement_fence")
            demotion_require(a["epoch"] == fence["epoch"] and a["base_read_id"] is not None and reads[a["base_read_id"]]["seq"] >= baseline["seq"] and a["base_count"] >= baseline["count"], "stale_baseline_identity")
            if a["base_count"] == baseline["count"]:
                demotion_require(a["base_read_id"] == baseline["read_id"], "stale_baseline_identity")
        if d["destination"] == "A":
            demotion_require(a["seq"] < fence["seq"], "unsupported_topology", "nonqualifying")
    original_scan = scans[fence["scan_id"]]
    if any(s["seq"] > original_scan["seq"] and
           (s["disposition"] != "accepted" or s["eligibility_epoch"] != fence["epoch"] or
            s["attach_revision"] != original_scan["attach_revision"] or s["owners"] != original_scan["owners"])
           for s in scans.values()) or any(c["epoch"] == fence["epoch"] for c in cancelled_fences):
        uncertainties.append("unsupported_topology")
    for w in withholds:
        demotion_require(w["publication_id"] in publications and w["seq"] < publications[w["publication_id"]]["seq"], "decision_mismatch")
        demotion_require(reads[w["read_id"]]["post_ns"] <= publications[w["publication_id"]]["at_ns"], "decision_mismatch")
        for earlier in withholds:
            if earlier["seq"] >= w["seq"]:
                break
            if max(earlier["base_count"], w["base_count"]) < min(earlier["absolute_count"], w["absolute_count"]):
                demotion_require(earlier["reason"] == w["reason"] and
                                 (earlier["publication_id"] == w["publication_id"] or w["supersedes_seq"] == earlier["seq"]), "conflicting_allocation")
    previous_publication_time = manifest["start_ns"]
    for pub in publications.values():
        demotion_require(previous_publication_time <= pub["at_ns"] <= manifest["stop_ns"], "publication_history_mismatch")
        previous_publication_time = pub["at_ns"]
        demotion_require(bool(pub["diagnostics"]) == (pub["status"] == "PARTIAL"), "diagnostic_mismatch")
        for diagnostic in pub["diagnostics"]:
            evidence = record_by_seq.get(diagnostic["record_seq"])
            demotion_require(evidence is not None and evidence["seq"] < pub["seq"], "diagnostic_mismatch")
    # Reconstruct the watermark that existed before F, never a later maximum.
    pre_ranges = [(a["base_count"], a["absolute_count"]) for a in stages.values()
                  if a["allocation_id"] in decisions and decisions[a["allocation_id"]]["disposition"] == "placed" and
                  decisions[a["allocation_id"]]["publication_id"] in publications and publications[decisions[a["allocation_id"]]["publication_id"]]["seq"] < baseline["seq"]]
    pre_ranges += [(w["base_count"], w["absolute_count"]) for w in withholds if publications[w["publication_id"]]["seq"] < baseline["seq"]]
    demotion_require(baseline["count"] > max((hi for _lo, hi in pre_ranges), default=0), "non_advancing_retirement_fence")
    allocations = {"A": [], "B": []}
    committed = []
    for pub in publications.values():
        for d in decisions.values():
            if d["publication_id"] != pub["publication_id"] or d["disposition"] != "placed":
                continue
            a = stages[d["allocation_id"]]
            lo, hi = a["base_count"], a["absolute_count"]
            for previous, prev_d in committed:
                if max(lo, previous["base_count"]) < min(hi, previous["absolute_count"]):
                    demotion_require(prev_d["destination"] == d["destination"] and
                                     (prev_d["publication_id"] == d["publication_id"] or a.get("supersedes_allocation_id") == previous["allocation_id"]), "conflicting_allocation")
            committed.append((a, d))
            allocations[d["destination"]].append((lo, hi))
        totals = {name: demotion_union(ranges)[1] for name, ranges in allocations.items()}
        if set(stages) == set(decisions):
            demotion_require((pub["count_A"], pub["count_B"]) == (totals["A"], totals["B"]), "publication_allocation_mismatch")
    ranges = {name: demotion_union(values)[0] for name, values in allocations.items()}
    ranges["withheld"], withheld_total = demotion_union([(w["base_count"], w["absolute_count"]) for w in withholds])
    totals = {"A": demotion_union(allocations["A"])[1], "B": demotion_union(allocations["B"])[1], "withheld": withheld_total}
    terminal_pub = publications[terminal["publication_id"]]
    demotion_require(terminal_pub is list(publications.values())[-1] and terminal_pub["seq"] > final_read["seq"], "history_mismatch")
    # Public arithmetic contradictions take precedence over diagnostics/timing.
    demotion_require((selected["A"]["entries"]["count"], selected["B"]["entries"]["count"]) ==
                     (terminal_pub["count_A"], terminal_pub["count_B"]), "public_allocation_mismatch")
    for name, edge in selected.items():
        demotion_require(edge["mapping"]["state"] == terminal_pub["lifecycle_" + name], "public_allocation_mismatch")
    # Every successful rejection is a terminal disposition too. A placement
    # cannot hide it by covering the same ordinals in another stage.
    rejected = [(stages[d["allocation_id"]], d) for d in decisions.values()
                if d["disposition"] == "rejected" and d["publication_id"] is not None]
    for a, d in rejected:
        lo, hi = a["base_count"], a["absolute_count"]
        for name in ("A", "B"):
            values = ranges[name]
            demotion_require(not any(max(lo, x) < min(hi, y) for x, y in values), "conflicting_allocation")
        for w in withholds:
            if max(lo, w["base_count"]) < min(hi, w["absolute_count"]):
                demotion_require(w["reason"] == d["reason"], "conflicting_allocation")
        matching = [w for w in withholds if w["allocation_id"] == a["allocation_id"] and
                    w["publication_id"] == d["publication_id"] and w["reason"] == d["reason"]]
        disclosed = demotion_union([(w["base_count"], w["absolute_count"]) for w in matching])[0]
        if disclosed != demotion_union([(lo, hi)])[0]:
            uncertainties.append("unresolved_rejected_range")
        for previous, prev_d in rejected:
            if previous["seq"] >= a["seq"]:
                break
            if max(lo, previous["base_count"]) < min(hi, previous["absolute_count"]):
                supersedes = any(w["supersedes_seq"] is not None and
                    record_by_seq[w["supersedes_seq"]]["allocation_id"] == previous["allocation_id"] for w in matching)
                demotion_require(prev_d["reason"] == d["reason"] and
                    (prev_d["publication_id"] == d["publication_id"] or supersedes), "conflicting_allocation")
    ranges["withheld"], totals["withheld"] = demotion_union(
        [(w["base_count"], w["absolute_count"]) for w in withholds] +
        [(a["base_count"], a["absolute_count"]) for a, _d in rejected])
    accepted_reads = [r for r in reads.values() if r["health"] == "healthy"]
    if final_read["health"] != "healthy" or not accepted_reads or accepted_reads[-1]["read_id"] != final_read["read_id"] or terminal_pub["seq"] != len(records):
        uncertainties.append("incomplete_terminal_observation")
    partition = sorted((lo, hi, name) for name, values in ranges.items() for lo, hi in values)
    end = 0
    for lo, hi, _name in partition:
        demotion_require(lo >= end, "conflicting_allocation")
        if lo != end:
            uncertainties.append("incomplete_partition")
        end = hi
    demotion_require(end <= final_read["count"], "allocation_arithmetic_mismatch")
    if end != final_read["count"]:
        uncertainties.append("incomplete_partition")
    if len(ranges["B"]) != 1 or ranges["B"][0] != (baseline["count"], final_read["count"]):
        uncertainties.append("unresolved_allocation")
    # Ledger control records are independent identity/readiness authority.
    demotion_require(type(ledger) is list and 2 <= len(ledger) <= 256)
    head, tail = ledger[0], ledger[-1]
    demotion_fields(head, {"kind", "nonce", "caller", "target", "domain_id", "clock", "ready_ns"}, {"time_namespace"})
    demotion_fields(tail, {"kind", "completed_ns", "calls", "complete"})
    demotion_require(head["kind"] == "identity" and tail["kind"] == "complete")
    ledger_caller = {key: value for key, value in caller.items() if key != "public_id"}
    demotion_fields(head["caller"], ledger_caller.keys())
    demotion_id(head["caller"]["id"])
    for key in ("pid", "start_ticks", "incarnation"):
        demotion_uint(head["caller"][key])
    demotion_hex(head["caller"]["exe_sha256"], 64)
    demotion_fields(head["caller"]["exe"], {"dev", "ino", "mtime_secs", "mtime_nanos"})
    for value in head["caller"]["exe"].values():
        demotion_uint(value)
    demotion_fields(head["target"], target.keys())
    demotion_id(head["target"]["id"])
    for key in ("dev_major", "dev_minor", "ino", "offset"):
        demotion_uint(head["target"][key])
    demotion_hex(head["target"]["sha256"], 64)
    demotion_require(type(head["target"]["endpoints"]) is list and len(head["target"]["endpoints"]) <= 512)
    for endpoint in head["target"]["endpoints"]:
        demotion_uint(endpoint)
    demotion_id(head["domain_id"])
    demotion_require(head["nonce"] == receipt["run"]["nonce"] and head["caller"] == ledger_caller and head["target"] == target and head["domain_id"] == pair["domain_id"], "identity_mismatch")
    for obj, key in ((head, "ready_ns"), (tail, "completed_ns"), (tail, "calls")):
        demotion_uint(obj[key])
    demotion_bool(tail["complete"])
    demotion_require(head["ready_ns"] == manifest["ready_ns"] and tail["completed_ns"] == manifest["completed_ns"], "artifact_binding_mismatch")
    calls = ledger[1:-1]
    demotion_require(len(calls) <= 64 and tail["calls"] == len(calls), "ledger_limit_exceeded")
    for sequence, call in enumerate(calls, 1):
        demotion_fields(call, {"kind", "sequence", "caller_identity", "target_identity", "function", "alias", "before_call_ns", "after_return_ns", "entered", "completed", "return_status"})
        for key in ("sequence", "caller_identity", "target_identity", "before_call_ns", "alias"):
            demotion_uint(call[key], 64 if key == "alias" else U64_MAX)
        demotion_text(call["function"], 64)
        demotion_require(call["kind"] == "call" and call["sequence"] == sequence and call["caller_identity"] == caller["id"] and call["target_identity"] == target["id"], "identity_mismatch")
        demotion_bool(call["entered"])
        demotion_bool(call["completed"])
        if call["completed"]:
            demotion_uint(call["after_return_ns"])
            demotion_uint(call["return_status"])
            demotion_require(call["entered"] and call["before_call_ns"] <= call["after_return_ns"], "invalid_range")
        else:
            demotion_require(call["after_return_ns"] is None and call["return_status"] is None)
            uncertainties.append("incomplete_ledger")
        if not call["entered"] or call["before_call_ns"] == 0:
            uncertainties.append("incomplete_ledger")
    if not tail["complete"] or manifest["ready_ns"] == 0 or not calls or manifest["ready_ns"] >= min(c["before_call_ns"] for c in calls):
        uncertainties.append("unproven_readiness")
    if any(c["completed"] and c["after_return_ns"] >= manifest["completed_ns"] for c in calls) or manifest["completed_ns"] >= final_read["pre_ns"]:
        uncertainties.append("incomplete_ledger")
    clocks = manifest["clock"]
    namespaces = [clocks.get("time_namespace"), clocks.get("observer_time_namespace"), head.get("time_namespace")]
    for namespace in namespaces:
        if namespace is None:
            continue
        demotion_text(namespace, 27)
        match = re.fullmatch(r"time:\[([1-9][0-9]{0,19})\]", namespace)
        demotion_require(match is not None)
        demotion_uint(int(match[1]), minimum=1)
    available_namespaces = [namespace for namespace in namespaces if namespace is not None]
    demotion_require(len(set(available_namespaces)) <= 1, "clock_namespace_mismatch")
    if len(available_namespaces) != 3 or clocks["basis"] != "CLOCK_MONOTONIC" or head["clock"] != "CLOCK_MONOTONIC" or inventory["clock"] != {"basis": "CLOCK_MONOTONIC", "unit": "ns"}:
        uncertainties.append("unavailable_clock")
    if any(state != "healthy" for state in terminal["health"].values()) or manifest["observer_exit"] != 0 or manifest["workload_exit"] != 0:
        uncertainties.append("unhealthy_capture")
    if any(e["entries"]["saturated"] or e["entries"]["coverage"].get("lossy") is not False or e["entries"]["coverage"].get("state") != "counted" for e in selected.values()) or any(r["count"] == U64_MAX for r in reads.values()):
        uncertainties.append("unhealthy_capture")
    uncertainties.extend(demotion_public_health(inventory))
    # The exported interval comes from Presentation::capture. Manifest start
    # and stop may bracket process execution more widely; the public interval
    # must still enclose the actual reads, scans, commits and completed calls.
    observation = inventory.get("observation", {})
    public_start, public_stop = observation.get("started_ns"), observation.get("ended_ns")
    for value in (public_start, public_stop):
        if value is not None:
            demotion_uint(value)
    if public_start in (None, 0) or public_stop in (None, 0, U64_MAX):
        uncertainties.append("unavailable_public_observation")
    else:
        demotion_require(public_start <= public_stop, "public_observation_mismatch")
        if "unavailable_clock" not in uncertainties:
            lower = [r["pre_ns"] for r in reads.values()] + [s["pre_ns"] for s in scans.values()]
            upper = [r["post_ns"] for r in reads.values()] + [s["post_ns"] for s in scans.values()]
            lower += [p["at_ns"] for p in publications.values()] + [manifest["ready_ns"]]
            upper += [p["at_ns"] for p in publications.values()] + [manifest["completed_ns"]]
            lower += [c["before_call_ns"] for c in calls]
            upper += [c["after_return_ns"] for c in calls if c["completed"]]
            demotion_require(manifest["start_ns"] <= public_start <= public_stop <= manifest["stop_ns"] and
                             all(public_start <= value <= public_stop for value in lower + upper if value not in (0, U64_MAX)),
                             "public_observation_mismatch")
    for name, r in (("A", initial_read), ("B", baseline)):
        demotion_require(selected[name]["entries"]["coverage"].get("since_ns") == r["pre_ns"], "public_baseline_mismatch")
    # Only these exact source-bound disclosures can explain public PARTIAL.
    gaps = inventory["gaps"]
    demotion_require(type(gaps) is list)
    demotion_uint(inventory["gaps_suppressed"])
    for pub in publications.values():
        seen_gaps, seen_diagnostics, explained_withholds, explained_placements = {}, set(), set(), set()
        for diagnostic in pub["diagnostics"]:
            index, kind, recseq = diagnostic["gap_index"], diagnostic["kind"], diagnostic["record_seq"]
            demotion_require(index < len(gaps) and (index, kind, recseq) not in seen_diagnostics and recseq in record_by_seq, "diagnostic_mismatch")
            seen_diagnostics.add((index, kind, recseq))
            seen_gaps.setdefault(index, set()).add(recseq)
            gap, record = gaps[index], record_by_seq[recseq]
            demotion_require(type(gap) is dict and gap.get("pid") in (None, caller["pid"]) and gap.get("budget") is None and type(gap.get("repeats")) is int and 1 <= gap["repeats"] <= 512, "diagnostic_mismatch")
            if kind == "demoted_placed":
                demotion_require(record["kind"] == "stage" and record["allocation_id"] in decisions, "diagnostic_mismatch")
                d = decisions[record["allocation_id"]]
                demotion_require(d["disposition"] == "placed" and d["destination"] == "B" and
                                 d["seq"] < pub["seq"] and publications[d["publication_id"]]["seq"] <= pub["seq"] and
                                 fence["seq"] < record["seq"], "diagnostic_mismatch")
                expected = (caller["public_id"], modules[new["module_id"]]["public_id"], "demoted count placed", DEMOTION_PLACED_REASON)
                explained_placements.add(record["allocation_id"])
            else:
                demotion_require(record["kind"] == "withhold" and record["reason"] == kind and
                                 record["publication_id"] in publications and
                                 publications[record["publication_id"]]["seq"] <= pub["seq"], "diagnostic_mismatch")
                lo, hi = record["base_count"], record["absolute_count"]
                if kind == "retirement_prefix":
                    reason = f"the current physical owner is not proven for absolute count range ({lo}, {hi}] ({hi - lo} unattributed calls); historical counts remain and no witness or module-level use is recorded"
                    # The gap may end with the cause ("; they were read when ...").
                    told = gap.get("reason")
                    if type(told) is str and told.startswith(reason + "; "):
                        reason = told
                    expected = (caller["public_id"], None, "rejected demoted count", reason)
                else:
                    # One gap for the caller, which starts with the number.
                    reason = gap.get("reason")
                    demotion_require(type(reason) is str and reason.startswith(f"{hi - lo} unattributed calls: "), "diagnostic_mismatch")
                    expected = (caller["public_id"], None, "rejected demoted count", reason)
                explained_withholds.add((record["seq"], gap.get("module")))
            demotion_require((gap.get("caller"), gap.get("module"), gap.get("subject"), gap.get("reason")) == expected, "diagnostic_mismatch")
        for w in withholds:
            if publications[w["publication_id"]]["seq"] > pub["seq"]:
                continue
            if (w["seq"], None) not in explained_withholds:
                uncertainties.append("missing_public_disclosure")
        placed_here = {d["allocation_id"] for d in decisions.values() if d["destination"] == "B" and d["publication_id"] == pub["publication_id"]}
        if placed_here and not placed_here.intersection(explained_placements):
            uncertainties.append("missing_public_disclosure")
        demotion_require(all(len(refs) <= gaps[index]["repeats"] for index, refs in seen_gaps.items()), "diagnostic_mismatch")
    if any(len(refs) != gaps[index]["repeats"] for index, refs in seen_gaps.items()):
        uncertainties.append("missing_public_disclosure")
    if len(seen_gaps) != len(gaps) or inventory["gaps_suppressed"] != 0:
        uncertainties.append("unrelated_public_diagnostic")
    if bool(gaps) != (terminal_pub["status"] == "PARTIAL"):
        uncertainties.append("unrelated_public_diagnostic")
    # Prefix equality is decidable only with complete independent clock/entry evidence.
    prefix_uncertainties = {"unproven_readiness", "incomplete_ledger", "unavailable_clock"}
    if not prefix_uncertainties.intersection(uncertainties):
        required = {r["read_id"] for r in accepted_reads}
        required.update((initial_read["read_id"], baseline["read_id"], final_read["read_id"]))
        required.update(a["base_read_id"] for a in stages.values() if a["base_read_id"] is not None)
        required.update(a["absolute_read_id"] for a in stages.values())
        required.update(w["read_id"] for w in withholds)
        for r in sorted((reads[ident] for ident in required), key=lambda r: r["seq"]):
            if r["pre_ns"] == 0 or r["post_ns"] == U64_MAX:
                uncertainties.append("unavailable_clock")
                continue
            ambiguous = any(c["after_return_ns"] >= r["pre_ns"] and c["before_call_ns"] <= r["post_ns"] for c in calls)
            if ambiguous:
                uncertainties.append("ambiguous_baseline_interval")
                continue
            prefix = sum(c["after_return_ns"] < r["pre_ns"] for c in calls)
            demotion_require(prefix == r["count"], "independent_prefix_mismatch", observed_baseline=r["count"], independent_prefix=prefix)
        if "ambiguous_baseline_interval" not in uncertainties:
            growth = sum(c["before_call_ns"] > baseline["post_ns"] and c["after_return_ns"] < final_read["pre_ns"] for c in calls)
            demotion_require(growth == final_read["count"] - baseline["count"], "independent_growth_mismatch")
            if "unresolved_allocation" not in uncertainties:
                demotion_require(growth == totals["B"], "independent_growth_mismatch")
    if uncertainties:
        return demotion_result("nonqualifying", uncertainties[0], **totals)
    return demotion_result("pass", "qualified", **totals)


def demotion_self_test():
    """Literal producer histories and independently authored completed calls.

    A restored historical B entry must fail even below the workload total.
    Missing prefix verification, count enumeration, and a held-max fence each
    break a different whole-directory control below. No receipt uses the ledger
    to calculate a count, bracket, decision or allocation.
    """
    failures = []
    fixture_hashes = {"workload": "4dec82fd065310341f89b3db580be1f834c358f79bd0a3dd2415452336da0a2c",
                      "provider_A": "a0319a311e558d5f2f69e31bf129f43f767759029c1a62a111290f40756c890e",
                      "provider_B": "90c9cebe9b79c07c6d0be78aa1fa8d286df749c6a229a8d0ece4d934ea6550cb",
                      "common": "1da368043ab9a602df84187b9820f09e0494eeea281da6aee7932602b7d89568"}
    caller = {"id": 1, "public_id": "c0", "pid": 1234, "start_ticks": 55,
              "incarnation": 0, "exe_sha256": fixture_hashes["workload"],
              "exe": {"dev": 35, "ino": 51, "mtime_secs": 1000, "mtime_nanos": 0}}
    target = {"id": 1, "dev_major": 0, "dev_minor": 35, "ino": 99,
              "sha256": fixture_hashes["common"], "offset": 4096, "endpoints": [4096]}
    modules = [{"id": 1, "public_id": "mA", "dev_major": 0, "dev_minor": 35,
                "ino": 101, "sha256": fixture_hashes["provider_A"]},
               {"id": 2, "public_id": "mB", "dev_major": 0, "dev_minor": 35,
                "ino": 102, "sha256": fixture_hashes["provider_B"]}]
    identity = {"callers": [caller], "targets": [target], "modules": modules,
                "edges": [{"id": 1, "caller_id": 1, "module_id": 1},
                          {"id": 2, "caller_id": 1, "module_id": 2}],
                "pairs": [{"id": 1, "caller_id": 1, "target_id": 1, "domain_id": 1,
                           "object_id": 1, "generation": 1, "old_edge_id": 1, "new_edge_id": 2}]}
    records = [
        {"seq": 1, "pair_id": 1, "kind": "read", "read_id": 1, "origin": "initial_row",
         "count": 1, "pre_ns": 82, "post_ns": 86, "health": "healthy"},
        {"seq": 2, "pair_id": 1, "kind": "stage", "allocation_id": 1, "base": "initial_zero",
         "base_read_id": None, "absolute_read_id": 1, "base_count": 0, "absolute_count": 1,
         "growth": 1, "pending_handle": None, "destination": "A", "epoch": None,
         "placement_generation": 1},
        {"seq": 3, "pair_id": 1, "kind": "decision", "allocation_id": 1, "pending_handle": None,
         "disposition": "placed", "destination": "A", "reason": None, "publication_id": 1},
        {"seq": 4, "pair_id": 1, "kind": "publication", "publication_id": 1, "at_ns": 87,
         "old_edge_id": 1, "new_edge_id": 2, "count_A": 1, "count_B": 0,
         "lifecycle_A": "mapped", "lifecycle_B": "mapped", "status": "COMPLETE", "diagnostics": []},
        {"seq": 5, "pair_id": 1, "kind": "scan", "scan_id": 1, "generation": 1,
         "domain_id": 1, "caller_id": 1, "target_id": 1, "eligibility_epoch": 1,
         "attach_revision": 1, "pre_ns": 92, "post_ns": 96, "owners": [2], "disposition": "accepted"},
        {"seq": 6, "pair_id": 1, "kind": "read", "read_id": 2, "origin": "refresh",
         "count": 2, "pre_ns": 100, "post_ns": 106, "health": "healthy"},
        {"seq": 7, "pair_id": 1, "kind": "fence", "scan_id": 1, "epoch": 1,
         "read_id": 2, "disposition": "selected"},
        {"seq": 8, "pair_id": 1, "kind": "withhold", "base_count": 1, "absolute_count": 2,
         "read_id": 2, "scan_id": 1, "epoch": 1, "reason": "retirement_prefix",
         "allocation_id": None, "publication_id": 2, "supersedes_seq": None},
        {"seq": 9, "pair_id": 1, "kind": "read", "read_id": 3, "origin": "refresh",
         "count": 4, "pre_ns": 160, "post_ns": 166, "health": "healthy"},
        {"seq": 10, "pair_id": 1, "kind": "stage", "allocation_id": 2, "base": "read_id",
         "base_read_id": 2, "absolute_read_id": 3, "base_count": 2, "absolute_count": 4,
         "growth": 2, "pending_handle": 1, "destination": None, "epoch": 1,
         "placement_generation": 1},
        {"seq": 11, "pair_id": 1, "kind": "decision", "allocation_id": 2, "pending_handle": 1,
         "disposition": "placed", "destination": "B", "reason": None, "publication_id": 2},
        {"seq": 12, "pair_id": 1, "kind": "publication", "publication_id": 2, "at_ns": 170,
         "old_edge_id": 1, "new_edge_id": 2, "count_A": 1, "count_B": 2,
         "lifecycle_A": "ended", "lifecycle_B": "mapped", "status": "PARTIAL",
         "diagnostics": [{"gap_index": 0, "kind": "retirement_prefix", "record_seq": 8},
                         {"gap_index": 1, "kind": "demoted_placed", "record_seq": 10}]},
    ]
    receipt = {"schema": "p11scope/demotion-qualification/v1", "run": {},
               "limits": {"pairs": 64, "records": 512, "allocated_bytes": 262144,
                          "serialized_bytes": 1048576, "pairs_high_water": 1,
                          "records_high_water": 12, "allocated_high_water": 16384},
               "identities": identity, "records": records,
               "terminal": {"sealed": True, "incomplete_reason": None, "record_count": 12,
                            "last_seq": 12, "publication_id": 2, "final_read_id": 3,
                            "observer_exit": 0, "workload_exit": 0,
                            "history_complete": True, "health": {"native": "healthy", "read": "healthy",
                            "lifecycle": "healthy", "clock": "healthy", "recorder": "healthy"}}}
    inventory = {"schema": SCHEMAS["inventory"], "clock": {"basis": "CLOCK_MONOTONIC", "unit": "ns"},
                 "observation": {"started_ns": 60, "ended_ns": 180, "usage_feed": True},
                 "callers": [{"id": "c0", "pid": 1234, "start_time": 55,
                              "start_time_unit": "clock_ticks_since_boot", "incarnation": 0,
                              "image": {"authority": "native_exact", "task_cookie": None, "exec_id": None,
                                        "exe": dict(caller["exe"], path="/private/workload"), "exec_observed": True},
                              "lifecycle": "mapped", "retired": False}],
                 "modules": [{"id": "mA", "identity": {"device": {"major": 0, "minor": 35},
                              "inode": 101, "sha256": fixture_hashes["provider_A"]}},
                             {"id": "mB", "identity": {"device": {"major": 0, "minor": 35},
                              "inode": 102, "sha256": fixture_hashes["provider_B"]}}],
                 "edges": [], "gaps": [], "gaps_suppressed": 0}
    for mid, count, pre, mapping in (("mA", 1, 82, "ended"), ("mB", 2, 100, "mapped")):
        edge = Synth.edge("c0", mid, mapping == "mapped", pre, 180)
        edge["entries"].update(count=count, observation="observed")
        edge["entries"]["coverage"].update(state="counted", since_ns=pre, until_ns=None, lossy=False, reason=None)
        inventory["edges"].append(edge)
    placed_reason = ("a demoted count placed post-demotion growth on this edge: the edge's count covers "
                     "a workload segment starting at the base read, never the whole workload, so "
                     "per-segment exactness is unverifiable and only the ledger window's upper bound applies")
    inventory["gaps"] = [
        {"caller": "c0", "module": None, "pid": None, "subject": "rejected demoted count",
         "reason": "the current physical owner is not proven for absolute count range (1, 2] (1 unattributed calls); historical counts remain and no witness or module-level use is recorded",
         "budget": None, "repeats": 1},
        {"caller": "c0", "module": "mB", "pid": None, "subject": "demoted count placed",
         "reason": placed_reason, "budget": None, "repeats": 1}]
    ledger = [
        {"kind": "identity", "nonce": "01" * 16, "caller": {key: value for key, value in caller.items() if key != "public_id"}, "target": target,
         "domain_id": 1, "clock": "CLOCK_MONOTONIC", "time_namespace": "time:[1]", "ready_ns": 70},
        {"kind": "call", "sequence": 1, "caller_identity": 1, "target_identity": 1,
         "function": "C_GetInfo", "alias": 0, "before_call_ns": 79, "after_return_ns": 81,
         "entered": True, "completed": True, "return_status": 0},
        {"kind": "call", "sequence": 2, "caller_identity": 1, "target_identity": 1,
         "function": "C_GetInfo", "alias": 0, "before_call_ns": 89, "after_return_ns": 91,
         "entered": True, "completed": True, "return_status": 0},
        {"kind": "call", "sequence": 3, "caller_identity": 1, "target_identity": 1,
         "function": "C_GetInfo", "alias": 1, "before_call_ns": 109, "after_return_ns": 111,
         "entered": True, "completed": True, "return_status": 5},
        {"kind": "call", "sequence": 4, "caller_identity": 1, "target_identity": 1,
         "function": "C_GetInfo", "alias": 0, "before_call_ns": 149, "after_return_ns": 151,
         "entered": True, "completed": True, "return_status": 0},
        {"kind": "complete", "completed_ns": 152, "calls": 4, "complete": True}]
    manifest = {"schema": "p11scope/demotion-run/v1", "nonce": "01" * 16,
                "source_commit": "6175d196084d01e1534b2ca63c8c64796c2356e9",
                "source_tree": "3d409c492864c68601656a7e8af1bc9e8cdab16c", "artifacts": {},
                "clock": {"basis": "CLOCK_MONOTONIC", "time_namespace": "time:[1]",
                          "observer_time_namespace": "time:[1]"}, "caller_id": 1, "target_id": 1,
                "observer": {"pid": 4321, "start_ticks": 66}, "command": ["owned-test", "--exact"],
                "selector": "checker-fixture", "start_ns": 60, "stop_ns": 180, "ready_ns": 70,
                "completed_ns": 152, "observer_exit": 0, "workload_exit": 0,
                "kernel": {"release": "checker-fixture", "capability_evidence": "unprivileged checker only"}}

    def public_health(r, i, l, m):
        i["observation"].update(lane="native", settlement="unsettled", retirement="closed",
            lifecycle={"records": 1, "ring_loss": 0, "malformed": 0, "failed_quanta": 0, "recovery_rescans": 0},
            native_witnesses={"rows": 1, "bound": 1, "unbound": 0, "pending": 0, "integrity": 0,
                "unbound_reasons": {}, "placement": {"edge": 1, "module": 0, "ambiguous": 0, "unresolved": 0},
                "unbound_images": 0, "unbound_images_saturated": False,
                "identity_unavailable": 0, "identity_budget_exhausted": False})
        i["budgets"] = {key: {"limit": 64, "occupied": 1, "refused": 0} for key in (
            "callers", "modules", "edges", "endpoints", "inventory_endpoints", "inventory_attach_modules")}
        i["budgets"]["callers"].update(retired=0, late_refused=0)
        i["budgets"].update(counters={"cap": U64_MAX, "observed_edges": 2, "saturated_edges": 0},
            semantic_state={"limit": 64, "occupied": 0, "status": "withheld", "unknown_edges": 2, "refused": 0},
            retained_history={"limit": 64, "retained": 2, "suppressed": 0},
            native_preadmission={"limit": 64, "occupied": 0, "refused": 0, "pruned": 0},
            native_departed={"pair_dropped_rows": 0, "pair_dropped_base": 0,
                             "pair_prune_overflow": 0, "pair_fold_memory_overflow": 0,
                             "exec_prune_overflow": 0})
    def public_health_counts(inventory, retired=0, late_refused=0, native_departed=None):
        inventory["budgets"]["callers"].update(retired=retired, late_refused=late_refused)
        inventory["budgets"]["native_departed"] = native_departed or {
            "pair_dropped_rows": 0, "pair_dropped_base": 0,
            "pair_prune_overflow": 0, "pair_fold_memory_overflow": 0,
            "exec_prune_overflow": 0}

    public_health(receipt, inventory, ledger, manifest)
    public_health_counts(inventory)

    def wider(r, inv, lines, m, pre=100, post=116, public=True):
        r["records"][5].update(count=3, pre_ns=pre, post_ns=post)
        r["records"][7]["absolute_count"] = 3
        r["records"][9].update(base_count=3, growth=1)
        r["records"][11]["count_B"] = 1
        if public:
            inv["edges"][1]["entries"]["count"] = 1
            inv["edges"][1]["entries"]["coverage"]["since_ns"] = pre
            inv["gaps"][0]["reason"] = "the current physical owner is not proven for absolute count range (1, 3] (2 unattributed calls); historical counts remain and no witness or module-level use is recorded"

    with tempfile.TemporaryDirectory(prefix="demotion-oracle-") as tmp:
        def case(name, status, reason, mutate=None, values=None, raw=None, bind=True):
            r, inv, lines, m = map(_deep, (receipt, inventory, ledger, manifest))
            if mutate:
                mutate(r, inv, lines, m)
            root = os.path.join(tmp, name)
            os.mkdir(root)
            # These stand-ins bind real bytes, without executing any native code.
            for key, data in (("observer_binary", b"literal observer artifact"),
                              ("bpf_object", b"literal BPF artifact"), ("fixture_source", b"literal fixture source")):
                m["artifacts"][key] = key + ".bin"
                with open(os.path.join(root, key + ".bin"), "wb") as f:
                    f.write(data)
            m["artifacts"]["fixture_binaries"] = {}
            for mode, data in (("workload", b"literal fixture workload"), ("provider_A", b"literal provider A"),
                               ("provider_B", b"literal provider B"), ("common", b"literal common body")):
                m["artifacts"]["fixture_binaries"][mode] = mode + ".bin"
                with open(os.path.join(root, mode + ".bin"), "wb") as f:
                    f.write(data)
            m["artifacts"]["checker"] = "checker.py"
            with open(__file__, "rb") as f:
                checker_bytes = f.read()
            with open(os.path.join(root, "checker.py"), "wb") as f:
                f.write(checker_bytes)
            for filename, data in (("inventory.json", json.dumps(inv).encode()),
                                   ("ledger.jsonl", b"".join(json.dumps(x).encode() + b"\n" for x in lines)),
                                   ("run-manifest.json", json.dumps(m).encode())):
                with open(os.path.join(root, filename), "wb") as f:
                    f.write(data)
            hashes = {key: hashlib.sha256(open(os.path.join(root, path), "rb").read()).hexdigest()
                      for key, path in m["artifacts"].items() if key != "fixture_binaries"}
            hashes["fixture_binaries"] = {mode: hashlib.sha256(open(os.path.join(root, path), "rb").read()).hexdigest()
                                           for mode, path in m["artifacts"]["fixture_binaries"].items()}
            for key, filename in (("inventory", "inventory.json"), ("ledger", "ledger.jsonl"), ("manifest", "run-manifest.json")):
                with open(os.path.join(root, filename), "rb") as f:
                    hashes[key] = hashlib.sha256(f.read()).hexdigest()
            r["run"] = {"nonce": m["nonce"], "source_commit": m["source_commit"],
                        "source_tree": m["source_tree"], "hashes": hashes}
            if not bind:
                r["run"]["hashes"]["inventory"] = "ff" * 32
            r["limits"]["records_high_water"] = len(r["records"])
            r["limits"]["pairs_high_water"] = len(r["identities"]["pairs"])
            r["terminal"]["record_count"] = len(r["records"])
            r["terminal"]["last_seq"] = len(r["records"])
            with open(os.path.join(root, "receipt.json"), "wb") as f:
                f.write(json.dumps(r).encode())
            if raw:
                raw(root)
            rc, result = demotion_segment(root)
            ok = rc == {"pass": 0, "fail": 1, "nonqualifying": 2}[status] and result.get("status") == status and result.get("reason") == reason
            if values:
                ok = ok and all(result.get(k) == v for k, v in values.items())
            ok = ok and "SECRET-NATIVE-COOKIE" not in json.dumps(result)
            print(f"self-test {'ok  ' if ok else 'FAIL'} demotion-{name}" + ("" if ok else f": got {rc} {result}; wanted {status}/{reason}"))
            if not ok:
                failures.append("demotion-" + name)
            return root

        case("public-callers-retired", "pass", "qualified",
             lambda r, i, l, m: public_health_counts(i, retired=2, late_refused=3))
        case("public-callers-retired-shape", "fail", "invalid_schema",
             lambda r, i, l, m: i["budgets"]["callers"].pop("retired"))
        case("public-native-departed", "pass", "qualified",
             lambda r, i, l, m: public_health_counts(i, native_departed={
                 "pair_dropped_rows": 4, "pair_dropped_base": 9,
                 "pair_prune_overflow": 1, "pair_fold_memory_overflow": 3,
                 "exec_prune_overflow": 2}))
        case("public-native-departed-shape", "fail", "invalid_schema",
             lambda r, i, l, m: i["budgets"]["native_departed"].pop("exec_prune_overflow"))

        first = case("C1-strict-fence2", "pass", "qualified", values={"A": 1, "withheld": 1, "B": 2})
        second = case("C2-identical-public-wider-private", "fail", "public_allocation_mismatch",
                      lambda r, i, l, m: wider(r, i, l, m, public=False))
        for filename in ("inventory.json", "ledger.jsonl"):
            with open(os.path.join(first, filename), "rb") as a, open(os.path.join(second, filename), "rb") as b:
                if a.read() != b.read():
                    failures.append("demotion-identical-" + filename)
        case("C3-wider-ambiguous", "nonqualifying", "ambiguous_baseline_interval", wider)
        case("C4-separated-fence3", "pass", "qualified", lambda r, i, l, m: wider(r, i, l, m, pre=112),
             values={"A": 1, "withheld": 2, "B": 1})
        case("C5-coherent-false-prefix", "fail", "independent_prefix_mismatch",
             lambda r, i, l, m: wider(r, i, l, m, post=106), values={"observed_baseline": 3, "independent_prefix": 2})
        case("C6-restored-history", "fail", "public_allocation_mismatch",
             lambda r, i, l, m: i["edges"][1]["entries"].update(count=3))

        def equal_fence(r, i, l, m):
            r["records"][0].update(count=2, pre_ns=92, post_ns=94)
            r["records"][1].update(absolute_count=2, growth=2)
            r["records"][3].update(count_A=2, at_ns=95)
            r["records"][4].update(pre_ns=96, post_ns=98)
            r["records"].pop(7)
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["records"][-1].update(count_A=2, diagnostics=[{"gap_index": 0, "kind": "demoted_placed", "record_seq": 9}])
            i["edges"][0]["entries"].update(count=2)
            i["edges"][0]["entries"]["coverage"]["since_ns"] = 92
            i["gaps"].pop(0)
        case("C7-equal-fence", "fail", "non_advancing_retirement_fence", equal_fence)
        case("initial-row-fence", "fail", "invalid_retirement_fence",
             lambda r, i, l, m: r["records"][5].update(origin="initial_row"))
        case("wrong-artifact", "fail", "artifact_binding_mismatch", bind=False)
        case("wrong-pending-handle", "fail", "decision_mismatch",
             lambda r, i, l, m: r["records"][10].update(pending_handle=2))
        def unresolved(r, i, l, m):
            r["records"][10].update(disposition="stale", destination=None, reason="stale")
            r["records"][-1].update(count_B=0, diagnostics=r["records"][-1]["diagnostics"][:1])
            i["edges"][1]["entries"]["count"] = 0
            i["gaps"].pop(1)
        case("unresolved-decision", "nonqualifying", "unresolved_allocation", unresolved)
        case("incomplete-history", "nonqualifying", "incomplete_receipt",
             lambda r, i, l, m: r["terminal"].update(history_complete=False, incomplete_reason="missing_origin"))
        case("unrelated-public-gap", "nonqualifying", "unrelated_public_diagnostic",
             lambda r, i, l, m: i["gaps"].append({"subject": "native loss", "reason": "lost", "caller": "c0", "module": "mB"}))
        case("bool-count", "fail", "invalid_schema", lambda r, i, l, m: r["records"][5].update(count=True))
        case("extra-pair", "nonqualifying", "unsupported_topology",
             lambda r, i, l, m: r["identities"]["pairs"].append(dict(r["identities"]["pairs"][0], id=2)))
        case("raw-native-key", "fail", "invalid_schema",
             lambda r, i, l, m: r["identities"]["pairs"][0].update(native_cookie="SECRET-NATIVE-COOKIE"))
        def huge(r, i, l, m):
            r["records"][0]["count"] = 2**63 - 2
            r["records"][1].update(absolute_count=2**63 - 2, growth=2**63 - 2)
            r["records"][3]["count_A"] = 2**63 - 2
            r["records"][5]["count"] = 2**63
            r["records"][7].update(base_count=2**63 - 2, absolute_count=2**63)
            r["records"][8]["count"] = 2**63 + 2
            r["records"][9].update(base_count=2**63, absolute_count=2**63 + 2)
            r["records"][11]["count_A"] = 2**63 - 2
            i["edges"][0]["entries"]["count"] = 2**63 - 2
            i["gaps"][0]["reason"] = "the current physical owner is not proven for absolute count range (9223372036854775806, 9223372036854775808] (2 unattributed calls); historical counts remain and no witness or module-level use is recorded"
        case("huge-bounded-prefix", "fail", "independent_prefix_mismatch", huge)

        def repeated(r, i, l, m):
            stage = dict(r["records"][9], allocation_id=3, pending_handle=2)
            decision = dict(r["records"][10], allocation_id=3, pending_handle=2)
            r["records"][11:11] = [stage, decision]
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
        case("same-publication-repeat-union", "pass", "qualified", repeated,
             values={"A": 1, "withheld": 1, "B": 2})
        def huge_repeated(r, i, l, m):
            huge(r, i, l, m)
            repeated(r, i, l, m)
        case("huge-repeat-union-bounded", "fail", "independent_prefix_mismatch", huge_repeated)

        def shared_history(r, i, l, m):
            # Independently written A5, shared(5,7], retired(7,8], B(8,10].
            a_read, a_stage, a_decision, a_pub, scan, f_read, fence, hold, t_read, b_stage, b_decision, terminal_pub = map(_deep, r["records"])
            a_read["count"] = 5
            a_stage.update(absolute_count=5, growth=5)
            a_pub["count_A"] = 5
            shared_read = dict(f_read, read_id=4, count=7, pre_ns=100, post_ns=106)
            shared_stage = dict(b_stage, allocation_id=3, base_read_id=1, absolute_read_id=4,
                                base_count=5, absolute_count=7, growth=2, pending_handle=2, epoch=None)
            shared_decision = dict(b_decision, allocation_id=3, pending_handle=2, disposition="rejected",
                                   destination=None, reason="shared", publication_id=2)
            shared_hold = dict(hold, base_count=5, absolute_count=7, read_id=4, scan_id=None,
                              epoch=None, reason="shared", allocation_id=3, publication_id=2)
            shared_pub = dict(a_pub, publication_id=2, at_ns=110, status="PARTIAL", diagnostics=[
                {"gap_index": 0, "kind": "shared", "record_seq": 8}])
            scan.update(pre_ns=120, post_ns=126)
            f_read.update(count=8, pre_ns=130, post_ns=136)
            hold.update(base_count=7, absolute_count=8, publication_id=3)
            t_read["count"] = 10
            b_stage.update(base_count=8, absolute_count=10)
            b_decision["publication_id"] = 3
            terminal_pub.update(publication_id=3, count_A=5, diagnostics=[
                {"gap_index": 0, "kind": "shared", "record_seq": 8},
                {"gap_index": 1, "kind": "retirement_prefix", "record_seq": 13},
                {"gap_index": 2, "kind": "demoted_placed", "record_seq": 15}])
            r["records"] = [a_read, a_stage, a_decision, a_pub, shared_read, shared_stage,
                            shared_decision, shared_hold, shared_pub, scan, f_read, fence, hold,
                            t_read, b_stage, b_decision, terminal_pub]
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["terminal"]["publication_id"] = 3
            i["edges"][0]["entries"]["count"] = 5
            i["edges"][1]["entries"]["coverage"]["since_ns"] = 130
            shared_reason = "2 unattributed calls: their endpoint is shared by 2 admitted modules"
            i["gaps"] = [{"caller": "c0", "module": None, "pid": None,
                          "subject": "rejected demoted count", "reason": shared_reason,
                          "budget": None, "repeats": 1},
                          {"caller": "c0", "module": None, "pid": None, "subject": "rejected demoted count",
                           "reason": "the current physical owner is not proven for absolute count range (7, 8] (1 unattributed calls); historical counts remain and no witness or module-level use is recorded",
                           "budget": None, "repeats": 1}, dict(i["gaps"][1])]
            calls = [dict(l[1], sequence=n, before_call_ns=pre, after_return_ns=post)
                     for n, (pre, post) in enumerate([(11, 13), (21, 23), (31, 33), (41, 43), (79, 81),
                                                    (89, 91), (93, 95), (109, 111), (149, 151), (154, 156)], 1)]
            l[:] = [dict(l[0], ready_ns=10)] + calls + [dict(l[-1], completed_ns=157, calls=10)]
            m.update(ready_ns=10, completed_ns=157, start_ns=1)
            i["observation"]["started_ns"] = 1
        case("R1-A5-withheld3-B2", "pass", "qualified", shared_history,
             values={"A": 5, "withheld": 3, "B": 2})

        def earlier_strict(r, i, l, m):
            # Earlier count2 strict refresh must keep first fence identity.
            r["records"].insert(5, dict(r["records"][5], read_id=4, count=2, pre_ns=97, post_ns=98))
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["records"][-1]["diagnostics"] = [
                {"gap_index": 0, "kind": "retirement_prefix", "record_seq": 9},
                {"gap_index": 1, "kind": "demoted_placed", "record_seq": 11}]
        case("earlier-strict-fence-not-replaced", "fail", "first_retirement_fence_mismatch", earlier_strict)
        def later_equal_scan(r, i, l, m):
            r["records"].insert(5, dict(r["records"][4], scan_id=2, pre_ns=97, post_ns=98))
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["records"][7]["scan_id"] = 2
            r["records"][8]["scan_id"] = 2
            r["records"][-1]["diagnostics"] = [
                {"gap_index": 0, "kind": "retirement_prefix", "record_seq": 9},
                {"gap_index": 1, "kind": "demoted_placed", "record_seq": 11}]
        case("original-equivalent-S-preserved", "fail", "original_scan_mismatch", later_equal_scan)
        case("cancelled-S", "fail", "invalid_retirement_fence",
             lambda r, i, l, m: r["records"][4].update(disposition="cancelled"))
        case("cancelled-selected-epoch", "fail", "stale_baseline_identity",
             lambda r, i, l, m: r["records"][6].update(disposition="cancelled"))
        case("changed-domain", "fail", "identity_mismatch",
             lambda r, i, l, m: r["identities"]["pairs"][0].update(domain_id=2))
        case("changed-offset", "fail", "identity_mismatch",
             lambda r, i, l, m: r["identities"]["targets"][0].update(offset=8192, endpoints=[8192]))
        case("changed-executable", "fail", "identity_mismatch",
             lambda r, i, l, m: r["identities"]["callers"][0].update(exe_sha256="99" * 32))
        case("bool-public-incarnation", "fail", "invalid_schema",
             lambda r, i, l, m: i["callers"][0].update(incarnation=False))
        case("bool-eligibility-epoch", "fail", "invalid_schema",
             lambda r, i, l, m: r["records"][4].update(eligibility_epoch=True))
        case("bool-manifest-caller", "fail", "invalid_schema",
             lambda r, i, l, m: m.update(caller_id=True))
        case("unknown-diagnostic-reason", "fail", "diagnostic_mismatch",
             lambda r, i, l, m: i["gaps"][1].update(reason="unrelated PARTIAL"))
        case("unrelated-health", "nonqualifying", "unhealthy_capture",
             lambda r, i, l, m: r["terminal"]["health"].update(native="loss"))
        case("missing-return", "nonqualifying", "incomplete_ledger",
             lambda r, i, l, m: l[3].update(completed=False, after_return_ns=None, return_status=None))
        case("equal-clock-boundary", "nonqualifying", "ambiguous_baseline_interval",
             lambda r, i, l, m: l[2].update(after_return_ns=100))
        case("unready-prefix", "nonqualifying", "unproven_readiness",
             lambda r, i, l, m: (l[0].update(ready_ns=79), m.update(ready_ns=79)))
        case("time-namespace-mismatch", "fail", "clock_namespace_mismatch",
             lambda r, i, l, m: m["clock"].update(observer_time_namespace="time:[2]"))
        case("multiple-endpoints", "nonqualifying", "unsupported_topology",
             lambda r, i, l, m: r["identities"]["targets"][0].update(endpoints=[4096, 8192]))
        case("invalid-arithmetic", "fail", "allocation_arithmetic_mismatch",
             lambda r, i, l, m: r["records"][9].update(growth=3))
        case("bad-publication-count", "fail", "publication_allocation_mismatch",
             lambda r, i, l, m: r["records"][-1].update(count_B=3))
        case("saturation-refusal", "nonqualifying", "unhealthy_capture",
             lambda r, i, l, m: r["terminal"]["health"].update(read="saturated"))
        case("configured-cap-overflow", "fail", "invalid_schema",
             lambda r, i, l, m: r["limits"].update(records=513))
        def receipt_raw(root, transform):
            path = os.path.join(root, "receipt.json")
            with open(path, "rb") as f:
                data = f.read()
            with open(path, "wb") as f:
                f.write(transform(data))
        case("duplicate-json-key", "fail", "duplicate_json_key",
             raw=lambda root: receipt_raw(root, lambda b: b.replace(b'{"schema":', b'{"schema": "duplicate", "schema":', 1)))
        case("truncated-json", "fail", "malformed_json", raw=lambda root: receipt_raw(root, lambda b: b[:-1]))
        for token in (b"-1", b"1.5", b"1e0", b"18446744073709551616", b"9" * 1000):
            case("integer-token-" + str(len(token)) + "-" + token[:3].decode(), "fail", "invalid_integer",
                 raw=lambda root, token=token: receipt_raw(root, lambda b: b.replace(b'"count": 2', b'"count": ' + token, 1)))
        case("receipt-exact-cap", "pass", "qualified",
             raw=lambda root: receipt_raw(root, lambda b: b + b" " * (1048576 - len(b))))
        for filename, cap in DEMOTION_INPUT_CAPS.items():
            def excessive(root, filename=filename, cap=cap):
                with open(os.path.join(root, filename), "wb") as f:
                    f.write(b" " * (cap + 1))
            case("cap-plus-one-" + filename, "fail", "input_limit_exceeded", raw=excessive)
        def long_line(root):
            with open(os.path.join(root, "ledger.jsonl"), "wb") as f:
                f.write(b" " * 1024 + b"\n")
        case("ledger-line-cap", "fail", "ledger_limit_exceeded", raw=long_line)
        case("missing-receipt", "nonqualifying", "missing_artifact", raw=lambda root: os.unlink(os.path.join(root, "receipt.json")))

        def false_target_hash(r, i, l, m):
            r["identities"]["targets"][0]["sha256"] = "ff" * 32
            l[0]["target"]["sha256"] = "ff" * 32
        case("physical-target-artifact-binding", "fail", "identity_mismatch", false_target_hash)
        def false_module_hash(r, i, l, m):
            r["identities"]["modules"][1]["sha256"] = "ff" * 32
            i["modules"][1]["identity"]["sha256"] = "ff" * 32
        case("provider-artifact-binding", "fail", "identity_mismatch", false_module_hash)
        def false_workload_hash(r, i, l, m):
            r["identities"]["callers"][0]["exe_sha256"] = "ff" * 32
            l[0]["caller"]["exe_sha256"] = "ff" * 32
        case("workload-artifact-binding", "fail", "identity_mismatch", false_workload_hash)
        case("bool-edge-caller-id", "fail", "invalid_schema",
             lambda r, i, l, m: r["identities"]["edges"][0].update(caller_id=True))
        case("private-publication-clock-order", "fail", "publication_history_mismatch",
             lambda r, i, l, m: r["records"][3].update(at_ns=1000))
        case("private-initial-PARTIAL-unexplained", "fail", "diagnostic_mismatch",
             lambda r, i, l, m: r["records"][3].update(status="PARTIAL"))
        def cancellation_after_fence(r, i, l, m):
            r["records"].insert(7, dict(r["records"][6], disposition="cancelled"))
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["records"][-1]["diagnostics"] = [
                {"gap_index": 0, "kind": "retirement_prefix", "record_seq": 9},
                {"gap_index": 1, "kind": "demoted_placed", "record_seq": 11}]
        case("cancelled-epoch-cannot-place", "fail", "invalid_retirement_fence", cancellation_after_fence)
        def withholding_overlap(r, i, l, m):
            shared_history(r, i, l, m)
            r["records"][12]["base_count"] = 6
            i["gaps"][2]["reason"] = "the current physical owner is not proven for absolute count range (6, 8] (2 unattributed calls); historical counts remain and no witness or module-level use is recorded"
        case("opposite-withheld-decisions-overlap", "fail", "conflicting_allocation", withholding_overlap)
        case("non-u64-native-cap", "fail", "invalid_schema",
             lambda r, i, l, m: i["edges"][1]["entries"].update(cap=100))
        def genuine_exe_shape(r, i, l, m):
            exe = {"dev": 35, "ino": 51, "mtime_secs": 1000, "mtime_nanos": 0}
            r["identities"]["callers"][0]["exe"] = dict(exe)
            l[0]["caller"]["exe"] = dict(exe)
            i["callers"][0]["image"]["exe"] = dict(exe, path="/private/workload")
        case("existing-public-executable-identity", "pass", "qualified", genuine_exe_shape)
        def lifecycle_counter(r, i, l, m):
            public_health(r, i, l, m)
            i["observation"]["lifecycle"]["ring_loss"] = 1
        case("public-lifecycle-counter-without-gap", "nonqualifying", "unhealthy_public_capture", lifecycle_counter)
        def integrity_counter(r, i, l, m):
            public_health(r, i, l, m)
            i["observation"]["native_witnesses"]["integrity"] = 1
        case("public-integrity-counter-without-gap", "nonqualifying", "unhealthy_public_capture", integrity_counter)
        def refused_counter(r, i, l, m):
            public_health(r, i, l, m)
            i["budgets"]["inventory_endpoints"]["refused"] = 1
        case("public-budget-refusal-without-gap", "nonqualifying", "unhealthy_public_capture", refused_counter)
        def repeated_withhold(r, i, l, m):
            r["records"].insert(8, dict(r["records"][7], supersedes_seq=8))
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["records"][-1]["diagnostics"] = [
                {"gap_index": 0, "kind": "retirement_prefix", "record_seq": 8},
                {"gap_index": 0, "kind": "retirement_prefix", "record_seq": 9},
                {"gap_index": 1, "kind": "demoted_placed", "record_seq": 11}]
            i["gaps"][0]["repeats"] = 2
        case("repeated-withheld-range-union", "pass", "qualified", repeated_withhold,
             values={"A": 1, "withheld": 1, "B": 2})
        case("unexplained-withheld-repeat", "nonqualifying", "missing_public_disclosure",
             lambda r, i, l, m: i["gaps"][0].update(repeats=2))
        def growth_stages(r, i, l, m):
            read = dict(r["records"][8], read_id=4, count=3, pre_ns=112, post_ns=116)
            stage = dict(r["records"][9], allocation_id=3, absolute_read_id=4, absolute_count=3,
                         growth=1, pending_handle=2)
            decision = dict(r["records"][10], allocation_id=3, pending_handle=2)
            r["records"][8:8] = [read, stage, decision]
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["records"][-1]["diagnostics"][1]["record_seq"] = 10
        case("overlapping-growth-stages-union", "pass", "qualified", growth_stages,
             values={"A": 1, "withheld": 1, "B": 2})
        def placed_withheld(r, i, l, m):
            r["records"][7]["base_count"] = 0
        case("placed-and-withheld-overlap", "fail", "conflicting_allocation", placed_withheld)
        def duplicate_decision(r, i, l, m):
            r["records"].insert(11, dict(r["records"][10]))
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
        case("duplicate-terminal-decision", "fail", "duplicate_record_id", duplicate_decision)
        def stale_baseline_id(r, i, l, m):
            r["records"].insert(8, dict(r["records"][5], read_id=4, pre_ns=112, post_ns=116))
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["records"][10]["base_read_id"] = 4
            r["records"][-1]["diagnostics"][1]["record_seq"] = 11
        case("later-equal-base-ID-refused", "fail", "stale_baseline_identity", stale_baseline_id)
        case("complete-limit-exhaustion", "nonqualifying", "incomplete_receipt",
             lambda r, i, l, m: r["terminal"].update(incomplete_reason="capacity", sealed=False))
        case("missing-public-health", "nonqualifying", "missing_public_health",
             lambda r, i, l, m: i["observation"].pop("lifecycle"))
        def false_intermediate(r, i, l, m):
            growth_stages(r, i, l, m)
            r["records"][8]["count"] = 4
            r["records"][9].update(absolute_count=4, growth=2)
        case("false-intermediate-absolute-prefix", "fail", "independent_prefix_mismatch", false_intermediate,
             values={"observed_baseline": 4, "independent_prefix": 3})
        def changed_attach_revision(r, i, l, m):
            r["records"].insert(8, dict(r["records"][4], scan_id=2, pre_ns=112, post_ns=116, attach_revision=2))
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            r["records"][-1]["diagnostics"][1]["record_seq"] = 11
        case("changed-relevant-membership-revision", "fail", "invalid_retirement_fence", changed_attach_revision)
        case("bool-ledger-domain", "fail", "invalid_schema",
             lambda r, i, l, m: l[0].update(domain_id=True))
        case("bool-ledger-incarnation", "fail", "invalid_schema",
             lambda r, i, l, m: l[0]["caller"].update(incarnation=False))
        case("bool-public-suppressed", "fail", "invalid_schema",
             lambda r, i, l, m: i.update(gaps_suppressed=False))
        # Closure regressions: each omitting history/evidence validator below
        # used to qualify a complete, rebound contradictory directory.
        def renumber(r):
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
            pub = r["records"][-1]
            pub["diagnostics"][0]["record_seq"] = next(x["seq"] for x in r["records"] if x["kind"] == "withhold")
            pub["diagnostics"][1]["record_seq"] = next(x["seq"] for x in r["records"] if x["kind"] == "stage" and x["allocation_id"] == 2)
        def cancel_before(r, i, l, m):
            r["records"].insert(6, dict(r["records"][6], disposition="cancelled"))
            renumber(r)
        case("closure-cancel-before-selection", "fail", "invalid_retirement_fence", cancel_before)
        def replacement(r, i, l, m, owners=(1,), epoch=2, at=8):
            r["records"].insert(at, dict(r["records"][4], scan_id=2, eligibility_epoch=epoch,
                                        owners=list(owners), pre_ns=112, post_ns=116))
            renumber(r)
        case("closure-superseding-owner-epoch", "fail", "invalid_retirement_fence", replacement)
        case("closure-equivalent-owner-scan", "pass", "qualified",
             lambda r, i, l, m: replacement(r, i, l, m, owners=(2,), epoch=1))
        case("closure-replacement-before-selection", "fail", "invalid_retirement_fence",
             lambda r, i, l, m: replacement(r, i, l, m, at=6))
        def cancel_before_commit(r, i, l, m):
            r["records"].insert(-1, dict(r["records"][6], disposition="cancelled"))
            renumber(r)
        case("closure-cancel-after-decision-before-commit", "fail", "invalid_retirement_fence", cancel_before_commit)
        def later_read(r, i, l, m, count=5, terminal=False):
            r["records"].insert(-1, dict(r["records"][8], read_id=4, count=count, pre_ns=167, post_ns=168))
            if terminal:
                r["terminal"]["final_read_id"] = 4
            renumber(r)
        case("closure-unreferenced-later-count", "fail", "independent_prefix_mismatch", later_read,
             values={"observed_baseline": 5, "independent_prefix": 4})
        case("closure-stale-terminal-read-ID", "nonqualifying", "incomplete_terminal_observation",
             lambda r, i, l, m: later_read(r, i, l, m, count=4))
        case("closure-latest-terminal-equal-count", "pass", "qualified",
             lambda r, i, l, m: later_read(r, i, l, m, count=4, terminal=True))
        def rejected_overlap(r, i, l, m, reason="shared"):
            stage = dict(r["records"][9], allocation_id=3, pending_handle=2)
            decision = dict(r["records"][10], allocation_id=3, pending_handle=2,
                            disposition="rejected", destination=None, reason=reason)
            r["records"][10:10] = [stage, decision]
            renumber(r)
        case("closure-rejected-shared-and-placed", "fail", "conflicting_allocation", rejected_overlap)
        case("closure-rejected-no-edge-and-placed", "fail", "conflicting_allocation",
             lambda r, i, l, m: rejected_overlap(r, i, l, m, "no_edge"))
        def retry(r, i, l, m):
            stage = dict(r["records"][9], allocation_id=3, pending_handle=2)
            decision = dict(r["records"][10], allocation_id=3, pending_handle=2,
                            disposition="stale", destination=None, reason="stale", publication_id=None)
            r["records"][9]["supersedes_allocation_id"] = 3
            r["records"][9:9] = [stage, decision]
            renumber(r)
        case("closure-explicit-pending-retry", "pass", "qualified", retry)
        def admission_retry(r, i, l, m):
            read = dict(r["records"][8], read_id=4, count=3, pre_ns=112, post_ns=116)
            stage = dict(r["records"][9], allocation_id=3, absolute_read_id=4,
                         absolute_count=3, growth=1, pending_handle=2)
            decision = dict(r["records"][10], allocation_id=3, pending_handle=2,
                            disposition="unadmitted", destination=None, reason="unadmitted")
            publication = dict(r["records"][11], at_ns=117, count_B=0,
                               diagnostics=[dict(r["records"][11]["diagnostics"][0])])
            r["records"][9]["supersedes_allocation_id"] = 3
            r["records"][10]["publication_id"] = 3
            r["records"][11]["publication_id"] = 3
            r["terminal"]["publication_id"] = 3
            r["records"][8:8] = [read, stage, decision, publication]
            renumber(r)
        case("closure-published-unadmitted-retry", "pass", "qualified", admission_retry)
        def terminal_rejection_retry(r, i, l, m):
            admission_retry(r, i, l, m)
            next(d for d in r["records"] if d["kind"] == "decision" and d["allocation_id"] == 3).update(
                disposition="rejected", reason="shared")
        case("closure-terminal-rejection-cannot-retry", "fail", "conflicting_allocation", terminal_rejection_retry)
        def no_edge_terminal(r, i, l, m):
            unresolved(r, i, l, m)
            r["records"][10].update(disposition="rejected", reason="no_edge")
        case("closure-undisclosed-terminal-no-edge", "nonqualifying", "unresolved_rejected_range", no_edge_terminal,
             values={"A": 1, "withheld": 3, "B": 0})
        def namespace(r, i, l, m, value):
            m["clock"].update(time_namespace=value, observer_time_namespace=value)
            l[0]["time_namespace"] = value
        case("closure-unavailable-namespaces", "nonqualifying", "unavailable_clock",
             lambda r, i, l, m: namespace(r, i, l, m, None))
        for name, value in (("numeric", 1), ("empty", ""), ("wrong-shape", "same"), ("overlong", "time:[" + "1" * 30 + "]")):
            case("closure-" + name + "-namespace", "fail", "invalid_schema",
                 lambda r, i, l, m, value=value: namespace(r, i, l, m, value))
        case("closure-conflicting-namespaces", "fail", "clock_namespace_mismatch",
             lambda r, i, l, m: m["clock"].update(observer_time_namespace="time:[2]"))
        case("closure-absent-manifest-namespace", "nonqualifying", "unavailable_clock",
             lambda r, i, l, m: m["clock"].pop("time_namespace"))
        case("closure-absent-ledger-namespace", "nonqualifying", "unavailable_clock",
             lambda r, i, l, m: l[0].pop("time_namespace"))
        def fake_diagnostic(r, i, l, m):
            r["records"][3].update(status="PARTIAL", diagnostics=[
                {"gap_index": 1, "kind": "demoted_placed", "record_seq": 1}])
        case("closure-early-fake-diagnostic", "fail", "diagnostic_mismatch", fake_diagnostic)
        def early_shared_bad_reference(r, i, l, m):
            shared_history(r, i, l, m)
            r["records"][8]["diagnostics"][0]["record_seq"] = 5
        case("closure-intermediate-shared-diagnostic", "fail", "diagnostic_mismatch", early_shared_bad_reference)
        for reason in ("lifecycle_loss", "process_gone"):
            case("closure-false-census-" + reason, "fail", "public_census_mismatch",
                 lambda r, i, l, m, reason=reason: i["observation"]["native_witnesses"].update(unbound_reasons={reason: 1}))
        def coherent_loss(r, i, l, m):
            census = i["observation"]["native_witnesses"]
            census.update(rows=2, unbound=1, unbound_reasons={"lifecycle_loss": 1})
            census["placement"]["unresolved"] = 1
        case("closure-coherent-native-loss", "nonqualifying", "unhealthy_public_capture", coherent_loss)
        def coherent_clock_loss(r, i, l, m):
            census = i["observation"]["native_witnesses"]
            census.update(rows=2, unbound=1, unbound_reasons={"clocks_incomparable": 1})
            census["placement"]["unresolved"] = 1
        case("closure-coherent-clock-loss", "nonqualifying", "unhealthy_public_capture", coherent_clock_loss)
        def coherent_unknown_loss(r, i, l, m):
            census = i["observation"]["native_witnesses"]
            census.update(rows=2, unbound=1, unbound_reasons={"not_a_reason": 1})
            census["placement"]["unresolved"] = 1
        case("closure-coherent-unknown-reason", "nonqualifying", "unsupported_public_health", coherent_unknown_loss)
        case("closure-false-public-capture-time", "fail", "public_observation_mismatch",
             lambda r, i, l, m: i["observation"].update(started_ns=200, ended_ns=201))
        case("closure-public-window-before-ledger", "fail", "public_observation_mismatch",
             lambda r, i, l, m: i["observation"].update(started_ns=80))
        case("closure-public-window-before-terminal", "fail", "public_observation_mismatch",
             lambda r, i, l, m: i["observation"].update(ended_ns=165))
        case("closure-unavailable-public-window", "nonqualifying", "unavailable_public_observation",
             lambda r, i, l, m: i["observation"].update(started_ns=0))
        case("closure-malformed-public-window", "fail", "invalid_schema",
             lambda r, i, l, m: i["observation"].update(ended_ns=True))
        # Round-2 contract controls exercise discriminator branches and
        # references, including branches unused by the selected B decision.
        def renumber_all(r):
            positions = {rec["seq"]: n for n, rec in enumerate(r["records"], 1) if rec["seq"]}
            for rec in r["records"]:
                if rec["kind"] == "publication":
                    for diagnostic in rec["diagnostics"]:
                        diagnostic["record_seq"] = positions[diagnostic["record_seq"]]
            for n, rec in enumerate(r["records"], 1):
                rec["seq"] = n
        def shared_refs(r, i, l, m, scan_id, epoch):
            shared_history(r, i, l, m)
            r["records"][7].update(scan_id=scan_id, epoch=epoch)
        for name, scan_id, epoch in (("dangling", 512, 512), ("scan-only", 512, None),
                                     ("epoch-only", None, 512), ("future", 1, 1), ("contradictory", 1, 2)):
            case("contract-shared-" + name + "-authority", "fail", "invalid_schema",
                 lambda r, i, l, m, sid=scan_id, epoch=epoch: shared_refs(r, i, l, m, sid, epoch))
        def retry_reason(r, i, l, m, disposition, reason):
            retry(r, i, l, m)
            next(x for x in r["records"] if x["kind"] == "decision" and x["allocation_id"] == 3).update(
                disposition=disposition, reason=reason)
        for disposition, reason in (("stale", "shared"), ("stale", "no_edge"), ("stale", "unadmitted"),
                                     ("unadmitted", "shared"), ("unadmitted", "no_edge"), ("unadmitted", "stale")):
            case("contract-retry-" + disposition + "-" + reason, "fail", "decision_mismatch",
                 lambda r, i, l, m, d=disposition, why=reason: retry_reason(r, i, l, m, d, why))
        case("contract-unpublished-unadmitted-retry", "pass", "qualified",
             lambda r, i, l, m: retry_reason(r, i, l, m, "unadmitted", "unadmitted"))
        for reason in ("stale", "unadmitted"):
            case("contract-terminal-rejected-" + reason, "fail", "decision_mismatch",
                 lambda r, i, l, m, reason=reason: rejected_overlap(r, i, l, m, reason))
        def unpublished_rejection(r, i, l, m):
            rejected_overlap(r, i, l, m)
            next(x for x in r["records"] if x["kind"] == "decision" and x["allocation_id"] == 3)["publication_id"] = None
        case("contract-terminal-rejection-needs-publication", "fail", "decision_mismatch", unpublished_rejection)
        def nonselected_fence(r, i, l, m, disposition, epoch):
            r["records"].insert(6, dict(r["records"][6], seq=0, disposition=disposition, epoch=epoch))
            renumber_all(r)
        for disposition in ("cancelled", "provisional"):
            case("contract-" + disposition + "-fence-epoch", "fail", "stale_baseline_identity",
                 lambda r, i, l, m, d=disposition: nonselected_fence(r, i, l, m, d, 512))
        case("contract-valid-provisional-fence", "pass", "qualified",
             lambda r, i, l, m: nonselected_fence(r, i, l, m, "provisional", 1))
        def earlier_owners(r, i, l, m, owners):
            r["records"].insert(4, dict(r["records"][4], seq=0, scan_id=2,
                                        eligibility_epoch=2, owners=owners, pre_ns=88, post_ns=89))
            renumber_all(r)
        case("contract-unknown-prior-scan-owner", "fail", "identity_mismatch",
             lambda r, i, l, m: earlier_owners(r, i, l, m, [512]))
        case("contract-duplicate-prior-scan-owner", "fail", "duplicate_identity",
             lambda r, i, l, m: earlier_owners(r, i, l, m, [1, 1]))
        case("contract-valid-prior-scan-owner", "pass", "qualified",
             lambda r, i, l, m: earlier_owners(r, i, l, m, [1]))
        case("contract-initial-stage-epoch", "fail", "invalid_schema",
             lambda r, i, l, m: r["records"][1].update(epoch=512))
        def direct_with_handle(r, i, l, m):
            r["records"][1]["pending_handle"] = 2
            r["records"][2]["pending_handle"] = 2
        case("contract-direct-stage-pending-handle", "fail", "invalid_schema", direct_with_handle)
        def missing_pending_handle(r, i, l, m):
            r["records"][9]["pending_handle"] = None
            r["records"][10]["pending_handle"] = None
        case("contract-pending-stage-needs-handle", "fail", "invalid_schema", missing_pending_handle)
        case("contract-pending-stage-direct-destination", "fail", "invalid_schema",
             lambda r, i, l, m: r["records"][9].update(destination="B"))
        def duplicate_pending_handle(r, i, l, m):
            repeated(r, i, l, m)
            r["records"][11]["pending_handle"] = 1
            r["records"][12]["pending_handle"] = 1
        case("contract-duplicate-pending-handle", "fail", "duplicate_record_id", duplicate_pending_handle)
        def bad_supersession_id(r, i, l, m):
            retry(r, i, l, m)
            next(x for x in r["records"] if x["kind"] == "stage" and x["allocation_id"] == 2)["supersedes_allocation_id"] = True
        case("contract-bool-optional-supersession-ID", "fail", "invalid_schema", bad_supersession_id)
        def shared_read_alias(r, i, l, m):
            shared_history(r, i, l, m)
            r["records"].insert(7, dict(r["records"][4], seq=0, read_id=5, pre_ns=107, post_ns=108))
            r["records"][8]["read_id"] = 5
            renumber_all(r)
        case("contract-shared-withhold-original-read-ID", "fail", "stale_baseline_identity", shared_read_alias)
        def shared_stage_epoch(r, i, l, m):
            shared_history(r, i, l, m)
            r["records"][5]["epoch"] = 512
        case("contract-shared-stage-dangling-epoch", "fail", "stale_baseline_identity", shared_stage_epoch)
        def direct_B(r, i, l, m):
            r["records"][9].update(destination="B", pending_handle=None)
            r["records"][10]["pending_handle"] = None
        case("contract-valid-confirmed-direct-B", "pass", "qualified", direct_B)
        # Full CLI inputs, with automatic timeout kill+wait owned by run().
        # A FIFO open must never defeat the cap+1 reader's bound.
        import subprocess
        for filename in list(DEMOTION_INPUT_CAPS) + ["observer_binary.bin"]:
            for special in ("fifo", "symlink", "directory"):
                name = "CLI-" + special + "-" + filename
                root = case(name + "-setup", "pass", "qualified")
                path = os.path.join(root, filename)
                os.rename(path, path + ".saved")
                if special == "fifo":
                    os.mkfifo(path, 0o600)
                elif special == "symlink":
                    os.symlink(filename + ".saved", path)
                else:
                    os.mkdir(path)
                try:
                    proc = subprocess.run([sys.executable, "-I", __file__, "demotion-segment", root],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1)
                    result = json.loads(proc.stdout)
                    ok = proc.returncode == 1 and result.get("reason") == "unsupported_artifact_type"
                    detail = f"exit={proc.returncode}, reason={result.get('reason')}"
                except subprocess.TimeoutExpired:
                    ok, detail = False, "owned CLI timed out (killed and reaped)"
                except (ValueError, OSError):
                    ok, detail = False, "invalid CLI result"
                print(f"self-test {'ok  ' if ok else 'FAIL'} demotion-{name}" + ("" if ok else ": " + detail))
                if not ok:
                    failures.append("demotion-" + name)
    return failures


class Synth:
    """A consistent synthetic qualification: system, dashboard and stop runs.
    Cases mutate one document (or the manifest) and expect one check to fail."""

    def __init__(self, lane, expect_lane=None):
        self.lane = lane
        self.expect_lane = expect_lane or lane
        self.providers = {
            "A": {"path": "/prov/a/libsofthsm2.so", "ino": 101, "sha256": "aa" * 32, "attested": True, "private": False},
            "B": {"path": "/prov/b/libsofthsm2.so", "ino": 102, "sha256": "aa" * 32, "attested": False, "private": True},
            "C": {"path": "/prov/c/libsofthsm2.so", "ino": 103, "sha256": "aa" * 32, "attested": False, "private": True},
            "BLK": {"path": "/prov/held.so", "ino": 104, "sha256": "bb" * 32, "attested": False, "private": True},
        }
        self.cells = {
            "P1": {"role": "P1", "mode": "mech", "providers": ["A"], "iters": 3, "hold": True},
            "P2": {"role": "P2", "mode": "mech", "providers": ["B"], "iters": 2, "hold": True},
            "P3": {"role": "P3", "mode": "map", "providers": ["A", "C"], "iters": 0, "hold": True},
            "P4": {"role": "P4", "mode": "mech", "providers": ["A"], "iters": 1, "hold": False, "instances": 2},
            "P5": {"role": "P5", "mode": "exec-chain", "providers": ["A"], "iters": 1, "hold": False,
                   "exe": "/wl/ledger", "chain": ["leader:/wl/ledger", "leader:/wl/ledger2", "thread:/wl/ledger"]},
            "P6": {"role": "P6", "mode": "held", "providers": ["BLK"], "iters": 0, "hold": True},
            "P7": {"role": "P7", "mode": "mech", "providers": ["A"], "iters": 2, "hold": True},
            "LX": {"role": "LX", "mode": "leader-exit", "providers": ["A"], "iters": 2, "hold": False},
        }
        self.ledgers, self.images = {}, []
        self.clock = T0 + 1000 * MS
        pid = 5000
        for cell, spec in self.cells.items():
            text = []
            for _inst in range(spec.get("instances", 1)):
                pid += 1
                start = 777 + pid
                steps = [("initial", spec.get("exe", "/wl/ledger"))] + [tuple(s.split(":", 1)) for s in spec.get("chain", [])]
                for gen, (_how, exe) in enumerate(steps):
                    nxt = steps[gen + 1] if gen + 1 < len(steps) else None
                    text.extend(self.image_lines(cell, spec, pid, start, gen, exe, nxt))
                    self.clock += 300 * MS
            self.ledgers[cell] = "\n".join(text) + "\n"
        self.run_end = self.clock + 2000 * MS
        self.doc = self.build_doc()
        self.dash_start = self.run_end + 1000 * MS
        self.dash_doc = self.build_dash_doc()
        self.stop_sent = self.held_t + 3000 * MS

    def image_lines(self, cell, spec, pid, start, gen, exe, nxt):
        head = f"cell={cell} pid={pid} start={start} gen={gen} exe={exe}"
        lines = [f"IDENT {head}"]
        uses = {}
        for role in spec["providers"]:
            lines.append(f"MAPPED {head} module={self.providers[role]['path']} ino={self.providers[role]['ino']}")
        if spec["mode"] == "map":
            lines.append(f"DONE {head} status=ok")
        elif spec["mode"] == "held":
            path, t = self.providers["BLK"]["path"], self.clock
            lines.append(f"LEDGER {head} module={path} fn=C_GetFunctionList mech=- n=1 bad=0 phase=setup t0={t} t1={t}")
            lines.append(f"LEDGER {head} module={path} fn=C_WaitForSlotEvent mech=- n=1 bad=0 phase=held t0={t + MS} t1={t + MS}")
            lines.append(f"HELD {head} module={path} fn=C_WaitForSlotEvent t={t + 2 * MS}")
            self.held_t = t + MS
            self.held_head = head
            uses["BLK"] = (t, t + MS, 1)
            self.clock += 5 * MS
        else:
            if spec["mode"] == "leader-exit":
                lines.append(f"ZOMBIE {head} state=Z t={self.clock}")
            for k, role in enumerate(spec["providers"]):
                path = self.providers[role]["path"]
                mult = (k + 1) if spec["mode"] == "mech" else (gen + 1) if spec["mode"] == "exec-chain" else 1
                iters = spec["iters"] * mult
                plan = [("setup", fn, "-", 1) for fn in SETUP_FNS]
                plan += [("main", fn, mech, iters) for fn, mech in MAIN_PLAN]
                plan += [("main", "C_DestroyObject", "-", 2 * iters)]
                plan += [("teardown", fn, "-", 1) for fn in TEARDOWN_FNS]
                first, table = self.clock, 0
                for phase, fn, mech, n in plan:
                    t0 = self.clock
                    self.clock += 2 * MS
                    lines.append(f"LEDGER {head} module={path} fn={fn} mech={mech} n={n} bad=0 phase={phase} "
                                 f"t0={t0} t1={self.clock}")
                    self.clock += MS
                    if is_table_call(fn, phase):
                        table += n
                uses[role] = (first, self.clock, table)
            lines.append(f"DONE {head} status=ok")
            if nxt:
                lines.append(f"EXEC {head} how={nxt[0]} next={nxt[1]}")
        self.images.append((cell, pid, start, gen, exe, spec, uses))
        return lines

    def modules(self):
        mid, out = {}, []
        for i, (role, p) in enumerate(self.providers.items()):
            mid[role] = f"m{i}"
            out.append({"id": f"m{i}", "paths": [p["path"]],
                        "identity": {"device": {"major": 0, "minor": 35}, "inode": p["ino"], "sha256": p["sha256"],
                                     "build_id": None, "source": "mountinfo"},
                        "admission": {"state": "admitted", "class": "exact", "endpoints": 68, "reasons": [],
                                      "note": "", "history": []},
                        "lifecycle": "mapped", "unloaded_observed": False})
        self.mid = mid
        return out

    @staticmethod
    def edge(cid, mid, alive, first, end):
        return {"caller": cid, "module": mid,
                "mapping": {"state": "mapped" if alive else "ended", "reason": None,
                            "first_seen_ns": first, "last_seen_ns": end, "interruptions": 0},
                "entries": {"count": 0, "saturated": False, "cap": 2**64 - 1, "first_seen_ns": None,
                            "last_seen_ns": None,
                            "observation": "unknown (usage observation unavailable)",
                            "coverage": {"state": "unknown", "since_ns": None, "until_ns": None, "first_ns": None, "lossy": None,
                                         "reason": "scan_only", "detail": None,
                                         **dict.fromkeys(EARLIER_CALLS_KEYS)}},
                "semantics": "unknown (semantic capture withheld)", "mechanisms": None, "operations": None}

    def caller(self, cid, pid, start, gen, exe, native, lifecycle, first, end, retired):
        return {"id": cid, "pid": pid, "start_time": start, "start_time_unit": "clock_ticks_since_boot",
                "incarnation": gen, "image": {"authority": "native_exact" if native else "scan_pinned",
                                              "exe": {"path": exe}, "exec_observed": True},
                "lifecycle": lifecycle, "lifecycle_reason": None, "first_seen_ns": first,
                "last_seen_ns": end, "retired": retired}

    def finish(self, callers, modules, edges, gaps, start, end, native):
        return {"schema": SCHEMAS["inventory"], "scope": "system",
                "clock": {"basis": "CLOCK_MONOTONIC", "unit": "ns"},
                "observation": {"started_ns": start, "ended_ns": end, "passes": 9, "usage_feed": native},
                "budgets": {"callers": {"limit": 4096, "occupied": len(callers), "refused": 0}},
                "callers": callers, "modules": modules, "edges": edges,
                "gaps": [{"caller": None, "module": None, "pid": None, "subject": "exact image authority unavailable",
                          "reason": "synthetic", "budget": None, "repeats": 1}] + gaps,
                "gaps_suppressed": 0}

    def build_doc(self):
        native = self.lane == "native"
        modules = self.modules()
        callers, edges, gaps = [], [], []
        self.ids = {}
        for cell, pid, start, gen, exe, spec, uses in self.images:
            if cell == "P6":
                continue
            final = gen == len(spec.get("chain", []))
            alive = spec.get("hold") and final
            if not native and not alive:
                continue
            # The thread-reached exec image stays unbound (exercises the gap path).
            if native and spec["mode"] == "exec-chain" and gen == 3:
                gaps.append({"caller": None, "module": self.mid["A"], "pid": pid,
                             "subject": "used by an unidentified caller image", "reason": "synthetic", "budget": None, "repeats": 1})
                continue
            cid = f"c{len(callers)}"
            self.ids[(cell, pid, gen)] = cid
            first_use = min([u[0] for u in uses.values()] or [self.clock])
            lifecycle = "mapped" if alive else ("exec_retired" if not final else "exited")
            callers.append(self.caller(cid, pid, start, gen, exe, native, lifecycle, first_use - 50 * MS,
                                       self.run_end, not alive))
            for role in spec["providers"]:
                edge = self.edge(cid, self.mid[role], alive, first_use, self.run_end)
                use = uses.get(role)
                if native:
                    self.native_coverage(edge, role, use, T0)
                edges.append(edge)
        return self.finish(callers, modules, edges, gaps, T0, self.run_end, native)

    def native_coverage(self, edge, role, use, since):
        cov = edge["entries"]["coverage"]
        if use:
            # C7 C5: since v0.3.0 the native lane counts every bound row,
            # attested or not (P2's unattested B reads Counted with the
            # exact table sum). Semantic claims stay attested-only.
            # Round 2: the synth's since always predates the workload,
            # so the one setup acquisition provably executed after the
            # first row existed — through an armed endpoint — and counts
            # (LEDGER-COUNTS pins exactly one per provider).
            cov.update(state="counted", since_ns=since, lossy=False, reason=None)
            edge["entries"].update(count=use[2] + 1, first_seen_ns=use[0] + MS, last_seen_ns=use[1],
                                   observation="observed")
            if self.providers[role]["attested"]:
                edge["semantics"] = "observed"
                edge["mechanisms"] = [
                    {"mechanism": m, "mechanism_hex": hex(m), "name": None, "operations": ops, "calls": 1, "errors": 0,
                     "last_seen_ns": use[1], "evidence": {}}
                    for m, ops in [(0x250, ["digest"]), (0x251, ["sign"]), (0x350, ["generate_key"]),
                                   (0x1080, ["generate_key"]), (0x1087, ["encrypt"])]]
                edge["operations"] = {"calls": 1, "active": []}
        else:
            cov.update(state=WATCH_STATE, since_ns=since, reason=None)
            edge["entries"]["observation"] = "observed"

    def build_dash_doc(self):
        """A later --system run over the held, now idle, cells P1 P2 P3 P7."""
        native = self.lane == "native"
        modules = self.modules()
        start, end = self.dash_start, self.dash_start + 15000 * MS
        callers, edges = [], []
        self.dash_ids = {}
        for cell, pid, st, gen, exe, spec, _uses in self.images:
            if cell not in ("P1", "P2", "P3", "P7"):
                continue
            cid = f"c{len(callers)}"
            self.dash_ids[cell] = cid
            callers.append(self.caller(cid, pid, st, gen, exe, native, "mapped", start + MS, end, False))
            for role in spec["providers"]:
                edge = self.edge(cid, self.mid[role], True, start + MS, end)
                if native:
                    self.native_coverage(edge, role, None, start + 2 * MS)
                edges.append(edge)
        return self.finish(callers, modules, edges, [], start, end, native)

    def stop_doc(self, verdict="unsettled"):
        if self.lane == "scan":
            return None
        modules = self.modules()
        cell, pid, st, gen, exe, _spec, uses = next(i for i in self.images if i[0] == "P6")
        start, end = self.held_t - 1000 * MS, self.stop_sent + 200 * MS
        callers = [self.caller("c0", pid, st, gen, exe, True, "mapped", start + MS, end, False)]
        edge = self.edge("c0", self.mid["BLK"], True, start + MS, end)
        self.native_coverage(edge, "BLK", uses["BLK"], start)
        doc = self.finish(callers, modules, [edge], [], start, end, True)
        if verdict:
            doc["observation"]["retirement"] = verdict
        return doc

    def events(self, doc, edge_events=True, extra=None):
        rows = [("started", {"scope": doc["scope"]})]
        rows += [("caller_event", {"event": "admitted", "caller": c["id"]}) for c in doc["callers"]]
        rows += [("gap_recorded", dict({k: v for k, v in g.items() if k != "repeats"}, index=i))
                 for i, g in enumerate(doc["gaps"])]
        rows += [("gap_repeated", {"index": i, "repeats": g["repeats"]})
                 for i, g in enumerate(doc["gaps"]) if g.get("repeats", 1) > 1]
        edge_rows = 0
        if edge_events:
            callers = {c["id"]: c for c in doc["callers"]}
            modules = {m["id"]: m for m in doc["modules"]}
            for e in doc["edges"]:
                ev = dict(_deep(e), presence=expected_presence(callers[e["caller"]], modules[e["module"]], e),
                          capture=expected_capture(callers[e["caller"]], modules[e["module"]], e),
                          activity=expected_activity_base(e))
                rows.append(("edge_observed", ev))
                edge_rows += 1
        rows += extra or []
        rows.append(("pass_committed", {"pass": doc["observation"]["passes"] - 1, "new_gaps": len(doc["gaps"]),
                                        "suppressed_delta": doc["gaps_suppressed"],
                                        "edge_events": edge_rows, "edge_events_deferred": 0,
                                        "totals": {"callers": len(doc["callers"]), "modules": len(doc["modules"]),
                                                   "edges": len(doc["edges"])}}))
        rows.append(("ended", {"ended_ns": doc["observation"]["ended_ns"], "passes": doc["observation"]["passes"],
                               "budgets": doc["budgets"], "gaps_suppressed": doc["gaps_suppressed"],
                               "edge_events": 0, "edges_unretained": 0}))
        return [{"schema": SCHEMAS["events"], "seq": i, "at_ns": T0 + i, "kind": k, "event": e}
                for i, (k, e) in enumerate(rows)]

    def frames(self, doc, overrides=None):
        callers = {c["id"]: c for c in doc["callers"]}
        modules = {m["id"]: m for m in doc["modules"]}
        lines = [f"p11scope inventory system | {doc['observation']['passes']} passes | {len(doc['callers'])} callers "
                 f"{len(doc['modules'])} modules {len(doc['edges'])} edges",
                 f"coverage: {len(doc['gaps'])} gaps 0 refusals 0 suppressed", "budgets: ...",
                 "--- edges 1-2 of 2 [summary] ---"]
        for e in doc["edges"]:
            c, m = callers[e["caller"]], modules[e["module"]]
            activity = expected_activity_base(e)
            activity = (overrides or {}).get((e["caller"], e["module"]), activity)
            # Production identity lines carry `{label} [{id}]` per side, never a pid
            # (edge_identity_line budgets each side around the arrow and always
            # reserves the bracketed reference before truncating the label).
            lines.append(f"{c['image']['exe']['path']} [{e['caller']}] -> {m['paths'][0]} [{e['module']}]")
            lines.append(f"  mapping {e['mapping']['state']} | presence mapped | capture {expected_capture(c, m, e)} | "
                         f"activity {activity} | entries {expected_entries_display(e)} | semantics {e['semantics']}")
        frame = "\x1b[H" + "\n".join(line + "\x1b[K" for line in lines)
        return ("\x1b[?1049h" + frame + frame + "\x1b[?25h\x1b[?1049l").encode()

    def write(self, root, doc=None, dash_doc=None, stop_doc="default", events=None, dash_events=None,
              frames=None, ledgers=None, settle=3, manifest_edit=None, edge_events=True):
        doc = self.doc if doc is None else doc
        dash_doc = self.dash_doc if dash_doc is None else dash_doc
        sdoc = self.stop_doc() if stop_doc == "default" else stop_doc
        os.makedirs(os.path.join(root, "ledgers"))
        cells = {}
        for cell, spec in self.cells.items():
            name = f"ledgers/{cell}.out"
            text = (ledgers or {}).get(cell, self.ledgers[cell])
            if cell == "P6" and "RETURNED" not in text:
                text += f"RETURNED {self.held_head} fn=C_WaitForSlotEvent t={self.stop_sent + 500 * MS} rv=0x0\n"
            with open(os.path.join(root, name), "w", encoding="utf-8") as handle:
                handle.write(text)
            cells[cell] = dict(spec, ledger=name)

        def dump(name, value, lines=False):
            with open(os.path.join(root, name), "w", encoding="utf-8") as handle:
                if lines:
                    handle.writelines(json.dumps(row) + "\n" for row in value)
                else:
                    json.dump(value, handle)

        dump("system.json", doc)
        dump("system.jsonl", events if events is not None else self.events(doc, edge_events), lines=True)
        dump("dashboard.json", dash_doc)
        dump("dashboard.jsonl", dash_events if dash_events is not None else self.events(dash_doc, edge_events),
             lines=True)
        with open(os.path.join(root, "dashboard.pty"), "wb") as handle:
            handle.write(frames if frames is not None else self.frames(dash_doc))
        runs = [
            {"name": "system", "cells": [c for c in self.cells if c != "P6"], "json": "system.json",
             "jsonl": "system.jsonl", "frames": None, "rc": 0, "stop": None, "settle_passes": settle},
            {"name": "dashboard", "cells": ["P1", "P2", "P3", "P7"], "json": "dashboard.json",
             "jsonl": "dashboard.jsonl", "frames": "dashboard.pty", "rc": 0, "stop": None, "settle_passes": None},
            {"name": "stop", "cells": ["P6"], "json": "stop.json" if sdoc else None,
             "jsonl": "stop.jsonl" if sdoc else None, "frames": None, "rc": 0 if sdoc else 130,
             "stop": {"signal": "INT", "sent_ns": self.stop_sent, "exited_ns": self.stop_sent + 100 * MS},
             "settle_passes": None},
        ]
        if sdoc:
            dump("stop.json", sdoc)
            dump("stop.jsonl", self.events(sdoc, edge_events), lines=True)
        manifest = {"manifest": MANIFEST_ID, "expect_lane": self.expect_lane, "attested_delivery": True,
                    "providers": self.providers, "cells": cells, "runs": runs, "skipped_runs": []}
        if manifest_edit:
            manifest_edit(manifest)
        dump("run.json", manifest)
        return root


def _edge(doc, caller, module):
    return next(e for e in doc["edges"] if e["caller"] == caller and e["module"] == module)


def self_test():
    failures = []
    with tempfile.TemporaryDirectory(prefix="c8-oracle-") as tmp:
        counter = [0]

        def run_case(name, root, want):
            try:
                res = oracle(root)
            except Exception as error:
                print(f"self-test FAIL {name}: raw {type(error).__name__}: {error}")
                failures.append(name)
                return None
            failed = {r["check"] for r in res.failed()}
            if want is None:
                ok = not failed and res.summary().get("pass", 0) > 0
                detail = f"unexpected failures {sorted(failed)}: {[r['detail'][:160] for r in res.failed()][:3]}"
            elif isinstance(want, int):
                ok = res.exit_code() == want
                detail = f"exit {res.exit_code()} != {want}; failed={sorted(failed)}"
            else:
                ok = want in failed
                detail = f"expected {want} to fail; failed={sorted(failed)}"
            print(f"self-test {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {detail}"))
            if not ok:
                failures.append(name)
            return res

        def case(name, want, mutate=None, lane="native", expect=None):
            counter[0] += 1
            s = Synth(lane, expect)
            doc, dash = _deep(s.doc), _deep(s.dash_doc)
            kw = (mutate(s, doc, dash) if mutate else None) or {}
            return run_case(name, s.write(os.path.join(tmp, f"{counter[0]:02d}-{name}"), doc=doc, dash_doc=dash, **kw), want)

        def cid(s, cell, gen=0, idx=0):
            keys = sorted(k for k in s.ids if k[0] == cell and k[2] == gen)
            return s.ids[keys[idx]]

        def semantic_child(s, doc, dash, lossy=False):
            # Current production shape: one registered child owns S1 history;
            # the physical parent keeps its independent entry count.
            parent = _edge(doc, cid(s, "P7"), s.mid["A"])
            child = {"caller": parent["caller"], "module": parent["module"], "instance": "i0",
                     "entries": {"unit": "api_entries", "count": None, "observation": "unavailable"},
                     "api_returns": {"unit": "api_returns", "count": 45, "saturated": False,
                                     "historical_only_returns": 0},
                     "semantics": "observed", "mechanisms": _deep(parent["mechanisms"]),
                     "operations": {"calls": 45, "started": 20, "completed": 20, "failed": 0,
                                    "active": [], "unknown": 0, "cancelled": 0, "dropped": 0,
                                    "orphans": 0},
                     "coverage": {"lossy": lossy,
                                  "reasons": ["capture_stopped", "semantic_loss"] if lossy else []}}
            calls = {0x250: 8, 0x251: 8, 0x350: 4, 0x1080: 4, 0x1087: 8}
            for row in child["mechanisms"]:
                row["calls"] = calls[row["mechanism"]]
            doc["instances"] = [{"id": "i0", "caller": parent["caller"], "module": parent["module"],
                                 "state": "uncertain" if lossy else "observed",
                                 "reason": "semantic_loss" if lossy else None,
                                 "first_seen_ns": parent["entries"]["first_seen_ns"],
                                 "last_seen_ns": parent["entries"]["last_seen_ns"]}]
            doc["semantic_edges"] = [child]
            parent.update(semantics="unknown (per-edge summary withheld; see semantic children)",
                          mechanisms=None, operations=None)

        def child_mutation(edit):
            def mutate(s, doc, dash):
                semantic_child(s, doc, dash, lossy=True)
                edit(doc["semantic_edges"][0], doc)
            return mutate

        case("attested-instance-child", None, semantic_child)
        child_loss = case("attested-instance-child-lossy-history", None,
                          lambda s, d, dash: semantic_child(s, d, dash, lossy=True))
        loss_row = next((row for row in child_loss.rows
                         if row["cell"] == "P7" and row["check"] == "SEMANTICS-ATTESTED"), {})
        loss_disclosed = (loss_row.get("status") == "pass"
                          and all(text in loss_row.get("detail", "")
                                  for text in ("partial", "capture_stopped", "semantic_loss")))
        print(f"self-test {'ok  ' if loss_disclosed else 'FAIL'} attested-child-loss-disclosure")
        if not loss_disclosed:
            failures.append("attested-child-loss-disclosure")
        for name, edit in (
                ("wrong-caller", lambda child, doc: child.update(caller="c999")),
                ("wrong-module", lambda child, doc: child.update(module="m999")),
                ("missing-instance", lambda child, doc: doc.update(instances=[])),
                ("wrong-instance", lambda child, doc: child.update(instance="i999")),
                ("instance-owner", lambda child, doc: doc["instances"][0].update(caller="c999")),
                ("missing-child", lambda child, doc: doc.update(semantic_edges=[])),
                ("duplicate-child", lambda child, doc: doc["semantic_edges"].append(_deep(child))),
                ("duplicate-instance", lambda child, doc: doc["instances"].append(_deep(doc["instances"][0]))),
                ("unknown", lambda child, doc: child.update(semantics="unknown (semantic capture withheld)")),
                ("missing-operations", lambda child, doc: child.update(operations=None)),
                ("invalid-operation-count", lambda child, doc: child["operations"].update(calls=True)),
                ("missing-returns", lambda child, doc: child["api_returns"].update(count=None)),
                ("wrong-return-unit", lambda child, doc: child["api_returns"].update(unit="api_entries")),
                ("wrong-operation", lambda child, doc: child["mechanisms"][0].update(operations=["decrypt"])),
                ("extra-operation", lambda child, doc: child["mechanisms"][0].update(operations=["digest", "decrypt"])),
                ("missing-mechanism", lambda child, doc: child["mechanisms"].pop()),
                ("extra-mechanism", lambda child, doc: child["mechanisms"].append(
                    dict(_deep(child["mechanisms"][0]), mechanism=0x80000001))),
                ("duplicate-mechanism", lambda child, doc: child["mechanisms"].append(_deep(child["mechanisms"][0]))),
                ("physical-count-copy", lambda child, doc: child["entries"].update(count=48, observation="observed")),
                ("missing-coverage", lambda child, doc: child.pop("coverage")),
                ("invalid-loss-type", lambda child, doc: child["coverage"].update(lossy=1)),
                ("hidden-loss", lambda child, doc: child["coverage"].update(lossy=False)),
                ("missing-loss-reasons", lambda child, doc: child["coverage"].update(reasons=[])),
                ("unknown-parent", lambda child, doc: _edge(doc, child["caller"], child["module"]).update(
                    semantics="unknown (semantic capture withheld)"))):
            case("attested-child-" + name, "SEMANTICS-ATTESTED", child_mutation(edit))

        def split_children(child, doc):
            sibling = _deep(child)
            sibling["instance"] = "i1"
            sibling["mechanisms"] = child["mechanisms"][2:]
            child["mechanisms"] = child["mechanisms"][:2]
            doc["semantic_edges"].append(sibling)
            doc["instances"].append(dict(_deep(doc["instances"][0]), id="i1"))
        case("attested-child-no-sibling-merging", "SEMANTICS-ATTESTED", child_mutation(split_children))

        # Malformed gaps must produce a named oracle input failure instead of
        # escaping from one of the many consumers as a Python exception.
        for name, malformed in (("null", None), ("scalar", "not-a-list"),
                                ("scalar-element", ["not-an-object"])):
            case("gaps-input-" + name, "DOC-INPUT",
                 lambda s, d, dash, malformed=malformed: (
                     d.update(gaps=malformed), {"events": s.events(s.doc)})[1])
        from types import SimpleNamespace
        empty_view = SimpleNamespace(doc={"gaps": []})
        missing_view = SimpleNamespace(doc={})
        healthy_view = SimpleNamespace(doc={"gaps": [
            {"subject": "endpoint attach failed", "module": "m", "caller": "c"},
            {"subject": "demoted count placed", "module": "m", "caller": "c"}]})
        edge = {"module": "m", "caller": "c"}
        controls_ok = (not has_partial_attach(empty_view, edge)
                       and not has_demoted_edge(empty_view, edge)
                       and not has_partial_attach(missing_view, edge)
                       and not has_demoted_edge(missing_view, edge)
                       and has_partial_attach(healthy_view, edge)
                       and has_demoted_edge(healthy_view, edge))
        print(f"self-test {'ok  ' if controls_ok else 'FAIL'} gaps-input-healthy-controls")
        if not controls_ok:
            failures.append("gaps-input-healthy-controls")
        # Production identity lines (`{label} [{id}] -> {label} [{id}]`, an
        # optional `> ` promotion cursor, labels truncated with `...` before
        # the always-reserved bracketed reference) must parse to their edge.
        frame_items = {"mapping": "mapped", "presence": "mapped", "capture": "armed",
                       "activity": "quiet", "entries": "0", "semantics": "unknown"}
        frame_plain = frame_edges(["/wl/bin/ledger [c4] -> /wl/cells/a.so [m0]",
                                   "  mapping mapped | presence mapped | capture armed | "
                                   "activity quiet | entries 0 | semantics unknown"])
        frame_selected = frame_edges(["> /wl/bin/ledger [c4] -> /wl/cells/a.so [m0]"])
        frame_truncated = frame_edges(["/wl/bin/ledg... [c4] -> /wl/cells/a... [m0]"])
        frame_prod_ok = (frame_plain == {("c4", "m0"): {"pid": None, "items": frame_items}}
                         and set(frame_selected) == {("c4", "m0")}
                         and set(frame_truncated) == {("c4", "m0")})
        print(f"self-test {'ok  ' if frame_prod_ok else 'FAIL'} frame-production-identity-lines")
        if not frame_prod_ok:
            failures.append("frame-production-identity-lines")

        # --- passing runs -------------------------------------------------------
        res = case("native-pass", None)
        if not any(r["status"] == "unbound" for r in res.rows):
            failures.append("native-pass-exercises-unbound")
        if not any(r["check"] == "AGREE-EDGE-EVENTS" and r["status"] == "pass" for r in res.rows):
            failures.append("native-pass-exercises-edge-events")
        if not any(r["check"] == "IDLE-NOT-POSITIVE" and r["run"] == "dashboard" for r in res.rows):
            failures.append("native-pass-exercises-idle-dashboard")
        if not any(r["check"] == "DASH-TOTALS" and r["status"] == "pass" for r in res.rows):
            failures.append("native-pass-dash-totals-not-skipped")
        res = case("scan-nonqualifying", EXIT["nonqualifying"], lane="scan")
        if res.failed() or not any(r["status"] == "absent" for r in res.rows):
            failures.append("scan-absent-rows")
        # --- capture window -----------------------------------------------------
        def dash_positive(s, d, dash):
            e = _edge(dash, s.dash_ids["P1"], s.mid["A"])
            e["entries"]["coverage"].update(state="witnessed", first_ns=s.dash_start + 5 * MS, since_ns=None)
        case("idle-cell-positive-in-later-run", "IDLE-NOT-POSITIVE", dash_positive)

        def before_start(s, d, dash):
            e = _edge(d, cid(s, "P2"), s.mid["B"])
            d["observation"]["started_ns"] = positive_first_ns(e) + MS
        case("positive-before-capture-start", "POSITIVE-IN-WINDOW", before_start)
        # --- binding --------------------------------------------------------------
        def exec_merged(s, d, dash):
            gone = {cid(s, "P5", g) for g in (1, 2)}
            d["callers"] = [c for c in d["callers"] if c["id"] not in gone]
            d["edges"] = [e for e in d["edges"] if e["caller"] not in gone]
            d["gaps"].append({"caller": None, "module": s.mid["A"], "pid": None,
                              "subject": "used by an unidentified caller image", "reason": "x", "budget": None, "repeats": 1})
        case("exec-merged-plus-gap", "EXEC-SPLIT", exec_merged)

        def all_optional_lost(s, d, dash):
            gone = {v for k, v in s.ids.items() if k[0] in ("P4",)}
            d["callers"] = [c for c in d["callers"] if c["id"] not in gone]
            d["edges"] = [e for e in d["edges"] if e["caller"] not in gone]
            for _ in range(2):
                d["gaps"].append({"caller": None, "module": s.mid["A"], "pid": None,
                                  "subject": "used by an unidentified caller image", "reason": "x", "budget": None, "repeats": 1})
        case("optional-cell-all-unbound", "RETAINED", all_optional_lost)

        def p4_pid_gaps(s, d, dash):
            gone = {v for k, v in s.ids.items() if k[0] == "P4"}
            pids = [k[1] for k in s.ids if k[0] == "P4"]
            d["callers"] = [c for c in d["callers"] if c["id"] not in gone]
            d["edges"] = [e for e in d["edges"] if e["caller"] not in gone]
            for pid in pids:
                d["gaps"].append({"caller": None, "module": s.mid["A"], "pid": pid,
                                  "subject": "used by an unidentified caller image", "reason": "x", "budget": None, "repeats": 1})
        case("optional-cell-no-bound-instance", "BOUND-INSTANCE", p4_pid_gaps)

        # --- R-C51-1/-2: count-covered unbound rows (controller 2026-10-03) ---
        def counted(s, d, rows, at=None):
            """The system stream with `rows` ({module, reason, rows}) on its last
            pass marker, committed at `at` (default: the run's end)."""
            ev = s.events(d)
            for e in ev:
                if e["kind"] in ("pass_committed", "ended"):
                    e["at_ns"] = (at if at is not None else s.run_end) + e["seq"]
            next(e for e in ev if e["kind"] == "pass_committed")["event"]["unbound_rows"] = rows
            return {"events": ev}

        def drop(s, d, cell, gens=(0,)):
            gone = {v for k, v in s.ids.items() if k[0] == cell and k[2] in gens}
            d["callers"] = [c for c in d["callers"] if c["id"] not in gone]
            d["edges"] = [e for e in d["edges"] if e["caller"] not in gone]

        def pidless(s, d):
            d["gaps"].append({"caller": None, "module": s.mid["A"], "pid": None, "repeats": 1,
                              "subject": "used by an unidentified caller image", "reason": "x", "budget": None})

        def p4_counted(n, at=None):
            def mutate(s, d, dash):
                drop(s, d, "P4")
                pidless(s, d)
                return counted(s, d, [{"module": s.mid["A"], "reason": "no_live_caller", "rows": n}], at)
            return mutate
        res = case("short-lived-count-covered", None, p4_counted(2))
        if not any(r["cell"] == "P4" and r["status"] == "unbound" for r in res.rows):
            failures.append("short-lived-count-covered-exercised")
        case("short-lived-count-short", "RETAINED", p4_counted(1))
        case("short-lived-count-before-use", "RETAINED", p4_counted(2, at=T0 + 100))

        def p4_wrong_reason(s, d, dash):
            drop(s, d, "P4")
            pidless(s, d)
            return counted(s, d, [{"module": s.mid["A"], "reason": "lifecycle_loss", "rows": 2}])
        case("short-lived-count-other-reason", "RETAINED", p4_wrong_reason)

        def p4_no_gap(s, d, dash):
            drop(s, d, "P4")
            return counted(s, d, [{"module": s.mid["A"], "reason": "no_live_caller", "rows": 2}])
        case("short-lived-count-without-pidless-gap", "RETAINED", p4_no_gap)

        def p4_module_statement(reason):
            def mutate(s, d, dash):
                drop(s, d, "P4")
                m = next(m for m in d["modules"] if m["id"] == s.mid["A"])
                m["unbound_use"] = {"first_ns": T0, "rows": 2, "reasons": {reason: 2}, "entries": 2,
                                    "images": 1, "images_saturated": False,
                                    "pids": [{"pid_host": 7, "first_call_ns": T0}], "pids_dropped": 0}
                return counted(s, d, [{"module": s.mid["A"], "reason": "no_live_caller", "rows": 2}])
            return mutate
        def p4_module_statement_retained(suppressed):
            inner = p4_module_statement("no_live_caller")

            def mutate(s, d, dash):
                d["gaps_suppressed"] = suppressed
                return inner(s, d, dash)
            return mutate
        case("short-lived-count-module-statement", None, p4_module_statement_retained(3))
        case("short-lived-count-module-statement-other-reason", "RETAINED", p4_module_statement("lifecycle_loss"))
        # Review L-5: without proven gap suppression the gap itself is required.
        case("short-lived-count-module-statement-unsuppressed", "RETAINED", p4_module_statement_retained(0))

        # Review M-1: an image whose caller was admitted and live before its
        # first call must bind; count coverage never excuses it.
        def admitted_live_counted(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"]["coverage"].update(state="unknown", first_ns=None, since_ns=None, reason="not_attached",
                                                lossy=None)
            e["entries"]["observation"] = "unknown (usage observation unavailable)"
            caller = next(c for c in d["callers"] if c["id"] == cid(s, "P1"))
            first = min(u[0] for c, _p, _s, _g, _e, _sp, uses in s.images if c == "P1" for u in uses.values())
            caller["first_seen_ns"] = first - MS
            pidless(s, d)
            return counted(s, d, [{"module": s.mid["A"], "reason": "no_live_caller", "rows": 1}])
        case("admitted-live-caller-counted", "USED-POSITIVE", admitted_live_counted)


        def p5_counted(n):
            def mutate(s, d, dash):
                drop(s, d, "P5", gens=(1, 2))
                pidless(s, d)
                return counted(s, d, [{"module": s.mid["A"], "reason": "no_live_caller", "rows": n}])
            return mutate
        case("exec-images-count-covered", None, p5_counted(2))
        case("exec-images-count-short", "EXEC-SPLIT", p5_counted(1))

        # Rule 4 (native_binding.rs): an exec-chain image's row may stay
        # unbound as exec_after_admission; the oracle counts it. Without the
        # exec-reason rule this case fails EXEC-SPLIT like count-short.
        def p5_exec_reason(s, d, dash):
            drop(s, d, "P5", gens=(1, 2))
            pidless(s, d)
            return counted(s, d, [{"module": s.mid["A"], "reason": "exec_after_admission", "rows": 2}])
        res = case("exec-chain-count-exec-reason", None, p5_exec_reason)
        if not any(r["cell"] == "P5" and r["status"] == "unbound" and "exec_after_admission" in r["detail"]
                   for r in res.rows):
            failures.append("exec-chain-count-exec-reason-exercised")

        # Exec reasons are exec-chain-only: a short-lived image cannot claim
        # them, so its no_live_caller rows are not stolen (L-4).
        def p4_exec_reason(s, d, dash):
            drop(s, d, "P4")
            pidless(s, d)
            return counted(s, d, [{"module": s.mid["A"], "reason": "exec_after_admission", "rows": 2}])
        case("short-lived-count-exec-reason-rejected", "RETAINED", p4_exec_reason)

        def p1_preadmission(n, admitted_early=False):
            def mutate(s, d, dash):
                e = _edge(d, cid(s, "P1"), s.mid["A"])
                e["entries"]["coverage"].update(state="unknown", first_ns=None, since_ns=None,
                                                reason="use_before_admission", lossy=None)
                e["entries"]["observation"] = "unknown (usage observation unavailable)"
                caller = next(c for c in d["callers"] if c["id"] == cid(s, "P1"))
                first = min(u[0] for c, _p, _s, _g, _e, _sp, uses in s.images if c == "P1" for u in uses.values())
                caller["first_seen_ns"] = first - MS if admitted_early else first + MS
                pidless(s, d)
                rows = [{"module": s.mid["A"], "reason": "before_admission", "rows": n}] if n else []
                return counted(s, d, rows)
            return mutate
        res = case("use-before-admission-counted", None, p1_preadmission(1))
        if not any(r["cell"] == "P1" and r["status"] == "unbound" for r in res.rows):
            failures.append("use-before-admission-exercised")
        case("use-before-admission-uncounted", "USED-POSITIVE", p1_preadmission(0))
        case("use-before-admission-but-admitted-first", "USED-POSITIVE", p1_preadmission(1, admitted_early=True))

        # Review L-4: a pre-admission image prefers a before_admission row,
        # so the no_live_caller rows stay for the short-lived images.
        def preadmission_and_short_lived(s, d, dash):
            drop(s, d, "P4")
            kw = p1_preadmission(1)(s, d, dash)
            ev = kw["events"]
            marker = next(e for e in ev if e["kind"] == "pass_committed")["event"]
            marker["unbound_rows"] = [{"module": s.mid["A"], "reason": "no_live_caller", "rows": 2},
                                      {"module": s.mid["A"], "reason": "before_admission", "rows": 1}]
            return kw
        case("preadmission-prefers-its-own-reason", None, preadmission_and_short_lived)

        # A native run whose every edge reads unknown (lifecycle loss, use
        # before admission) is still the native lane: it states it, and its
        # reasons are native-only.
        def all_unknown(stated, reason):
            def mutate(s, d, dash):
                for e in d["edges"]:
                    e["entries"]["coverage"].update(state="unknown", since_ns=None, until_ns=None, first_ns=None,
                                                    lossy=None, reason=reason, detail=None)
                    e["entries"].update(count=0, first_seen_ns=None, last_seen_ns=None,
                                        observation="unknown (usage observation unavailable)")
                    e.update(semantics="unknown (semantic capture withheld)", mechanisms=None, operations=None)
                d["observation"]["usage_feed"] = False
                for c in d["callers"]:
                    c["image"]["authority"] = "scan_pinned"
                if stated:
                    d["observation"]["lane"] = stated
            return mutate

        def lane_row(res):
            return next((r for r in res.rows if r["run"] == "system" and r["check"] == "LANE"), {})
        for name, stated, reason, want in (("all-unknown-stated-native", "native", "not_admitted", "pass"),
                                           ("all-unknown-loss-unstated", None, "loss", "pass"),
                                           ("all-unknown-uncounted-unstated", None, "uncounted", "pass"),
                                           ("all-unknown-scan-only-unstated", None, "scan_only", "fail"),
                                           ("stated-native-with-scan-only-edges", "native", "scan_only", "fail")):
            counter[0] += 1
            synth = Synth("native", None)
            doc, dash = _deep(synth.doc), _deep(synth.dash_doc)
            all_unknown(stated, reason)(synth, doc, dash)
            res = oracle(synth.write(os.path.join(tmp, f"{counter[0]:02d}-{name}"), doc=doc, dash_doc=dash))
            ok = lane_row(res).get("status") == want
            print(f"self-test {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": LANE {lane_row(res)}"))
            if not ok:
                failures.append(name)

        def exec_cross(s, d, dash):
            g0, g1 = _edge(d, cid(s, "P5", 0), s.mid["A"]), _edge(d, cid(s, "P5", 1), s.mid["A"])
            g1["entries"]["first_seen_ns"] = g0["entries"]["first_seen_ns"]
        case("exec-cross-attribution", "NO-CROSS-ATTRIBUTION", exec_cross)
        case("watched-on-used", "USED-NOT-WATCHED", lambda s, d, dash: _edge(d, cid(s, "P2"), s.mid["B"])["entries"]
             ["coverage"].update(state=WATCH_STATE, since_ns=T0, first_ns=None, lossy=None))

        def cross(s, d, dash):
            e = _deep(_edge(d, cid(s, "P2"), s.mid["B"]))
            e["caller"] = cid(s, "P1")
            d["edges"].append(e)
        case("cross-provider", "NO-CROSS-ATTRIBUTION", cross)
        case("p3-used", "IDLE-NOT-POSITIVE", lambda s, d, dash: _edge(d, cid(s, "P3"), s.mid["C"])["entries"]
             ["coverage"].update(state="witnessed", first_ns=T0 + 5, since_ns=None))

        def foreign(s, d, dash):
            d["callers"].append(s.caller("c999", 99999, 1, 0, "/usr/bin/x", True, "mapped", T0, s.run_end, False))
            for role in ("B", "C"):
                e = _deep(_edge(d, cid(s, "P2"), s.mid["B"]))
                e.update(caller="c999", module=s.mid[role])
                d["edges"].append(e)
            return {"events": s.events(d, True)}
        case("foreign-positive-private", "FOREIGN-POSITIVE", foreign)
        case("never-called-positive", "NEVER-CALLED-POSITIVE", foreign)
        # --- coverage / semantics -------------------------------------------------------
        def semantics_b(s, d, dash):
            e = _edge(d, cid(s, "P2"), s.mid["B"])
            e["semantics"] = "partial"
        case("unattested-semantics-label", "SEMANTICS-WITHHELD", semantics_b)
        case("count-outside-window", "COUNT-WINDOW",
             lambda s, d, dash: _edge(d, cid(s, "P1"), s.mid["A"])["entries"].update(count=10_000))

        def lossy(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"]["count"] = 1
            e["entries"]["coverage"]["lossy"] = True
        case("lossy-without-loss-gap", "COUNT-LOSSY", lossy)
        case("attested-only-witnessed", "COVERAGE-ALLOWED", lambda s, d, dash: _edge(d, cid(s, "P1"), s.mid["A"])
             ["entries"]["coverage"].update(state="witnessed", first_ns=_edge(d, cid(s, "P1"), s.mid["A"])
                                            ["entries"]["first_seen_ns"], since_ns=None, lossy=None))

        def no_cov(s, d, dash):
            for e in d["edges"]:
                del e["entries"]["coverage"]
        case("coverage-key-missing", "COVERAGE-SHAPE", no_cov)

        def six_keys(s, d, dash):
            for e in d["edges"]:
                del e["entries"]["coverage"]["until_ns"]
        case("coverage-six-keys-pre-c3", "COVERAGE-SHAPE", six_keys)

        def until_before_since(s, d, dash):
            cov = _edge(d, cid(s, "P3"), s.mid["C"])["entries"]["coverage"]
            cov["until_ns"] = cov["since_ns"]
        case("coverage-until-not-after-since", "COVERAGE-SHAPE", until_before_since)

        def earlier_calls(**instants):
            def put(s, d, dash):
                _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["coverage"].update(instants)
            return put
        case("coverage-calls-missing", None, earlier_calls(uncounted_before_ns=T0))
        case("coverage-calls-may-be-missing", None, earlier_calls(maybe_uncounted_before_ns=T0))
        case("coverage-calls-missing-and-may-be", "COVERAGE-SHAPE",
             earlier_calls(uncounted_before_ns=T0, maybe_uncounted_before_ns=T0))
        case("coverage-calls-missing-true", "COVERAGE-SHAPE", earlier_calls(uncounted_before_ns=True))

        # v0.7.0 PID exit: a counted feed whose sole loss cause is a clean
        # PID-target exit carries lossy True with detail "the PID target
        # exited" (src/inventory/mod.rs coverage_json). Any other counted
        # detail, or the exit detail on an exact feed, is malformed.
        def counted_exit_detail(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"]["coverage"].update(lossy=True, detail="the PID target exited")
            d["gaps"].append({"caller": None, "module": None, "pid": None,
                              "subject": "native capture scope custody unproven",
                              "reason": "PID custody lost: the PID target exited",
                              "budget": None, "repeats": 1})
        case("counted-exit-detail", None, counted_exit_detail)

        def counted_exit_detail_exact(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"]["coverage"].update(detail="the PID target exited")
        case("counted-exit-detail-lossy-false", "COVERAGE-SHAPE", counted_exit_detail_exact)

        def counted_other_detail(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"]["coverage"].update(lossy=True, detail="something else")
            d["gaps"].append({"caller": None, "module": None, "pid": None,
                              "subject": "native count refresh loss",
                              "reason": "count refresh lookup failed",
                              "budget": None, "repeats": 1})
        case("counted-other-detail", "COVERAGE-SHAPE", counted_other_detail)

        def watch_ending_before_use(until_offset):
            def mutate(s, d, dash):
                e = _edge(d, cid(s, "P2"), s.mid["B"])
                first = positive_first_ns(e)
                until = None if until_offset is None else first + until_offset
                e["entries"]["coverage"].update(state=WATCH_STATE, since_ns=T0, until_ns=until, first_ns=None,
                                                lossy=None)
            return mutate
        # A frozen watch that ended before the ledgered use claims nothing about it ...
        res = case("watch-until-before-use", "USED-POSITIVE", watch_ending_before_use(-50 * MS))
        if any(r["check"] == "USED-NOT-WATCHED" and r["status"] == "fail" for r in res.rows):
            failures.append("watch-until-before-use-judged-past-until")
        # ... while the same watch reaching over the use is a false "no use".
        case("watch-until-after-use", "USED-NOT-WATCHED", watch_ending_before_use(+50 * MS))

        # C5.2 M-2: a frozen watch (until_ns set: capture stop, or a custody loss
        # before it) is a fact about since..until, so it renders `watch ended`,
        # never `armed`.
        def freeze(doc, caller, module):
            cov = _edge(doc, caller, module)["entries"]["coverage"]
            cov["until_ns"] = cov["since_ns"] + 10 * MS

        def frozen_ended(s, d, dash):
            freeze(d, cid(s, "P3"), s.mid["C"])
            freeze(dash, s.dash_ids["P3"], s.mid["C"])
        res = case("frozen-watch-capture-ended", None, frozen_ended)
        if not any(r["check"] == "AGREE-EDGE-EVENTS" and r["status"] == "pass" for r in res.rows):
            failures.append("frozen-watch-edge-events-not-compared")

        def frozen_armed_event(s, d, dash):
            freeze(d, cid(s, "P3"), s.mid["C"])
            ev = s.events(d, True)
            for row in ev:
                if row["kind"] == "edge_observed" and row["event"]["entries"]["coverage"].get("until_ns"):
                    row["event"]["capture"] = CAPTURE["armed"]
            return {"events": ev}
        case("frozen-watch-event-armed", "AGREE-EDGE-EVENTS", frozen_armed_event)

        def frozen_armed_frame(s, d, dash):
            freeze(dash, s.dash_ids["P3"], s.mid["C"])
            frames = s.frames(dash)
            ended = f"capture {expected_capture({}, {}, _edge(dash, s.dash_ids['P3'], s.mid['C']))} |".encode()
            return {"frames": frames.replace(ended, f"capture {CAPTURE['armed']} |".encode())}
        case("frozen-watch-frame-armed", "DASH-EDGE-LABELS", frozen_armed_frame)

        # C5.2 review fix 2: a frozen watch is never quiet now, and its zero is
        # no current fact (`?`); the interval survives in entries.coverage.
        def frozen_frame_claims(old_item):
            def mutate(s, d, dash):
                freeze(dash, s.dash_ids["P3"], s.mid["C"])
                edge = _edge(dash, s.dash_ids["P3"], s.mid["C"])
                frames = s.frames(dash)
                item, value = old_item
                now = {"activity": expected_activity_base(edge),
                       "entries": expected_entries_display(edge)}
                items = f"capture {expected_capture({}, {}, edge)} | activity {now['activity']} | " \
                        f"entries {now['entries']} |"
                assert items.encode() in frames
                claimed = items.replace(f"{item} {now[item]} |", f"{item} {value} |")
                return {"frames": frames.replace(items.encode(), claimed.encode())}
            return mutate
        case("frozen-watch-frame-quiet", "DASH-EDGE-LABELS", frozen_frame_claims(("activity", ACTIVITY["quiet"])))
        case("frozen-watch-frame-zero", "DASH-EDGE-LABELS", frozen_frame_claims(("entries", "0")))

        def restamp_merged(out):
            # Spliced sweep records carry their own stream's stamps;
            # restamp them to the merged order so cross-edge clocks stay
            # sane (round 2: EDGE-CLOCK judges global sequence order).
            last = None
            for r in out:
                if r["kind"] != "edge_observed":
                    continue
                if last is not None and r["at_ns"] < last:
                    r["at_ns"] = last
                last = r["at_ns"]

        # A frame rendered before the stop that froze the watches: the
        # snapshot is frozen, the frame shows the then-ongoing watches as
        # armed/quiet/0, and the stream carries the ongoing records before
        # the frame's pass marker plus the frozen sweep after it. The frame
        # is compared with the edge state at its own pass, so this passes;
        # without the as-of rule it fails DASH-EDGE-LABELS on every edge.
        def dash_frame_before_freeze(s, d, dash):
            live = _deep(dash)
            for e in dash["edges"]:
                cov = e["entries"]["coverage"]
                cov["until_ns"] = cov["since_ns"] + 10 * MS
            ev = s.events(live)
            frozen = [r for r in s.events(dash) if r["kind"] == "edge_observed"]
            at = next(i for i, r in enumerate(ev) if r["kind"] == "ended")
            out = [dict(r, seq=i) for i, r in enumerate(ev[:at] + frozen + ev[at:])]
            restamp_merged(out)
            next(e for e in out if e["kind"] == "ended")["event"]["edge_events"] = len(frozen)
            return {"frames": s.frames(live), "dash_events": out}
        case("dashboard-frame-before-freeze", None, dash_frame_before_freeze)

        # DR-LIVE-LABEL-LAG: a frame rendered while a first-use row was
        # pending shows the then-unknown edge as `coverage lost` /
        # `unknown` / `?`, and the stream carries the pending record
        # before the frame's pass marker plus the decided sweep after it.
        # The fixed read passes; a frame that claims quiet/0 over the
        # pending row — the pre-fix product read — fails DASH-EDGE-LABELS.
        def dash_frame_pending_unknown(s, d, dash):
            live = _deep(dash)
            pending = _edge(live, s.dash_ids["P1"], s.mid["A"])
            pending["entries"]["coverage"].update(
                state=UNKNOWN_STATE, since_ns=None, reason=PENDING_FIRST_USE_REASON)
            pending["entries"]["observation"] = "unknown (usage observation unavailable)"
            ev = s.events(live)
            decided = [r for r in s.events(dash) if r["kind"] == "edge_observed"]
            at = next(i for i, r in enumerate(ev) if r["kind"] == "ended")
            out = [dict(r, seq=i) for i, r in enumerate(ev[:at] + decided + ev[at:])]
            restamp_merged(out)
            next(e for e in out if e["kind"] == "ended")["event"]["edge_events"] = len(decided)
            return {"frames": s.frames(live), "dash_events": out}
        case("dashboard-frame-pending-unknown", None, dash_frame_pending_unknown)

        def dash_frame_quiet_over_pending(s, d, dash):
            return dict(dash_frame_pending_unknown(s, d, dash), frames=s.frames(dash))
        case("dashboard-frame-quiet-over-pending", "DASH-EDGE-LABELS", dash_frame_quiet_over_pending)

        def frozen_quiet_event(s, d, dash):
            freeze(d, cid(s, "P3"), s.mid["C"])
            ev = s.events(d, True)
            for row in ev:
                if row["kind"] == "edge_observed" and row["event"]["entries"]["coverage"].get("until_ns"):
                    row["event"]["activity"] = ACTIVITY["quiet"]
            return {"events": ev}
        case("frozen-watch-event-quiet", "EDGE-ACTIVITY", frozen_quiet_event)

        def empty(s, d, dash):
            d["callers"], d["edges"], d["modules"] = [], [], []
        case("empty-document", "PROV-RESOLVE", empty)
        case("empty-document-scan", "PROV-RESOLVE", empty, lane="scan")

        def merged_copies(s, d, dash):
            for m in d["modules"]:
                if m["id"] == s.mid["B"]:
                    m["identity"]["inode"] = s.providers["A"]["ino"]
                    m["paths"] = [s.providers["A"]["path"]]
        case("copies-merged", "PROV-RESOLVE", merged_copies)
        # --- stream agreement --------------------------------------------------------------
        def gaps(s, d, dash):
            return {"events": [e for e in s.events(d, True) if e["kind"] != "gap_recorded"]}
        case("jsonl-gap-mismatch", "AGREE-GAPS", gaps)

        def repeats_mismatch(s, d, dash):
            d["gaps"][0]["repeats"] = 3  # snapshot says 3; the stream carries no gap_repeated
            return {"events": s.events(dict(d, gaps=[dict(g, repeats=1) for g in d["gaps"]]), True)}
        case("jsonl-gap-repeats-mismatch", "AGREE-GAPS", repeats_mismatch)

        def gap_repeats_replay(s, d, dash):
            d["gaps"].append({"caller": None, "module": s.mid["A"], "pid": None,
                              "subject": "second", "reason": "x", "budget": None, "repeats": 5})
            d["gaps"][0]["repeats"] = 3
        case("jsonl-gap-repeats-replay-positive", None, gap_repeats_replay)

        def _renumber(rows):
            return [dict(r, seq=i) for i, r in enumerate(rows)]

        def repeats_bad_index(s, d, dash):
            d["gaps"][0]["repeats"] = 3
            rows = s.events(d, True)
            for r in rows:
                if r["kind"] == "gap_repeated":
                    r["event"]["index"] = 99
            return {"events": rows}
        case("jsonl-gap-repeated-bad-index", "AGREE-GAPS", repeats_bad_index)

        def repeats_out_of_order(s, d, dash):
            d["gaps"][0]["repeats"] = 3
            rows = s.events(d, True)
            at = next(i for i, r in enumerate(rows) if r["kind"] == "gap_repeated")
            first = next(i for i, r in enumerate(rows) if r["kind"] == "gap_recorded")
            rows.insert(first, rows.pop(at))
            return {"events": _renumber(rows)}
        case("jsonl-gap-repeated-before-recorded", "AGREE-GAPS", repeats_out_of_order)

        def callers_mismatch(s, d, dash):
            return {"events": [e for e in s.events(d, True)
                               if not (e["kind"] == "caller_event" and e["event"]["caller"] == "c0")]}
        case("jsonl-callers-mismatch", "AGREE-CALLERS", callers_mismatch)

        def retired_caller(s, d, dash, budget=1):
            # A lifetime caller minted, rendered and retired before the final
            # snapshot; it backs no edge or instance and has no ledger calls.
            gone = "c900"
            d["budgets"]["callers"].update(retired=budget, late_refused=0)
            extra = [("caller_event", {"event": "admitted", "caller": gone}),
                     ("caller_event", {"event": "retired", "caller": gone,
                                       "reason": "synthetic retirement"})]
            return {"events": s.events(d, True, extra)}
        # A rendered caller minted by the stream may be absent from the
        # final snapshot when budgets.callers.retired counts it.
        case("jsonl-callers-retired", None, retired_caller)
        # The same absence without the counted retirement is a mismatch.
        case("jsonl-callers-retired-unaccounted", "AGREE-CALLERS",
             lambda s, d, dash: retired_caller(s, d, dash, budget=0))

        def retired_on_instance(s, d, dash):
            # Item 7: a retired ID that still backs a final instance
            # row is a mismatch too.
            d.setdefault("instances", []).append({"id": "i9", "caller": "c900", "module": "m0",
                                  "state": "observed", "reason": None,
                                  "first_seen_ns": 1, "last_seen_ns": 2})
            return retired_caller(s, d, dash)
        case("jsonl-callers-retired-still-on-instance", "AGREE-CALLERS", retired_on_instance)

        def totals(s, d, dash):
            ev = s.events(d, True)
            next(e for e in ev if e["kind"] == "pass_committed")["event"]["totals"]["edges"] += 1
            return {"events": ev}
        case("jsonl-totals-mismatch", "AGREE-TOTALS", totals)

        def budgets(s, d, dash):
            ev = s.events(d, True)
            ev[-1]["event"]["budgets"] = {"callers": {"limit": 1}}
            return {"events": ev}
        case("jsonl-budgets-mismatch", "AGREE-BUDGETS", budgets)

        def edge_event(s, d, dash):
            ev = s.events(d, True)
            row = next(e for e in ev if e["kind"] == "edge_observed")
            row["event"]["entries"]["count"] += 5
            return {"events": ev}
        case("jsonl-edge-event-mismatch", "AGREE-EDGE-EVENTS", edge_event)

        def _edge_rows(ev):
            return [i for i, e in enumerate(ev) if e["kind"] == "edge_observed"]

        def _account(ev, extra):
            next(e for e in ev if e["kind"] == "pass_committed")["event"]["edge_events"] += extra
            return _renumber(ev)

        def edge_missing(s, d, dash):
            ev = s.events(d, True)
            ev.pop(_edge_rows(ev)[-1])
            return {"events": _account(ev, -1)}
        case("jsonl-edge-event-missing", "AGREE-EDGE-EVENTS", edge_missing)

        def retired_on_edge(s, d, dash):
            # Item 7: a retired ID that still backs a final edge is a
            # mismatch, even though its absence is counted. The edge is
            # appended after the events are built (the builder keys
            # derived states off snapshot callers), then given its own
            # record so only AGREE-CALLERS disagrees.
            gone = "c900"
            kw = retired_caller(s, d, dash)
            edge = _deep(d["edges"][0])
            edge["caller"] = gone
            d["edges"].append(edge)
            ev = kw["events"]
            model = next(e for e in ev if e["kind"] == "edge_observed")
            staged = _deep(model)
            staged["event"]["caller"] = gone
            at = next(i for i, e in enumerate(ev) if e["kind"] == "edge_observed")
            ev.insert(at + 1, staged)
            next(e for e in ev if e["kind"] == "pass_committed")["event"]["totals"]["edges"] += 1
            return {"events": _account(ev, +1)}
        case("jsonl-callers-retired-still-on-edge", "AGREE-CALLERS", retired_on_edge)

        def folded_edge(s, d, dash, folded=1):
            # A streamed edge_observed for a folded edge is absent from
            # the final snapshot while budgets.edges.folded counts it.
            gone = "c900"
            d["budgets"]["callers"].update(retired=1, late_refused=0)
            d["budgets"].setdefault("edges", {}).update(folded=folded)
            extra = [("caller_event", {"event": "admitted", "caller": gone}),
                     ("caller_event", {"event": "retired", "caller": gone,
                                       "reason": "synthetic retirement"})]
            ev = s.events(d, True, extra)
            model = next(e for e in ev if e["kind"] == "edge_observed")
            staged = _deep(model)
            staged["event"]["caller"] = gone
            at = next(i for i, e in enumerate(ev) if e["kind"] == "edge_observed")
            ev.insert(at + 1, staged)
            return {"events": _account(ev, +1)}
        case("jsonl-edge-folded-excused", None, folded_edge)
        def folded_edge_exact(s, d, dash, stale=0):
            # One clean, unrotated folded edge with its module departed
            # summary: the summary's edge count and entries sum must
            # match the folded edge's last record exactly. stale > 0
            # stages the credit-deferred shape — the stream's last
            # record behind the folded aggregate — which must fail.
            kw = folded_edge(s, d, dash)
            staged = next(e for e in kw["events"] if e["kind"] == "edge_observed"
                          and e["event"].get("caller") == "c900")
            count = staged["event"]["entries"]["count"]
            module = next(m for m in d["modules"] if m["id"] == staged["event"]["module"])
            module["departed_use"] = {"edges": 1,
                                      "entries": {"count": count + stale, "saturated": 0}}
            return kw
        case("jsonl-edge-folded-exact-count", None,
             lambda s, d, dash: folded_edge_exact(s, d, dash))
        case("jsonl-edge-folded-stale-count", "AGREE-EDGE-EVENTS",
             lambda s, d, dash: folded_edge_exact(s, d, dash, stale=5))
        def folded_edge_missing_stream(s, d, dash):
            # The folded edge's stream record is gone while its budget
            # and module aggregate stay: a silent terminal loss the
            # count comparison must catch, including zero events.
            kw = folded_edge_exact(s, d, dash)
            ev = [e for e in kw["events"]
                  if not (e["kind"] == "edge_observed" and e["event"].get("caller") == "c900")]
            return {"events": _account(ev, -1)}
        case("jsonl-edge-folded-missing-stream", "AGREE-EDGE-EVENTS",
             folded_edge_missing_stream)
        def folded_edge_saturated_sum(s, d, dash):
            # Two unsaturated folded edges whose exact sum overflows
            # u64: the producer saturates the aggregate (its saturated
            # flag counts only saturated inputs), so the oracle must
            # add saturating too.
            max64 = (1 << 64) - 1
            gone, gone2 = "c900", "c901"
            d["budgets"]["callers"].update(retired=2, late_refused=0)
            d["budgets"].setdefault("edges", {}).update(folded=2)
            extra = [("caller_event", {"event": "admitted", "caller": gone}),
                     ("caller_event", {"event": "retired", "caller": gone,
                                       "reason": "synthetic retirement"}),
                     ("caller_event", {"event": "admitted", "caller": gone2}),
                     ("caller_event", {"event": "retired", "caller": gone2,
                                       "reason": "synthetic retirement"})]
            ev = s.events(d, True, extra)
            model = next(e for e in ev if e["kind"] == "edge_observed")
            at = next(i for i, e in enumerate(ev) if e["kind"] == "edge_observed")
            first = _deep(model)
            first["event"]["caller"] = gone
            first["event"]["entries"]["count"] = max64 - 1
            second = _deep(model)
            second["event"]["caller"] = gone2
            second["event"]["entries"]["count"] = 3
            ev.insert(at + 1, first)
            ev.insert(at + 2, second)
            module = next(m for m in d["modules"] if m["id"] == model["event"]["module"])
            module["departed_use"] = {"edges": 2,
                                      "entries": {"count": max64, "saturated": 0}}
            return {"events": _account(ev, +2)}
        case("jsonl-edge-folded-saturated-sum", None,
             folded_edge_saturated_sum)
        def folded_edge_count_out_of_range(s, d, dash):
            # One folded edge whose streamed count exceeds u64::MAX
            # while its module aggregate sits at the max: the saturating
            # sum must not clip the invalid count into agreement.
            max64 = (1 << 64) - 1
            kw = folded_edge_exact(s, d, dash)
            staged = next(e for e in kw["events"] if e["kind"] == "edge_observed"
                          and e["event"].get("caller") == "c900")
            staged["event"]["entries"]["count"] = max64 + 1
            module = next(m for m in d["modules"] if m["id"] == staged["event"]["module"])
            module["departed_use"] = {"edges": 1,
                                      "entries": {"count": max64, "saturated": 0}}
            return kw
        case("jsonl-edge-folded-count-out-of-range", "AGREE-EDGE-EVENTS",
             folded_edge_count_out_of_range)
        def folded_edge_global_only(s, d, dash):
            # All edges folded with zero edge_observed records and no
            # module departed summary: only the global folded-budget
            # comparison can fire here.
            d["edges"] = []
            d["budgets"]["callers"].update(retired=1, late_refused=0)
            d["budgets"].setdefault("edges", {}).update(folded=1)
            extra = [("caller_event", {"event": "admitted", "caller": "c900"}),
                     ("caller_event", {"event": "retired", "caller": "c900",
                                       "reason": "synthetic retirement"})]
            return {"events": s.events(d, True, extra)}
        case("jsonl-edge-folded-global-only", "AGREE-EDGE-EVENTS",
             folded_edge_global_only)
        def folded_edge_module_only(s, d, dash):
            # Two folded edges on two modules with a correct global
            # total: one module's entries sum disagrees, so only the
            # module guard fires.
            gone, gone2 = "c900", "c901"
            d["budgets"]["callers"].update(retired=2, late_refused=0)
            d["budgets"].setdefault("edges", {}).update(folded=2)
            extra = [("caller_event", {"event": "admitted", "caller": gone}),
                     ("caller_event", {"event": "retired", "caller": gone,
                                       "reason": "synthetic retirement"}),
                     ("caller_event", {"event": "admitted", "caller": gone2}),
                     ("caller_event", {"event": "retired", "caller": gone2,
                                       "reason": "synthetic retirement"})]
            ev = s.events(d, True, extra)
            model = next(e for e in ev if e["kind"] == "edge_observed")
            at = next(i for i, e in enumerate(ev) if e["kind"] == "edge_observed")
            other = next(m for m in d["modules"] if m["id"] != model["event"]["module"])
            first = _deep(model)
            first["event"]["caller"] = gone
            second = _deep(model)
            second["event"]["caller"] = gone2
            second["event"]["module"] = other["id"]
            ev.insert(at + 1, first)
            ev.insert(at + 2, second)
            exact = next(m for m in d["modules"] if m["id"] == first["event"]["module"])
            exact["departed_use"] = {
                "edges": 1,
                "entries": {"count": first["event"]["entries"]["count"], "saturated": 0}}
            stale = next(m for m in d["modules"] if m["id"] == second["event"]["module"])
            stale["departed_use"] = {
                "edges": 1,
                "entries": {"count": second["event"]["entries"]["count"] + 5, "saturated": 0}}
            return {"events": _account(ev, +2)}
        case("jsonl-edge-folded-module-only", "AGREE-EDGE-EVENTS",
             folded_edge_module_only)
        zero_record_module = []
        def folded_edge_zero_record_module(s, d, dash):
            # One folded edge with an exact module summary (m0), plus a
            # second module (m1) carrying a positive departed summary
            # with zero matching stream records. The global total stays
            # correct, so only the module guard's seeding of
            # zero-record modules can fire — and it must name m1.
            gone = "c900"
            d["budgets"]["callers"].update(retired=1, late_refused=0)
            d["budgets"].setdefault("edges", {}).update(folded=1)
            extra = [("caller_event", {"event": "admitted", "caller": gone}),
                     ("caller_event", {"event": "retired", "caller": gone,
                                       "reason": "synthetic retirement"})]
            ev = s.events(d, True, extra)
            model = next(e for e in ev if e["kind"] == "edge_observed")
            at = next(i for i, e in enumerate(ev) if e["kind"] == "edge_observed")
            staged = _deep(model)
            staged["event"]["caller"] = gone
            ev.insert(at + 1, staged)
            exact = next(m for m in d["modules"] if m["id"] == staged["event"]["module"])
            exact["departed_use"] = {
                "edges": 1,
                "entries": {"count": staged["event"]["entries"]["count"], "saturated": 0}}
            other = next(m for m in d["modules"] if m["id"] != staged["event"]["module"])
            other["departed_use"] = {
                "edges": 1,
                "entries": {"count": 5, "saturated": 0}}
            zero_record_module.append(other["id"])
            return {"events": _account(ev, +1)}
        zero_record_res = case("jsonl-edge-folded-zero-record-module", "AGREE-EDGE-EVENTS",
                               folded_edge_zero_record_module)
        zero_record_details = [r["detail"] for r in zero_record_res.failed()] \
            if zero_record_res is not None else []
        zero_record_want = f"0 streamed folded edges for module {zero_record_module[0]}" \
            if zero_record_module else None
        if zero_record_want is None or not any(
                zero_record_want in detail for detail in zero_record_details):
            print(f"self-test FAIL jsonl-edge-folded-zero-record-module-diagnostic: "
                  f"want {zero_record_want!r} in {zero_record_details[:2]}")
            failures.append("jsonl-edge-folded-zero-record-module-diagnostic")
        else:
            print("self-test ok   jsonl-edge-folded-zero-record-module-diagnostic")
        case("jsonl-edge-folded-unaccounted", "AGREE-EDGE-EVENTS",
             lambda s, d, dash: folded_edge(s, d, dash, folded=0))
        case("jsonl-edge-folded-overcounted", "AGREE-EDGE-EVENTS",
             lambda s, d, dash: folded_edge(s, d, dash, folded=2))

        def edge_stale_then_exact(s, d, dash):
            ev = s.events(d, True)
            at = _edge_rows(ev)[0]
            stale = _deep(ev[at])
            stale["event"]["mapping"]["last_seen_ns"] -= 1
            stale["event"]["capture"] = CAPTURE["lost"]
            ev.insert(at, stale)
            return {"events": _account(ev, 1)}
        case("jsonl-edge-event-replay-positive", None, edge_stale_then_exact)

        def edge_stale_last(s, d, dash):
            ev = s.events(d, True)
            ev[_edge_rows(ev)[0]]["event"]["mapping"]["last_seen_ns"] -= 1
            return {"events": ev}
        case("jsonl-edge-event-stale-instant", "AGREE-EDGE-EVENTS", edge_stale_last)

        def edge_unaccounted(s, d, dash):
            ev = s.events(d, True)
            ev[-1]["event"]["edge_events"] = 1
            return {"events": ev}
        case("jsonl-edge-event-accounting", "AGREE-EDGE-EVENTS", edge_unaccounted)

        def edge_presence(s, d, dash):
            ev = s.events(d, True)
            ev[_edge_rows(ev)[0]]["event"]["presence"] = "attached"
            return {"events": ev}
        case("jsonl-edge-event-presence", "AGREE-EDGE-EVENTS", edge_presence)

        # Presence derivation, every branch and its precedence (Presence::for_edge).
        live = {"mapping": {"state": MAPPING_LIVE}}
        for caller_lc, module_lc, edge, want in (
                ("mapped", "mapped", live, "mapped"),
                ("exited", "unloaded", live, "process exited"),
                ("exec_retired", "unloaded", live, "unloaded"),
                ("mapped", "unloaded", live, "unloaded"),
                ("mapped", "mapped", {"mapping": {"state": "uncertain"}}, "unknown"),
                ("exec_retired", "mapped", live, "unknown"),
                ("mapped", "unknown", live, "unknown")):
            got = expected_presence({"lifecycle": caller_lc}, {"lifecycle": module_lc}, edge)
            if got != want:
                failures.append(f"presence-{caller_lc}-{module_lc}-{edge['mapping']['state']}")

        # Uncounted derivations (C4: they fall out of the Unknown mapping).
        def _counted(last):
            return {"mapping": {"state": MAPPING_LIVE}, "operations": None,
                    "entries": {"count": 5, "last_seen_ns": last, "observation": "observed",
                                "coverage": {"state": "counted", "since_ns": T0, "until_ns": None, "first_ns": None,
                                             "lossy": False, "reason": None, "detail": None,
                                             **dict.fromkeys(EARLIER_CALLS_KEYS)}}}

        # (Choice 3 re-ruled: activity is per-pass; the window survives
        # only in the dashboard display, which self-test frames cover.)
        unc = _counted(None)
        unc["entries"].update(count=0, observation="unknown (usage observation unavailable)")
        unc["entries"]["coverage"].update(state=UNKNOWN_STATE, reason=UNCOUNTED_REASON,
                                          detail="CALLER_EVIDENCE[2] PairInsertFailure showed 1 failed pair insert(s)")
        endpoints = ({"retired": False, "lifecycle": "mapped"},
                     {"admission": {"state": "admitted"}, "lifecycle": "mapped"})
        if expected_capture(*endpoints, unc) != CAPTURE["lost"]:
            failures.append("uncounted-capture-derivation")
        if expected_activity_base(unc) != ACTIVITY["uncovered"]:
            failures.append("uncounted-activity-derivation")
        if expected_entries_display(unc) != "?":
            failures.append("uncounted-entries-derivation")
        # Bucket boundaries (EdgeClass): 0, 1, 2-3, 4-7, 8-15, ...
        for count, want in ((0, 0), (1, 1), (2, 2), (3, 2), (4, 3), (7, 3), (8, 4), (37, 6)):
            if count_bucket(count) != want:
                failures.append(f"bucket-{count}")

        def edge_presence_wrong_label(s, d, dash):
            ev = s.events(d, True)
            row = ev[_edge_rows(ev)[0]]["event"]
            row["presence"] = PRESENCE["unloaded"] if row["presence"] == PRESENCE["mapped"] else PRESENCE["mapped"]
            return {"events": ev}
        case("jsonl-edge-event-presence-wrong-label", "AGREE-EDGE-EVENTS", edge_presence_wrong_label)

        def split_markers(at_rows, first_count, last_count):
            """Insert an earlier pass marker after `at_rows` edge records,
            stating `first_count`; the real marker then states `last_count`."""
            def mutate(s, d, dash):
                ev = s.events(d, True)
                rows = _edge_rows(ev)
                real = next(e for e in ev if e["kind"] == "pass_committed")
                early = _deep(real)
                early["event"].update({"pass": real["event"]["pass"] - 1, "new_gaps": 0, "suppressed_delta": 0,
                                       "edge_events": first_count, "edge_events_deferred": 0})
                real["event"]["edge_events"] = last_count
                ev.insert(rows[at_rows - 1] + 1, early)
                return {"events": _renumber(ev)}
            return mutate
        n_edges = len(Synth("native", None).doc["edges"])
        case("jsonl-edge-event-split-positive", None, split_markers(2, 2, n_edges - 2))
        case("jsonl-edge-event-split-swapped", "AGREE-EDGE-EVENTS", split_markers(2, n_edges - 2, 2))

        def deferred(value):
            def mutate(s, d, dash):
                ev = s.events(d, True)
                next(e for e in ev if e["kind"] == "pass_committed")["event"]["edge_events_deferred"] = value
                return {"events": ev}
            return mutate
        case("jsonl-edge-event-deferred-too-large", "AGREE-EDGE-EVENTS", deferred(12345))
        case("jsonl-edge-event-deferred-negative", "AGREE-EDGE-EVENTS", deferred(-1))
        case("jsonl-edge-event-deferred-missing", "AGREE-EDGE-EVENTS", deferred(None))

        def unretained(s, d, dash):
            ev = s.events(d, True)
            ev[-1]["event"]["edges_unretained"] = 3
            return {"events": ev}
        case("jsonl-edge-event-unretained", "AGREE-EDGE-EVENTS", unretained)

        def rotation(s, d, dash):
            ev = s.events(d, True, extra=[("rotated", {"prior_file": "x.jsonl.1", "prior_events": 3,
                                                       "prior_bytes": 9, "rotation_seq": 1})])
            return {"events": ev}
        case("jsonl-rotated", "STREAM-ROTATED", rotation)
        # --- runs and manifest ----------------------------------------------------------------
        case("no-runs", "RUNS-COMPLETE", lambda s, d, dash: {"manifest_edit": lambda m: m.update(runs=[])})
        case("system-run-missing", "RUNS-COMPLETE", lambda s, d, dash: {
            "manifest_edit": lambda m: m.update(runs=[r for r in m["runs"] if r["name"] != "system"])})
        case("system-run-only-P1", "RUNS-COMPLETE", lambda s, d, dash: {
            "manifest_edit": lambda m: m["runs"][0].update(cells=["P1"])})

        def skip_dash(m):
            m["runs"] = [r for r in m["runs"] if r["name"] != "dashboard"]
            m["skipped_runs"] = ["dashboard"]
        case("dashboard-skipped", EXIT["nonqualifying"], lambda s, d, dash: {"manifest_edit": skip_dash})
        case("window-unsettled", "WINDOW-SETTLED", lambda s, d, dash: {"settle": 1})
        case("native-absent", "LANE", lane="scan", expect="native")
        case("scan-claims-usage", "LANE", lane="native", expect="scan")
        # --- stop / settlement ------------------------------------------------------------------
        case("held-stop-settled", "STOP-SETTLEMENT", lambda s, d, dash: {"stop_doc": s.stop_doc("settled")})
        case("held-stop-unstated", "STOP-SETTLEMENT", lambda s, d, dash: {"stop_doc": s.stop_doc(None)})

        def settlement_object(verdict):
            def mutate(s, d, dash):
                sd = s.stop_doc(None)
                sd["observation"]["retirement"] = verdict
                return {"stop_doc": sd}
            return mutate
        case("held-stop-object-unsettled", None, settlement_object({"state": "unsettled", "reason": "deadline"}))
        case("held-stop-object-settled", "STOP-SETTLEMENT", settlement_object({"state": "settled"}))
        case("held-stop-object-unknown-shape", "STOP-SETTLEMENT", settlement_object({"foo": 1}))
        case("held-stop-list-shape", "STOP-SETTLEMENT", settlement_object(["unsettled"]))
        # DR-C5-EDGE: a stream without edge_observed records now fails.
        case("stream-without-edge-events", "AGREE-EDGE-EVENTS", lambda s, d, dash: {"edge_events": False})

        def released_early(s, d, dash):
            s.stop_sent = s.held_t + 3000 * MS
            led = dict(s.ledgers)
            led["P6"] = led["P6"] + f"RETURNED {s.held_head} fn=C_WaitForSlotEvent t={s.held_t + MS} rv=0x0\n"
            return {"ledgers": led}
        case("held-call-released-before-sigint", "STOP-HELD-AT-SIGINT", released_early)
        # --- dashboard ----------------------------------------------------------------------------
        case("dashboard-p3-used", "DASH-EDGE-LABELS", lambda s, d, dash: {
            "frames": s.frames(dash, {(s.dash_ids["P3"], s.mid["C"]): ACTIVITY["used"]})})

        def dash_hidden(s, d, dash):
            shown = _deep(dash)
            shown["edges"] = [e for e in shown["edges"] if e["caller"] != s.dash_ids["P2"]]
            return {"frames": s.frames(shown).replace(
                f"{len(shown['edges'])} edges".encode(), f"{len(dash['edges'])} edges".encode())}
        case("dashboard-edge-hidden", "DASH-VISIBLE", dash_hidden)

        def dash_totals(s, d, dash):
            return {"frames": s.frames(dash).replace(b" callers ", b"0 callers ")}
        case("dashboard-totals", "DASH-TOTALS", dash_totals)
        # --- C5: ledger exactness + Choice 1-2 pins ---------------------------------------
        # r1 T3.5 must-fails: a count above the ledger, a published 0,
        # absent-as-0 (P1), counted-on-preadmission (P2).
        def above_ledger(s, d, dash):
            _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"] += 1
        res = case("count-above-ledger", "COUNT-EXACT", above_ledger)
        failed = {r["check"] for r in res.failed()}
        if "COUNT-TOTAL" not in failed:
            failures.append("count-above-ledger-misses-total")
        if "COUNT-WINDOW" not in failed:
            # Round 2: no dlsym slack remains — the predating
            # acquisition counts, so +1 above the ledger fails the
            # now-tight window too.
            failures.append("count-above-ledger-misses-window")

        def zero_published(s, d, dash):
            _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"] = 0
        case("zero-count-published", "COUNTED-NONZERO", zero_published)

        def absent_zero_p1(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"]["coverage"].update(state=WATCH_STATE, since_ns=T0, until_ns=None, first_ns=None,
                                                lossy=None)
            e["entries"].update(count=0, first_seen_ns=None, last_seen_ns=None, observation="observed")
        case("absent-as-zero-p1", "USED-NOT-WATCHED", absent_zero_p1)

        def preadmission_p2(s, d, dash):
            # The ROW predates admission (admitted after the first
            # attach-side entry, row stamped between the entry and the
            # admission): a bound positive over it is the
            # DR-C51-PREADMIT upgrade, which v0.3.0 does not build.
            first = min(u[0] for c, _p, _st, _g, _e, _sp, uses in s.images if c == "P2" for u in uses.values())
            attach_t0 = first + 3 * MS  # setup lines run 3 ms apart: dlsym, then C_Initialize
            caller = next(c for c in d["callers"] if c["id"] == cid(s, "P2"))
            caller["first_seen_ns"] = attach_t0 + MS
            edge = _edge(d, cid(s, "P2"), s.mid["B"])
            edge["entries"]["first_seen_ns"] = attach_t0 + MS // 2
            edge["entries"]["coverage"]["since_ns"] = attach_t0 + MS // 2
        case("counted-on-preadmission-p2", "PREADMISSION-POSITIVE", preadmission_p2)

        # Counted for unattested B: a witnessed P2 edge fails like P1's.
        def unattested_witnessed(s, d, dash):
            e = _edge(d, cid(s, "P2"), s.mid["B"])
            e["entries"]["coverage"].update(state="witnessed", first_ns=e["entries"]["first_seen_ns"],
                                            since_ns=None, lossy=None)
        case("unattested-witnessed", "COVERAGE-ALLOWED", unattested_witnessed)

        # Choice 1: uncounted needs the BPF PairInsertFailure evidence.
        def uncounted_edge(s, d):
            e = _edge(d, cid(s, "P3"), s.mid["C"])
            e["entries"]["coverage"].update(
                state=UNKNOWN_STATE, since_ns=None, reason=UNCOUNTED_REASON,
                detail="CALLER_EVIDENCE[2] PairInsertFailure showed 1 failed pair insert(s)")
            e["entries"]["observation"] = "unknown (usage observation unavailable)"

        def uncounted_no_gap(s, d, dash):
            uncounted_edge(s, d)
        case("uncounted-without-pair-evidence", "UNCOUNTED-EVIDENCE", uncounted_no_gap)

        def uncounted_bad_detail(s, d, dash):
            uncounted_edge(s, d)
            _edge(d, cid(s, "P3"), s.mid["C"])["entries"]["coverage"]["detail"] = \
                "userspace pair budget exhausted"
            d["gaps"].append({"caller": None, "module": s.mid["C"], "pid": None,
                              "subject": PAIRS_UNCOUNTED_SUBJECT, "reason": "synthetic", "budget": None,
                              "repeats": 1})
        case("uncounted-detail-without-bpf-name", "UNCOUNTED-EVIDENCE", uncounted_bad_detail)

        def uncounted_count(s, d, dash):
            uncounted_edge(s, d)
            _edge(d, cid(s, "P3"), s.mid["C"])["entries"].update(count=3, observation="observed")
            d["gaps"].append({"caller": None, "module": s.mid["C"], "pid": None,
                              "subject": PAIRS_UNCOUNTED_SUBJECT, "reason": "synthetic", "budget": None,
                              "repeats": 1})
        case("uncounted-with-count", "UNCOUNTED-EVIDENCE", uncounted_count)

        def uncounted_pass(s, d, dash):
            uncounted_edge(s, d)
            d["gaps"].append({"caller": None, "module": s.mid["C"], "pid": None,
                              "subject": PAIRS_UNCOUNTED_SUBJECT, "reason": "synthetic", "budget": None,
                              "repeats": 1})
        res = case("uncounted-pass-with-counted-standing", None, uncounted_pass)
        if not any(r["check"] == "UNCOUNTED-EVIDENCE" and r["status"] == "pass" for r in res.rows):
            failures.append("uncounted-pass-exercises-evidence")

        def uncounted_record(s, d):
            uncounted_edge(s, d)
            d["gaps"].append({"caller": None, "module": s.mid["C"], "pid": None,
                              "subject": PAIRS_UNCOUNTED_SUBJECT, "reason": "synthetic", "budget": None,
                              "repeats": 1})
            ev = s.events(d)
            return ev, next(e for e in ev if e["kind"] == "edge_observed"
                            and e["event"]["caller"] == cid(s, "P3") and e["event"]["module"] == s.mid["C"])

        def uncounted_activity(s, d, dash):
            ev, row = uncounted_record(s, d)
            assert row["event"]["activity"] == ACTIVITY["uncovered"], row["event"]
            row["event"]["activity"] = ACTIVITY["unknown"]
            return {"events": ev}
        case("uncounted-activity-unknown", "EDGE-ACTIVITY", uncounted_activity)

        def uncounted_capture(s, d, dash):
            ev, row = uncounted_record(s, d)
            assert row["event"]["capture"] == CAPTURE["lost"], row["event"]
            row["event"]["capture"] = CAPTURE["armed"]
            return {"events": ev}
        case("uncounted-capture-armed", "AGREE-EDGE-EVENTS", uncounted_capture)

        # Choice 2: bucket jumps are immediate class changes; other drift
        # waits out the 10 s channel.
        def drift_stages(s, d, cell, stages):
            """Replace the cell's edge records with `stages` [(count,
            at_ns)] before the pass marker; fix accounting + seq."""
            cid_, mid = cid(s, cell), s.mid["A"]
            ev = s.events(d)
            template = [e for e in ev if e["kind"] == "edge_observed"
                        and e["event"].get("caller") == cid_ and e["event"].get("module") == mid][-1]
            keep = [e for e in ev if not (e["kind"] == "edge_observed"
                                          and e["event"].get("caller") == cid_
                                          and e["event"].get("module") == mid)]
            at = next(i for i, e in enumerate(keep) if e["kind"] == "pass_committed")
            new = []
            for count, at_ns in stages:
                rec = _deep(template)
                rec["event"]["entries"]["count"] = count
                rec["at_ns"] = at_ns
                new.append(rec)
            out = keep[:at] + new + keep[at:]
            next(e for e in out if e["kind"] == "pass_committed")["event"]["edge_events"] += len(new) - 1
            return {"events": _renumber(out)}

        def fast_drift(s, d, dash):
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            assert n >= 2 and count_bucket(n - 1) == count_bucket(n), n
            return drift_stages(s, d, "P1", [(n - 1, T0 + 500), (n, T0 + 500 + 1_000_000_000)])
        case("fast-drift-same-bucket", "EDGE-CADENCE", fast_drift)

        def bucket_jump(s, d, dash):
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            prev = (1 << (count_bucket(n) - 1)) - 1
            assert count_bucket(prev) != count_bucket(n), (prev, n)
            return drift_stages(s, d, "P1", [(prev, T0 + 500), (n, T0 + 500 + 1_000_000_000)])
        case("bucket-jump-fast-pass", None, bucket_jump)

        # Choice 3 (ACT re-rule): activity is per-pass ("rose since
        # previous pass"), never a recency window. An unchanged
        # consecutive record must read quiet; a rise allows recent or
        # quiet (the emission may lag the rising pass); counts never
        # decrease.
        def activity_stages(s, d, cell, stages):
            """Like drift_stages, but each stage is (count, at_ns,
            activity): the last stage must carry the snapshot count."""
            cid_, mid = cid(s, cell), s.mid["A"]
            ev = s.events(d)
            template = [e for e in ev if e["kind"] == "edge_observed"
                        and e["event"].get("caller") == cid_ and e["event"].get("module") == mid][-1]
            keep = [e for e in ev if not (e["kind"] == "edge_observed"
                                          and e["event"].get("caller") == cid_
                                          and e["event"].get("module") == mid)]
            at = next(i for i, e in enumerate(keep) if e["kind"] == "pass_committed")
            new = []
            for count, at_ns, activity in stages:
                rec = _deep(template)
                rec["event"]["entries"]["count"] = count
                rec["event"]["activity"] = activity
                rec["at_ns"] = at_ns
                new.append(rec)
            out = keep[:at] + new + keep[at:]
            next(e for e in out if e["kind"] == "pass_committed")["event"]["edge_events"] += len(new) - 1
            return {"events": _renumber(out)}

        def rise_then_quiet(s, d, dash):
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            assert n >= 2, n
            # The rise flips quiet->recent (a class change, cadence-free);
            # the cadence re-emission 10 s later reads quiet.
            return activity_stages(s, d, "P1", [(n - 1, T0 + 500, ACTIVITY["quiet"]),
                                                (n, T0 + 600, ACTIVITY["recent"]),
                                                (n, T0 + 700 + COUNT_EMIT_INTERVAL_NS, ACTIVITY["quiet"])])
        case("per-pass-rise-then-quiet", None, rise_then_quiet)

        def fresh_last_seen(s, d):
            # In-window at the run end, so the old window rule allows
            # recent and only the per-pass pin can catch the echo.
            _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["last_seen_ns"] = \
                d["observation"]["ended_ns"] - 1_000

        def window_echo(s, d, dash):
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            assert n >= 2, n
            fresh_last_seen(s, d)
            return activity_stages(s, d, "P1", [(n - 1, T0 + 500, ACTIVITY["quiet"]),
                                                (n, T0 + 600, ACTIVITY["recent"]),
                                                (n, T0 + 700 + COUNT_EMIT_INTERVAL_NS, ACTIVITY["recent"])])
        case("per-pass-window-echo-fails", "EDGE-ACTIVITY", window_echo)

        def count_falls(s, d, dash):
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            assert n >= 2, n
            # A decrease mid-stream (each pair 10 s apart, cadence-free);
            # the last record still carries the snapshot count.
            fresh_last_seen(s, d)
            return activity_stages(s, d, "P1", [(n, T0 + 500, ACTIVITY["recent"]),
                                                (n - 1, T0 + 600 + COUNT_EMIT_INTERVAL_NS, ACTIVITY["quiet"]),
                                                (n, T0 + 700 + 2 * COUNT_EMIT_INTERVAL_NS, ACTIVITY["recent"])])
        case("per-pass-count-decreases-fails", "EDGE-ACTIVITY", count_falls)

        # ACT precedence (fix round 1): production reads a fresh rise as
        # recent even over lossy coverage (a rise beats lossy), while an
        # active operation beats a rise (never recent over it). The
        # oracle must match both directions.
        def make_lossy_p1(s, d):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"]["coverage"]["lossy"] = True
            d["gaps"].append({"caller": None, "module": None, "pid": None,
                              "subject": "native count refresh loss",
                              "reason": "1 count-refresh read failure: scripted",
                              "budget": None, "repeats": 1})

        def lossy_rise_recent(s, d, dash):
            make_lossy_p1(s, d)
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            return activity_stages(s, d, "P1", [(n - 1, T0 + 500, ACTIVITY["lossy"]),
                                                (n, T0 + 600, ACTIVITY["recent"])])
        case("per-pass-lossy-rise-recent-pass", None, lossy_rise_recent)

        def lossy_echo(s, d, dash):
            make_lossy_p1(s, d)
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            return activity_stages(s, d, "P1", [(n, T0 + 500, ACTIVITY["lossy"]),
                                                (n, T0 + 600 + COUNT_EMIT_INTERVAL_NS, ACTIVITY["recent"])])
        case("per-pass-lossy-unchanged-recent-fails", "EDGE-ACTIVITY", lossy_echo)

        def inflight_recent(s, d, dash):
            _edge(d, cid(s, "P1"), s.mid["A"])["operations"] = {"active": [
                {"category": "sign", "state": "initialized", "count": 1}]}
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            return activity_stages(s, d, "P1", [(n - 1, T0 + 500, ACTIVITY["inflight"]),
                                                (n, T0 + 600, ACTIVITY["recent"])])
        case("per-pass-inflight-recent-fails", "EDGE-ACTIVITY", inflight_recent)

        def inflight_over_rise(s, d, dash):
            _edge(d, cid(s, "P1"), s.mid["A"])["operations"] = {"active": [
                {"category": "sign", "state": "initialized", "count": 1}]}
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            # Same bucket, same activity: the re-emission rides the 10 s
            # count channel, like production's within-bucket drift.
            return activity_stages(s, d, "P1", [(n - 1, T0 + 500, ACTIVITY["inflight"]),
                                                (n, T0 + 600 + COUNT_EMIT_INTERVAL_NS,
                                                 ACTIVITY["inflight"])])
        case("per-pass-inflight-over-rise-pass", None, inflight_over_rise)

        # ACT proven comparison (fix round 1): consecutive pass segments
        # with zero deferred records prove what each pass saw — a rise
        # across them must read recent (the reviewer's 17 -> 37
        # quiet-quiet instance). One segment per record; both markers
        # carry deferred 0.
        def two_pass_activity(s, d, cell, first, second):
            """Adjacent single-record pass segments: `first`/`second`
            are (count, at_ns, activity); the last stage must carry the
            snapshot count."""
            cid_, mid = cid(s, cell), s.mid["A"]
            ev = s.events(d)
            template = [e for e in ev if e["kind"] == "edge_observed"
                        and e["event"].get("caller") == cid_ and e["event"].get("module") == mid][-1]
            keep = [e for e in ev if not (e["kind"] == "edge_observed"
                                          and e["event"].get("caller") == cid_
                                          and e["event"].get("module") == mid)]
            at = next(i for i, e in enumerate(keep) if e["kind"] == "pass_committed")
            end = next(i for i, e in enumerate(keep) if e["kind"] == "ended")

            def rec(stage):
                count, at_ns, activity = stage
                rec = _deep(template)
                rec["event"]["entries"]["count"] = count
                rec["event"]["activity"] = activity
                rec["at_ns"] = at_ns
                return rec

            first_marker = _deep(keep[at])
            first_marker["event"]["pass"] -= 1
            second_marker = _deep(keep[at])
            second_marker["event"].update(edge_events=1, edge_events_deferred=0, new_gaps=0,
                                          suppressed_delta=0)
            out = keep[:at] + [rec(first)] + [first_marker] + [rec(second)] + [second_marker] + keep[end:]
            return {"events": _renumber(out)}

        def proven_quiet(s, d, dash):
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            prev = (1 << (count_bucket(n) - 1)) - 1
            assert count_bucket(prev) != count_bucket(n), (prev, n)
            return two_pass_activity(s, d, "P1", (prev, T0 + 500, ACTIVITY["quiet"]),
                                     (n, T0 + 600, ACTIVITY["quiet"]))
        case("per-pass-proven-rise-quiet-fails", "EDGE-ACTIVITY", proven_quiet)

        def proven_recent(s, d, dash):
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            prev = (1 << (count_bucket(n) - 1)) - 1
            assert count_bucket(prev) != count_bucket(n), (prev, n)
            return two_pass_activity(s, d, "P1", (prev, T0 + 500, ACTIVITY["quiet"]),
                                     (n, T0 + 600, ACTIVITY["recent"]))
        case("per-pass-proven-rise-recent-pass", None, proven_recent)

        # C2 extension: the decided snapshot never carries pending_first_use.
        def pending_snapshot(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"]["coverage"].update(state=UNKNOWN_STATE, since_ns=None, reason=PENDING_FIRST_USE_REASON,
                                                lossy=None)
            e["entries"]["observation"] = "unknown (usage observation unavailable)"
        case("pending-in-snapshot", "PENDING-TRANSIENT", pending_snapshot)

        # --- O1: realistic since timing (sol 1, astra B1) -------------------
        # Native since_ns is the first BPF row's insert stamp, taken during
        # the recording call's probe — strictly after the workload's
        # pre-call ledger stamp — so since<=t_first never holds on real
        # runs. The recording call's realistic singleton line [t,t] lands
        # entirely before since; the old window drops it from lo AND hi
        # ([36,36] vs the correct 37) while COUNT-EXACT never engages (an
        # incorrect 36 passes everything).
        def realistic_since_ledger(s, d):
            """Collapse P1's first attach line (setup C_Initialize) to a
            realistic singleton [t,t] and stamp the first BPF record 1500
            ns (probe latency) after its entry."""
            led = dict(s.ledgers)
            pat = re.compile(r"(fn=C_Initialize mech=- n=1 bad=0 phase=setup t0=)(\d+)( t1=)\d+")
            assert len(pat.findall(led["P1"])) == 1
            match = pat.search(led["P1"])
            tick = int(match.group(2))
            led["P1"] = pat.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(2)}",
                                led["P1"], count=1)
            since = tick + 1500
            edge = _edge(d, cid(s, "P1"), s.mid["A"])
            edge["entries"]["coverage"]["since_ns"] = since
            edge["entries"]["first_seen_ns"] = since
            # Mid-workload since: the setup acquisition missed (a legacy
            # line ends after it but before the row), so the edge drops
            # the synth's predating +1.
            edge["entries"]["count"] -= 1
            return {"ledgers": led}

        def realistic_timing(s, d, dash):
            return realistic_since_ledger(s, d)
        res = case("count-exact-realistic-timing", None, realistic_timing)
        if not any(r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"
                   and r["status"] == "pass" for r in res.rows):
            failures.append("count-exact-realistic-timing-misses-exact")

        def realistic_timing_short(s, d, dash):
            kw = realistic_since_ledger(s, d)
            _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"] -= 1
            return kw
        case("count-below-ledger-realistic-timing", "COUNT-EXACT", realistic_timing_short)

        # --- O1: covered-segment exactness (fix round 1, corrected round 2)
        # Setup-before-attachment: four setup calls precede attachment;
        # all 30 main + 3 teardown calls are captured. Admission lands
        # in the setup->main gap with the first row after it. The
        # recording call (on the last setup line) created the row, so
        # the correct count is 34 = 33 post-since calls + the recording
        # call; COUNT-EXACT is nonqualifying (entry stamps cannot prove
        # the recording call executed before attachment), and 33 or
        # fewer fails COUNT-WINDOW.
        def setup_before_attachment(s, d, count):
            login = re.search(r"fn=C_Login mech=- n=1 bad=0 phase=setup t0=\d+ t1=(\d+)",
                              s.ledgers["P1"])
            digest_init = re.search(r"fn=C_DigestInit mech=0x250 n=3 bad=0 phase=main t0=(\d+)",
                                    s.ledgers["P1"])
            setup_end, main_start = int(login.group(1)), int(digest_init.group(1))
            assert setup_end < main_start, (setup_end, main_start)
            admitted = setup_end + (main_start - setup_end) // 4
            since = setup_end + (main_start - setup_end) // 2
            caller = next(c for c in d["callers"] if c["id"] == cid(s, "P1"))
            caller["first_seen_ns"] = admitted
            edge = _edge(d, cid(s, "P1"), s.mid["A"])
            edge["entries"]["coverage"]["since_ns"] = since
            edge["entries"]["first_seen_ns"] = since
            edge["entries"]["count"] = count
            return since

        # The covered segment's correct count includes the recording
        # call (34 = 33 post-since calls + the call that created the
        # first row): the window keeps the recording-call bound, while
        # COUNT-EXACT is explicitly nonqualifying — entry stamps cannot
        # prove the recording call executed before attachment (round 2).
        def covered_segment_correct(s, d, dash):
            setup_before_attachment(s, d, 34)
        res = case("o1-covered-segment-counts-recording-call", None, covered_segment_correct)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("o1-covered-segment-not-nonqualifying")

        # An undercount missing exactly the recording call (33) fails
        # the window's lower bound — it no longer passes as exact.
        def covered_segment_missing_recording(s, d, dash):
            setup_before_attachment(s, d, 33)
        case("o1-recording-call-missing-fails", "COUNT-WINDOW", covered_segment_missing_recording)

        def covered_segment_short(s, d, dash):
            setup_before_attachment(s, d, 32)
        case("o1-covered-segment-short-fails", "COUNT-WINDOW", covered_segment_short)

        # O1 partial attach: the module reports failed endpoints (verbatim
        # production shape — PARTIAL_ATTACH_SUBJECT in
        # src/discovery/inventory_coordinator.rs): counted uses are lower
        # bounds, so COUNT-EXACT is explicitly nonqualifying.
        def partial_attach_gap(s, d, dash):
            setup_before_attachment(s, d, 33)
            d["gaps"].append({"caller": None, "module": s.mid["A"], "pid": None,
                              "subject": "native endpoint attach failed",
                              "reason": "2 of 68 endpoints failed to attach (sticky, never retried); "
                                        "counted uses are lower bounds",
                              "budget": None, "repeats": 1})
        res = case("o1-partial-attach-nonqualifying", None, partial_attach_gap)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("o1-partial-attach-not-nonqualifying")

        # F3-04: a module-scoped partial-attach gap voids only its own
        # module's exactness — other modules' edges keep COUNT-EXACT
        # (no run-wide poison). The B deferral below is the production
        # shape a pre-publish deferral now stages (keyed attribution).
        def scoped_partial_attach(s, d, dash):
            kw = realistic_since_ledger(s, d)
            d["gaps"].append({"caller": None, "module": s.mid["B"], "pid": None,
                              "subject": "native endpoint attach failed",
                              "reason": "1 endpoint(s) still deferred when the receipt closed; "
                                        "counted uses are lower bounds",
                              "budget": None, "repeats": 1})
            return kw
        res = case("o1-partial-attach-scoped-keeps-other-exact", None, scoped_partial_attach)
        row_a = next((r for r in res.rows
                      if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row_a is None or row_a["status"] != "pass":
            failures.append("o1-partial-attach-scoped-other-not-exact")
        row_b = next((r for r in res.rows
                      if r["run"] == "system" and r["cell"] == "P2" and r["check"] == "COUNT-EXACT"), None)
        if row_b is None or row_b["status"] != "nonqualifying" or "partial-attach" not in row_b["detail"]:
            failures.append("o1-partial-attach-scoped-own-not-nonqualifying")

        # Round 4 (R4-N2): a demoted edge carries segment-relative
        # growth (post-base-read calls only) and marks itself with the
        # production demotion gap (DEMOTED_COUNT_PLACED in
        # src/discovery/caller_registry.rs). Even this fresh-shaped
        # fixture cannot publicly prove segment/base provenance, so
        # satisfying the bounds and COUNT-EXACT remain nonqualifying.
        def demoted_segment_genuine(s, d, dash):
            kw = realistic_since_ledger(s, d)
            edge = _edge(d, cid(s, "P1"), s.mid["A"])
            # The base call stays on the previous owner; the edge
            # carries post-base growth only.
            edge["entries"]["count"] -= 1
            d["gaps"].append({"caller": cid(s, "P1"), "module": s.mid["A"], "pid": None,
                              "subject": "demoted count placed",
                              "reason": "a demoted count placed post-demotion growth on this edge",
                              "budget": None, "repeats": 1})
            return kw
        res = case("demoted-growth-window-and-exact-nonqualifying", None, demoted_segment_genuine)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-WINDOW"), None)
        if row is None or row["status"] != "nonqualifying":
            print(f"self-test FAIL demoted-growth-window-authority: expected nonqualifying, got {row}")
            failures.append("demoted-growth-window-not-nonqualifying")
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying" or "demot" not in row["detail"]:
            failures.append("demoted-growth-exact-not-nonqualifying")

        # Same co-design over the setup-before-attachment shape: the
        # recording call belongs to the base, so genuine growth (33)
        # sits below the unclamped lower bound (34).
        def demoted_segment_setup_shape(s, d, dash):
            setup_before_attachment(s, d, 33)
            d["gaps"].append({"caller": cid(s, "P1"), "module": s.mid["A"], "pid": None,
                              "subject": "demoted count placed",
                              "reason": "a demoted count placed post-demotion growth on this edge",
                              "budget": None, "repeats": 1})
        res = case("demoted-growth-setup-shape-window-nonqualifying", None, demoted_segment_setup_shape)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-WINDOW"), None)
        if row is None or row["status"] != "nonqualifying":
            print(f"self-test FAIL demoted-growth-setup-authority: expected nonqualifying, got {row}")
            failures.append("demoted-growth-setup-window-not-nonqualifying")

        # The upper bound still judges demoted edges: an absolute
        # count re-installed on a demoted edge (37 over a 34 window)
        # fails COUNT-WINDOW — the clamp voids the lower bound only.
        def demoted_segment_corrupt(s, d, dash):
            setup_before_attachment(s, d, 37)
            d["gaps"].append({"caller": cid(s, "P1"), "module": s.mid["A"], "pid": None,
                              "subject": "demoted count placed",
                              "reason": "a demoted count placed post-demotion growth on this edge",
                              "budget": None, "repeats": 1})
        case("demoted-growth-absolute-fails-upper", "COUNT-WINDOW", demoted_segment_corrupt)

        # Task 1: one restored, definitely pre-base recording call must
        # fail the demoted segment upper bound despite remaining below
        # COUNT-TOTAL. Ordinary first-insert controls above retain +1.
        def demoted_restored_recording(s, d, dash):
            demoted_segment_setup_shape(s, d, dash)
            _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"] = 34
        res = case("demoted-restored-pre-base-call-fails-segment", "COUNT-WINDOW",
                   demoted_restored_recording)
        if not any(r["check"] == "COUNT-TOTAL" and r["cell"] == "P1" and r["status"] == "pass"
                   for r in res.rows):
            failures.append("demoted-restored-pre-base-total-must-stay-valid")

        def demoted_lossy_restored_recording(s, d, dash):
            demoted_restored_recording(s, d, dash)
            _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["coverage"]["lossy"] = True
            d["gaps"].append({"caller": cid(s, "P1"), "module": s.mid["A"], "pid": None,
                              "subject": "native count refresh loss",
                              "reason": "count refresh lookup failed", "budget": None, "repeats": 1})
        case("demoted-lossy-restored-pre-base-call-fails-segment", "COUNT-LOSSY",
             demoted_lossy_restored_recording)

        # Mid-quantum base: PRE is in the setup/main gap, but the
        # baseline lookup includes C_DigestInit's three calls. This
        # segment correctly carries 30 calls; restoring one of those
        # three baseline calls claims 31, still below global total and
        # the possible-PRE upper bound. Current public fields do not
        # carry the base POST. Both must refuse a qualifying claim.
        def demoted_mid_quantum(s, d, dash, corrupt=False, lossy=False):
            demoted_segment_setup_shape(s, d, dash)
            edge = _edge(d, cid(s, "P1"), s.mid["A"])
            line = re.search(r"fn=C_DigestInit mech=0x250 n=3 bad=0 phase=main t0=\d+ t1=(\d+)",
                             s.ledgers["P1"])
            edge["entries"]["first_seen_ns"] = int(line.group(1)) + 1500
            edge["entries"]["count"] = 31 if corrupt else 30
            if lossy:
                edge["entries"]["coverage"]["lossy"] = True
                d["gaps"].append({"caller": cid(s, "P1"), "module": s.mid["A"], "pid": None,
                                  "subject": "native count refresh loss",
                                  "reason": "count refresh lookup failed", "budget": None, "repeats": 1})

        for corrupt, lossy in ((False, False), (True, False), (True, True)):
            name = f"demoted-mid-quantum-{'corrupt' if corrupt else 'valid'}-{'lossy' if lossy else 'window'}-nonqualifying"
            res = case(name, None, lambda s, d, dash: demoted_mid_quantum(s, d, dash, corrupt, lossy))
            check = "COUNT-LOSSY" if lossy else "COUNT-WINDOW"
            row = next((r for r in res.rows if r["run"] == "system" and r["cell"] == "P1"
                        and r["check"] == check), None)
            if row is None or row["status"] != "nonqualifying" or "base-read" not in row["detail"]:
                print(f"self-test FAIL {name}: expected explicit base-read timing uncertainty, got {row}")
                failures.append(name)
            if not lossy and not any(r["run"] == "system" and r["cell"] == "P1"
                                     and r["check"] == "COUNT-EXACT" and r["status"] == "nonqualifying"
                                     for r in res.rows):
                failures.append(name + "-exact")

        # P1 re-placement: first_seen and coverage.since retain their
        # historical minima. They cannot bound a later base lookup or
        # prove this is a new receiving edge. Old count 1 plus growth 1
        # is healthy 2; restoring the based call at 140 gives corrupt 3.
        # Both fit the candidate upper bound and must remain nonqualifying.
        # These source-derived fixture times are not public segment receipts.
        def reentry_result(count, first_seen=100, lossy=False, demoted=True):
            from types import SimpleNamespace
            image = SimpleNamespace(entries=[
                {"module": "/provider.so", "fn": "C_Initialize", "phase": "setup",
                 "mech": "-", "n": 1, "t0": t, "t1": t} for t in (90, 120, 140, 160)])
            use = use_in(image, "/provider.so", (0, 200))
            edge = Synth.edge("c", "m", True, 0, 200)
            edge["entries"].update(count=count, first_seen_ns=first_seen, last_seen_ns=180,
                                   observation=OBSERVATION_OBSERVED)
            edge["entries"]["coverage"].update(state="counted", since_ns=100, lossy=lossy)
            gaps = ([{"caller": "c", "module": "m", "subject": "demoted count placed",
                      "reason": "growth added to an edge that may already have history"}] if demoted else [])
            if lossy:
                gaps.append({"caller": "c", "module": "m", "subject": "native count refresh loss",
                             "reason": "count refresh lookup failed"})
            view = SimpleNamespace(name="system", window=(0, 200), doc={"gaps": gaps},
                                   callers={"c": {"first_seen_ns": 0}},
                                   modules={"m": {"admission": {"endpoints": 1}}})
            role = SimpleNamespace(native_states=("counted",), require_counted_when_attested=False,
                                   require_counted=True)
            result = Results("native")
            check_bound_edge(view, "P1", "P1", role, {"path": "/provider.so"},
                             edge, use, image, False, result)
            return result

        def reentry_case(name, result, wanted):
            statuses = {r["check"]: r["status"] for r in result.rows}
            mismatch = {check: (status, statuses.get(check)) for check, status in wanted.items()
                        if statuses.get(check) != status}
            print(f"self-test {'FAIL' if mismatch else 'ok  '} {name}"
                  + (f": expected/actual {mismatch}" if mismatch else ""))
            if mismatch:
                failures.append(name)

        for first_seen, placement in ((100, "retained-history"), (180, "later-looking-observation")):
            for count, kind in ((2, "healthy"), (3, "corrupt-restored-base")):
                for lossy in (False, True):
                    check = "COUNT-LOSSY" if lossy else "COUNT-WINDOW"
                    wanted = {"COUNT-TOTAL": "pass", check: "nonqualifying"}
                    if not lossy:
                        wanted["COUNT-EXACT"] = "nonqualifying"
                    reentry_case(f"demoted-{placement}-{kind}-{'lossy' if lossy else 'window'}",
                                 reentry_result(count, first_seen, lossy), wanted)

        for count in (4, 5):
            for lossy in (False, True):
                reentry_case(f"demoted-reentry-contradiction-{count}-{'lossy' if lossy else 'window'}",
                             reentry_result(count, lossy=lossy),
                             {"COUNT-TOTAL": "pass" if count == 4 else "fail",
                              "COUNT-LOSSY" if lossy else "COUNT-WINDOW": "fail"})
        reentry_case("ordinary-reentry-fixture-first-recording", reentry_result(4, demoted=False),
                     {"COUNT-TOTAL": "pass", "COUNT-WINDOW": "pass", "COUNT-EXACT": "pass"})
        reentry_case("ordinary-reentry-fixture-first-recording-lossy",
                     reentry_result(4, lossy=True, demoted=False),
                     {"COUNT-TOTAL": "pass", "COUNT-LOSSY": "pass"})

        # Malformed marker subjects must be ignored without regex
        # exceptions. Their reason text cannot demote a sibling edge.
        for malformed in (None, 7):
            def malformed_subject(s, d, dash):
                kw = realistic_since_ledger(s, d)
                d["gaps"].append({"caller": cid(s, "P1"), "module": s.mid["A"], "pid": None,
                                  "subject": malformed,
                                  "reason": "/lib/demoted count placed/provider.so",
                                  "budget": None, "repeats": 1})
                return kw
            name = f"demotion-malformed-subject-{type(malformed).__name__}"
            try:
                res = case(name, None, malformed_subject)
            except (TypeError, ValueError) as exc:
                print(f"self-test FAIL {name}: {type(exc).__name__}: {exc}")
                failures.append(name)
                continue
            if not any(r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"
                       and r["status"] == "pass" for r in res.rows):
                failures.append(name + "-ordinary-exactness")

        # Round 5 (sol-N2): the demotion marker matches the gap subject
        # only — an ordinary "module admission changed" gap whose
        # reason embeds an adversarial provider path naming "demoted
        # count placed" marks nothing demoted: the edge keeps full
        # judgment (COUNT-EXACT engaged).
        def demoted_subject_only(s, d, dash):
            kw = realistic_since_ledger(s, d)
            d["gaps"].append({"caller": cid(s, "P1"), "module": s.mid["A"], "pid": 7,
                              "subject": "module admission changed",
                              "reason": "/lib/demoted count placed/provider.so: admission changed "
                                        "from staged to admitted",
                              "budget": None, "repeats": 1})
            return kw
        res = case("demoted-subject-only-ignores-adversarial-reason", None, demoted_subject_only)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "pass":
            failures.append("demoted-subject-only-exact-not-engaged")

        # O1 straddling first row (the reviewer's repro shape): the first
        # row lands inside an aggregated ledger line, so the recorded
        # split is unknowable — explicitly nonqualifying.
        def straddling_first_row(s, d, dash):
            login = re.search(r"fn=C_Login mech=- n=1 bad=0 phase=setup t0=\d+ t1=(\d+)",
                              s.ledgers["P1"])
            digest_init = re.search(
                r"fn=C_DigestInit mech=0x250 n=3 bad=0 phase=main t0=(\d+) t1=(\d+)", s.ledgers["P1"])
            setup_end = int(login.group(1))
            dt0, dt1 = int(digest_init.group(1)), int(digest_init.group(2))
            caller = next(c for c in d["callers"] if c["id"] == cid(s, "P1"))
            caller["first_seen_ns"] = setup_end + (dt0 - setup_end) // 2
            since = (dt0 + dt1) // 2
            edge = _edge(d, cid(s, "P1"), s.mid["A"])
            edge["entries"]["coverage"]["since_ns"] = since
            edge["entries"]["first_seen_ns"] = since
            edge["entries"]["count"] = 33
        res = case("o1-straddling-row-nonqualifying", None, straddling_first_row)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("o1-straddling-row-not-nonqualifying")

        # O1 admission coverage: eleven distinct endpoints called in the
        # segment but only one admitted — some called endpoint missed, so
        # COUNT-EXACT is explicitly nonqualifying.
        def admitted_endpoints_short(s, d, dash):
            setup_before_attachment(s, d, 34)
            mod = next(m for m in d["modules"] if m["id"] == s.mid["A"])
            mod["admission"]["endpoints"] = 1
        res = case("o1-admission-coverage-nonqualifying", None, admitted_endpoints_short)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("o1-admission-coverage-not-nonqualifying")

        # O1 evidence validation (round 2): a missing admission
        # endpoint count or mapping first-seen cannot prove endpoint
        # coverage or mapping hold — COUNT-EXACT is explicitly
        # nonqualifying, never exact on assumed evidence.
        def admission_endpoints_missing(s, d, dash):
            kw = realistic_since_ledger(s, d)
            mod = next(m for m in d["modules"] if m["id"] == s.mid["A"])
            mod["admission"]["endpoints"] = None
            return kw
        res = case("o1-admission-endpoints-missing-nonqualifying", None, admission_endpoints_missing)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("o1-admission-endpoints-missing-not-nonqualifying")

        def mapping_first_seen_missing(s, d, dash):
            kw = realistic_since_ledger(s, d)
            _edge(d, cid(s, "P1"), s.mid["A"])["mapping"]["first_seen_ns"] = None
            return kw
        res = case("o1-mapping-first-seen-missing-nonqualifying", None, mapping_first_seen_missing)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("o1-mapping-first-seen-missing-not-nonqualifying")

        # O1 gap suppression (round 2, S4): production's gap list is
        # bounded, so a partial-attach gap may have been suppressed —
        # COUNT-EXACT is explicitly nonqualifying whenever any gap was
        # suppressed, and the window clamps its lower bound rather than
        # failing a true undercount.
        def suppressed_exact(s, d, dash):
            kw = realistic_since_ledger(s, d)
            d["gaps_suppressed"] = 1
            kw["events"] = s.events(d)
            return kw
        res = case("count-exact-suppressed-gaps-nonqualifying", None, suppressed_exact)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("count-exact-suppressed-gaps-not-nonqualifying")

        def suppressed_undercount(s, d, dash):
            setup_before_attachment(s, d, 33)
            d["gaps_suppressed"] = 1
            return {"events": s.events(d)}
        res = case("count-window-suppressed-clamps-lower-bound", None, suppressed_undercount)
        row = next((r for r in res.rows
                    if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("count-window-suppressed-not-nonqualifying")

        # F3-07: a malformed gaps_suppressed (truthy non-int —
        # production always emits int) fails closed to nonqualifying,
        # never raises TypeError. The stream stays well-formed
        # (production ints — events render before the doc field is
        # poisoned); only the snapshot field is malformed, so the
        # AGREE-* mismatch failures are the structured verdict.
        for malformed in ("1", [1], {"n": 1}):
            def suppressed_malformed(s, d, dash, malformed=malformed):
                kw = realistic_since_ledger(s, d)
                kw["events"] = s.events(d)
                d["gaps_suppressed"] = malformed
                return kw
            tag = type(malformed).__name__
            res = case(f"count-exact-suppressed-malformed-{tag}-nonqualifying",
                       "AGREE-GAP-ACCOUNTING", suppressed_malformed)
            row = next((r for r in res.rows
                        if r["run"] == "system" and r["cell"] == "P1" and r["check"] == "COUNT-EXACT"), None)
            if row is None or row["status"] != "nonqualifying":
                failures.append(f"count-exact-suppressed-malformed-{tag}-not-nonqualifying")

        # --- O2: terminal sweep hole (sol 2, astra B4) ----------------------
        # Every record after the last pass marker skips EDGE-CADENCE while
        # only the last record per edge must match the snapshot, so a tail
        # disagreeing with the snapshot passes everything.
        def tail_stages(s, d, cell, pre, post):
            """Replace the cell's edge records with `pre` [(count, at_ns)]
            records before the pass marker and `post` [(count, at_ns,
            mutate)] records after it (the terminal sweep); fix
            accounting + seq."""
            cid_, mid = cid(s, cell), s.mid["A"]
            ev = s.events(d)
            template = [e for e in ev if e["kind"] == "edge_observed"
                        and e["event"].get("caller") == cid_ and e["event"].get("module") == mid][-1]
            keep = [e for e in ev if not (e["kind"] == "edge_observed"
                                          and e["event"].get("caller") == cid_
                                          and e["event"].get("module") == mid)]
            at = next(i for i, e in enumerate(keep) if e["kind"] == "pass_committed")
            new_pre = []
            for count, at_ns in pre:
                rec = _deep(template)
                rec["event"]["entries"]["count"] = count
                rec["at_ns"] = at_ns
                new_pre.append(rec)
            new_post = []
            for count, at_ns, mutate in post:
                rec = _deep(template)
                rec["event"]["entries"]["count"] = count
                rec["at_ns"] = at_ns
                if mutate:
                    mutate(rec["event"])
                new_post.append(rec)
            end = next(i for i, e in enumerate(keep) if e["kind"] == "ended")
            out = keep[:at] + new_pre + keep[at:end] + new_post + keep[end:]
            next(e for e in out if e["kind"] == "pass_committed")["event"]["edge_events"] += len(new_pre) - 1
            next(e for e in out if e["kind"] == "ended")["event"]["edge_events"] = len(new_post)
            return {"events": _renumber(out)}

        def sweep_tail_disagreeing(s, d, dash):
            # sol probe: 35 before the marker, then 36->37 at the same
            # timestamp afterward; the first tail record disagrees.
            return tail_stages(s, d, "P1", [(35, T0 + 500)],
                               [(36, T0 + 600, None), (37, T0 + 600, None)])
        case("sweep-tail-disagreeing", "TERMINAL-SWEEP", sweep_tail_disagreeing)

        def sweep_tail_pending(s, d, dash):
            # astra probe: a terminal pending_first_use record followed by
            # an exact record.
            def make_pending(ev):
                ev["entries"]["coverage"].update(state=UNKNOWN_STATE, since_ns=None,
                                                reason=PENDING_FIRST_USE_REASON)
                ev["entries"]["observation"] = "unknown (usage observation unavailable)"
            return tail_stages(s, d, "P1", [(37, T0 + 500)],
                               [(37, T0 + 600, make_pending), (37, T0 + 700, None)])
        case("sweep-tail-pending-then-exact", "TERMINAL-SWEEP", sweep_tail_pending)

        def sweep_single_terminal(s, d, dash):
            # Legitimate sweep: the edge's only record is terminal and exact.
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            return tail_stages(s, d, "P1", [], [(n, T0 + 600, None)])
        res = case("sweep-single-terminal-pass", None, sweep_single_terminal)
        if not any(r["check"] == "TERMINAL-SWEEP" and r["status"] == "pass" for r in res.rows):
            failures.append("sweep-single-terminal-not-compared")

        def edge_identity_context(s, d, dash):
            # Production edge_observed records carry the additive
            # identity_context (snapshot verbatim + three derived states +
            # additive context); the snapshot never does. Both the
            # last-record replay and the terminal sweep must accept it.
            def with_context(doc):
                callers = {c["id"]: c for c in doc["callers"]}
                modules = {m["id"]: m for m in doc["modules"]}
                ev = s.events(doc, True)
                for row in ev:
                    if row["kind"] != "edge_observed":
                        continue
                    event = row["event"]
                    caller, module = callers[event["caller"]], modules[event["module"]]
                    event["identity_context"] = {
                        "version": 1,
                        "caller": {"id": caller["id"], "pid": caller["pid"],
                                   "incarnation": caller["incarnation"],
                                   "start_time": caller["start_time"],
                                   "authority": caller["image"]["authority"],
                                   "lifecycle": caller["lifecycle"],
                                   "executable": {"dev": 8, "ino": 11, "mtime_secs": 12,
                                                  "mtime_nanos": 13,
                                                  "path": caller["image"]["exe"]["path"]},
                                   "status": "observed"},
                        "module": {"id": module["id"],
                                   "device_major": module["identity"]["device"]["major"],
                                   "device_minor": module["identity"]["device"]["minor"],
                                   "inode": module["identity"]["inode"],
                                   "path": module["paths"][0], "status": "observed"}}
                edge_rows = [r for r in ev if r["kind"] == "edge_observed"]
                at = max(r["at_ns"] for r in ev) + 1
                tail = [{"schema": row["schema"], "seq": 0, "at_ns": at + i,
                         "kind": "edge_observed", "event": _deep(row["event"])}
                        for i, row in enumerate(edge_rows)]
                out = [r for r in ev if r["kind"] != "ended"] + tail \
                    + [r for r in ev if r["kind"] == "ended"]
                next(e for e in out if e["kind"] == "ended")["event"]["edge_events"] = len(tail)
                return _renumber(out)
            return {"events": with_context(d), "dash_events": with_context(dash)}
        res = case("jsonl-edge-identity-context-additive", None, edge_identity_context)
        for check in ("AGREE-EDGE-EVENTS", "TERMINAL-SWEEP"):
            rows = res.rows if res else []
            if not any(r["check"] == check and r["status"] == "pass" for r in rows):
                failures.append(f"identity-context-{check}-not-compared")

        # --- O3: invalid clocks fail open (sol 3) ---------------------------
        # Missing/non-integer/backwards timestamps skip cadence silently
        # with no other check failing. Each pair below is a bucket jump
        # (a class change), so cadence itself stays quiet and only the
        # clock verdict can fail.
        def clock_stages(s, d, first_at, second_at):
            n = _edge(d, cid(s, "P1"), s.mid["A"])["entries"]["count"]
            prev = (1 << (count_bucket(n) - 1)) - 1
            assert count_bucket(prev) != count_bucket(n), (prev, n)
            return drift_stages(s, d, "P1", [(prev, first_at), (n, second_at)])

        def clock_null(s, d, dash):
            return clock_stages(s, d, T0 + 500, None)
        case("edge-clock-null", "EDGE-CLOCK", clock_null)

        def clock_string(s, d, dash):
            return clock_stages(s, d, T0 + 500, "not-a-clock")
        case("edge-clock-string", "EDGE-CLOCK", clock_string)

        def clock_backwards(s, d, dash):
            return clock_stages(s, d, T0 + 1500, T0 + 500)
        case("edge-clock-backwards", "EDGE-CLOCK", clock_backwards)

        # O3 unsigned range (fix round 1): at_ns is a u64 CLOCK_MONOTONIC
        # stamp — exact int type (never bool) within 0..u64::MAX. Each
        # invalid stamp sits where monotonicity alone cannot catch it.
        def clock_negative(s, d, dash):
            return clock_stages(s, d, -1, T0 + 500)
        case("edge-clock-negative", "EDGE-CLOCK", clock_negative)

        def clock_bool(s, d, dash):
            return clock_stages(s, d, True, T0 + 500)
        case("edge-clock-bool", "EDGE-CLOCK", clock_bool)

        def clock_above_u64(s, d, dash):
            return clock_stages(s, d, T0 + 500, 2**64)
        case("edge-clock-above-u64", "EDGE-CLOCK", clock_above_u64)

        # O3 cross-edge order (round 2): per-edge monotonicity cannot
        # see a reversal across edges — A@late followed by B@early in
        # sequence order fails EDGE-CLOCK, while equal stamps stay
        # permitted (production reuses commit timestamps).
        def cross_edge_reversal(s, d, dash):
            ev = s.events(d)
            a = next(e for e in ev if e["kind"] == "edge_observed"
                     and e["event"].get("caller") == cid(s, "P1") and e["event"].get("module") == s.mid["A"])
            b = next(e for e in ev if e["kind"] == "edge_observed"
                     and e["event"].get("caller") == cid(s, "P2") and e["event"].get("module") == s.mid["B"])
            a["at_ns"], b["at_ns"] = b["at_ns"], a["at_ns"]
            return {"events": ev}
        case("edge-clock-cross-edge-reversal", "EDGE-CLOCK", cross_edge_reversal)

        def cross_edge_equal(s, d, dash):
            ev = s.events(d)
            a = next(e for e in ev if e["kind"] == "edge_observed"
                     and e["event"].get("caller") == cid(s, "P1") and e["event"].get("module") == s.mid["A"])
            b = next(e for e in ev if e["kind"] == "edge_observed"
                     and e["event"].get("caller") == cid(s, "P2") and e["event"].get("module") == s.mid["B"])
            b["at_ns"] = a["at_ns"]
            return {"events": ev}
        case("edge-clock-cross-edge-equal-pass", None, cross_edge_equal)

        # --- O4: preadmission checks the wrong event (astra B2) --------------
        # The binder's Rule 3 rejects ROWS recorded before admission
        # (native_binding.rs:777: row.recorded_at_ns < first_seen_ns),
        # but the oracle compared the ledger's first call — including the
        # excluded acquisition C_GetFunctionList — against admission, so a
        # legitimate table-before-observer + use-after-admission edge
        # fails. The rejection must rest on evidence that an attached
        # entry produced a row before admission.
        def preadmission_legit_held(s, d, dash):
            sd = s.stop_doc()
            first = min(u[0] for c, _p, _st, _g, _e, _sp, uses in s.images if c == "P6"
                        for u in uses.values())
            row = first + MS
            sd["callers"][0]["first_seen_ns"] = first + MS // 2
            sd["edges"][0]["entries"]["first_seen_ns"] = row
            sd["edges"][0]["entries"]["coverage"]["since_ns"] = row
            # Mid-workload since: the setup acquisition missed, so the
            # edge drops the synth's predating +1 (round 2).
            sd["edges"][0]["entries"]["count"] = 1
            return {"stop_doc": sd}
        case("preadmission-held-table-before-observer", None, preadmission_legit_held)

        # --- O5: a counted row that ends early ------------------------------
        # An early until_ns must not clip the window and hide lost calls; one
        # that covers every call leaves the count exact.
        def counted_until_bypass(s, d, dash):
            match = re.search(r"fn=C_Initialize mech=- n=1 bad=0 phase=setup t0=\d+ t1=(\d+)",
                              s.ledgers["P2"])
            edge = _edge(d, cid(s, "P2"), s.mid["B"])
            edge["entries"]["coverage"]["until_ns"] = int(match.group(1))
            edge["entries"]["count"] = 1
        case("counted-until-frozen-bypass", "COUNT-UNTIL", counted_until_bypass)

        def counted_until_the_end(s, d, dash):
            edge = _edge(d, cid(s, "P2"), s.mid["B"])
            edge["entries"]["coverage"]["until_ns"] = d["observation"]["ended_ns"]

        def counted_until_the_end_one_short(s, d, dash):
            counted_until_the_end(s, d, dash)
            _edge(d, cid(s, "P2"), s.mid["B"])["entries"]["count"] -= 1
        case("counted-until-the-end", None, counted_until_the_end)
        case("counted-until-the-end-one-short", "COUNT-EXACT", counted_until_the_end_one_short)

        # --- O6: uncounted evidence vs gap suppression (astra A5) ------------
        # caller_registry's bounded output can suppress the pair-insert gap
        # while the edge retains valid uncounted coverage plus its
        # PairInsertFailure detail — that legitimate case fails
        # UNCOUNTED-EVIDENCE. Suppressed evidence is explicitly
        # nonqualifying (neither pass nor fail).
        def uncounted_suppressed(s, d, dash):
            uncounted_edge(s, d)
            d["gaps_suppressed"] = 1
            return {"events": s.events(d)}
        res = case("uncounted-gap-suppressed", None, uncounted_suppressed)
        row = next((r for r in res.rows if r["run"] == "system" and r["check"] == "UNCOUNTED-EVIDENCE"),
                   None)
        if row is None or row["status"] != "nonqualifying":
            failures.append("uncounted-gap-suppressed-not-nonqualifying")

        # --- O7: saturation cap bounds (astra A6) ---------------------------
        # Production's cap is fixed at u64::MAX (MAX_EDGE_ENTRY_COUNT,
        # src/inventory/mod.rs edge_json): the document can never invent its
        # own saturation exemption. Small-cap arithmetic lives here as
        # unit checks, separate from artifact qualification (which
        # requires the fixed cap).
        arith = [
            saturation_coherent(7, True, 7),
            count_window_ok(7, True, 36, 37),
            not saturation_coherent(5, True, 7),
            not saturation_coherent(7, False, 7),
            count_window_ok(36, False, 36, 37),
            not count_window_ok(5, False, 36, 37),
        ]
        if not all(arith):
            failures.append("saturated-arithmetic-shape")

        def forged_cap_one(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"].update(count=1, saturated=True, cap=1)
        case("saturated-forged-cap-one", "COUNT-SATURATED", forged_cap_one)

        def cap_none(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"].update(cap=None)
        case("saturated-cap-none", "COUNT-SATURATED", cap_none)

        def saturated_off_cap(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"].update(count=5, saturated=True)
        case("saturated-count-off-cap", "COUNT-SATURATED", saturated_off_cap)

        def unsaturated_at_cap(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"].update(count=U64_MAX, saturated=False)
        case("unsaturated-count-at-cap", "COUNT-SATURATED", unsaturated_at_cap)

        def flag_nonbool(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"].update(count=U64_MAX, saturated=1)
        case("saturated-flag-nonbool", "COUNT-SATURATED", flag_nonbool)

        def count_bool(s, d, dash):
            e = _edge(d, cid(s, "P1"), s.mid["A"])
            e["entries"].update(count=True)
        case("saturated-count-bool", "COUNT-SATURATED", count_bool)

        # --- Part C: unidentified-caller pid lists ----------------------
        # Production shapes every unbound_use with images/pids
        # (src/inventory/mod.rs module_json): one pid entry per image,
        # oldest first call first, saturation coherent, images within
        # rows, and no identity on a pid entry.
        def _unbound(s, d, **kw):
            use = {"first_ns": T0, "rows": 2, "reasons": {"no_live_caller": 2}, "entries": 2,
                   "images": 2, "images_saturated": False,
                   "pids": [{"pid_host": 11, "first_call_ns": T0},
                            {"pid_host": 12, "first_call_ns": T0 + 10}],
                   "pids_dropped": 0}
            use.update(kw)
            m = next(m for m in d["modules"] if m["id"] == s.mid["A"])
            m["unbound_use"] = use
        case("unbound-pids-valid", None, lambda s, d, dash: _unbound(s, d))

        def pids_len(s, d, dash):
            _unbound(s, d, pids=[{"pid_host": 11, "first_call_ns": T0}])
        case("unbound-pids-len", "UNBOUND-PIDS", pids_len)

        def pids_dropped(s, d, dash):
            _unbound(s, d, pids_dropped=1)
        case("unbound-pids-dropped", "UNBOUND-PIDS", pids_dropped)

        def pids_saturated(s, d, dash):
            _unbound(s, d, images_saturated=True)
        case("unbound-pids-saturated", "UNBOUND-PIDS", pids_saturated)

        def pids_unsorted(s, d, dash):
            _unbound(s, d, pids=[{"pid_host": 12, "first_call_ns": T0 + 10},
                                 {"pid_host": 11, "first_call_ns": T0}])
        case("unbound-pids-unsorted", "UNBOUND-PIDS", pids_unsorted)

        def pids_identity(s, d, dash):
            _unbound(s, d, pids=[{"pid_host": 11, "first_call_ns": T0, "exe": "/bin/x"},
                                 {"pid_host": 12, "first_call_ns": T0 + 10}])
        case("unbound-pids-identity", "UNBOUND-PIDS", pids_identity)

        def pids_host_bool(s, d, dash):
            _unbound(s, d, pids=[{"pid_host": True, "first_call_ns": T0},
                                 {"pid_host": 12, "first_call_ns": T0 + 10}])
        case("unbound-pids-host-bool", "UNBOUND-PIDS", pids_host_bool)

        # --- Unidentified-caller executables ---------------------------
        # The optional `executables` array (src/inventory/mod.rs
        # module_json): one complete record per image in pid order —
        # exe, dev {major, minor}, ino, resolution, the identity pair,
        # pid_host, first_call_ns, calls_at_least — with the finite
        # resolution vocabulary, a path exactly on resolved verdicts, a
        # nonzero triple exactly when an EXEC joined, and the identity
        # pair mirroring the resolver (sorted distinct candidates, present
        # exactly when a path shows with the shown path among them, the
        # flag past one candidate).
        def _exes(s, d, **kw):
            exes = [{"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99, "resolution": "system_index",
                     "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                     "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                    {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0, "resolution": "exec_record_lost",
                     "identity_ambiguous": False, "identity_candidates": [],
                     "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}]
            _unbound(s, d, executables=exes, **kw)
        case("unbound-exes-valid", None, lambda s, d, dash: _exes(s, d))
        case("unbound-exes-absent-valid", None, lambda s, d, dash: _unbound(s, d))

        def exes_len(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "system_index",
                                          "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2}])
        case("unbound-exes-len", "UNBOUND-EXES", exes_len)

        def exes_keys(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "system_index",
                                          "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                                          "pid_host": 11, "first_call_ns": T0},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-keys", "UNBOUND-EXES", exes_keys)

        def exes_resolution(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "guessed",
                                          "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-resolution", "UNBOUND-EXES", exes_resolution)

        def exes_path_mismatch(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "path_unknown",
                                          "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-path-mismatch", "UNBOUND-EXES", exes_path_mismatch)

        def exes_pair_mismatch(s, d, dash):
            _unbound(s, d, executables=[{"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "path_unknown",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-pair-mismatch", "UNBOUND-EXES", exes_pair_mismatch)

        def exes_order(s, d, dash):
            _unbound(s, d, executables=[{"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1},
                                         {"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "system_index",
                                          "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2}])
        case("unbound-exes-order", "UNBOUND-EXES", exes_order)

        def exes_calls_bool(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "system_index",
                                          "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": True},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-calls-bool", "UNBOUND-EXES", exes_calls_bool)

        def exes_ambiguous_valid(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/snap/a/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "scan_learned",
                                          "identity_ambiguous": True,
                                          "identity_candidates": ["/snap/a/tool", "/snap/b/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-ambiguous-valid", None, exes_ambiguous_valid)

        def exes_legacy_keys(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/usr/bin/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "system_index", "pid_host": 11,
                                          "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost", "pid_host": 12,
                                          "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-legacy-keys", "UNBOUND-EXES", exes_legacy_keys)

        def exes_identity_unsorted(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/snap/a/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "scan_learned",
                                          "identity_ambiguous": True,
                                          "identity_candidates": ["/snap/b/tool", "/snap/a/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-identity-unsorted", "UNBOUND-EXES", exes_identity_unsorted)

        def exes_identity_flag(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/snap/a/tool", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "scan_learned",
                                          "identity_ambiguous": False,
                                          "identity_candidates": ["/snap/a/tool", "/snap/b/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-identity-flag", "UNBOUND-EXES", exes_identity_flag)

        def exes_identity_shown(s, d, dash):
            _unbound(s, d, executables=[{"exe": "/usr/bin/other", "dev": {"major": 0, "minor": 8}, "ino": 99,
                                          "resolution": "system_index",
                                          "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-identity-shown", "UNBOUND-EXES", exes_identity_shown)

        def exes_identity_unresolved(s, d, dash):
            _unbound(s, d, executables=[{"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exe_unavailable",
                                          "identity_ambiguous": False, "identity_candidates": ["/usr/bin/tool"],
                                          "pid_host": 11, "first_call_ns": T0, "calls_at_least": 2},
                                         {"exe": None, "dev": {"major": 0, "minor": 0}, "ino": 0,
                                          "resolution": "exec_record_lost",
                                          "identity_ambiguous": False, "identity_candidates": [],
                                          "pid_host": 12, "first_call_ns": T0 + 10, "calls_at_least": 1}])
        case("unbound-exes-identity-unresolved", "UNBOUND-EXES", exes_identity_unresolved)

        # --- O8: receipt boundary proof (astra A7, corrected round 2) ----
        # The C_GetFunctionList exclusion is acquisition-only AND
        # missed-only: the setup-phase dlsym call that receipts the
        # table counts unless a legacy attach-side line ending at/after
        # its own end but strictly before the edge's first BPF row
        # proves a later recording call. Phase, name, mechanism, and
        # the first-row time alone never exempt it — an armed
        # acquisition can itself create the first row (SoftHSM: export
        # == table slot). LEDGER-COUNTS pins exactly one setup
        # C_GetFunctionList per provider, so the fixture never holds an
        # ambiguous second one.
        def _line(fn, phase, n, t0, t1):
            return {"module": "/prov/a/libsofthsm2.so", "fn": fn, "mech": "-", "n": n, "bad": 0,
                    "phase": phase, "t0": t0, "t1": t1}
        acq = _line("C_GetFunctionList", "setup", 1, T0 + 1, T0 + 2)
        armed = _line("C_GetFunctionList", "main", 2, T0 + 3, T0 + 4)
        digest = _line("C_Digest", "main", 3, T0 + 5, T0 + 6)
        if Use([acq, armed, digest], [acq, armed, digest], T0 + 1, T0 + 6, {}).table_calls != 5:
            failures.append("o8-armed-table-call-excluded")
        if Use([acq], [acq], T0 + 1, T0 + 2, {}).table_calls != 0:
            failures.append("o8-acquisition-not-excluded")
        late = _line("C_GetFunctionList", "setup", 1, T0 + 5, T0 + 6)
        # Armed (after the first row, realistic since): counts.
        if not is_table_call("C_GetFunctionList", "setup", late, (T0 + 4, None)):
            failures.append("o8-armed-acquisition-excluded")
        # Missed: a legacy line ends after it but before the row, so
        # that line (or a later one) holds the recording call.
        if is_table_call("C_GetFunctionList", "setup", late, (T0 + 7, T0 + 6)):
            failures.append("o8-missed-acquisition-counted")
        # Predating row (synth convention: the row precedes every
        # call): the acquisition provably executed after the row
        # existed — through an armed endpoint — so it counts (round 2).
        if not is_table_call("C_GetFunctionList", "setup", late, (T0, None)):
            failures.append("o8-predating-acquisition-excluded")
        # Natural order, acquisition as the recording call (round 2):
        # no legacy line ends before the row, so it counts.
        nat_acq = _line("C_GetFunctionList", "setup", 1, T0 + 10, T0 + 10)
        if not is_table_call("C_GetFunctionList", "setup", nat_acq, (T0 + 15, None)):
            failures.append("o8-natural-acquisition-recording-excluded")
        # Natural order, acquisition missed (a legacy line ends after
        # it but before the row): excluded.
        if is_table_call("C_GetFunctionList", "setup", nat_acq, (T0 + 25, T0 + 20)):
            failures.append("o8-natural-acquisition-missed-counted")

        def armed_table_getfunctionlist(s, d, dash):
            ident = next(l for l in s.ledgers["P1"].splitlines() if l.startswith("IDENT "))
            main = re.search(r"phase=main t0=(\d+) t1=(\d+)", s.ledgers["P1"])
            led = dict(s.ledgers)
            led["P1"] += (f"LEDGER {ident.split(' ', 1)[1]} module=/prov/a/libsofthsm2.so "
                          f"fn=C_GetFunctionList mech=- n=1 bad=0 phase=main "
                          f"t0={main.group(1)} t1={main.group(2)}\n")
            return {"ledgers": led}
        case("armed-table-getfunctionlist", "LEDGER-COUNTS", armed_table_getfunctionlist)

        # O8 post-arming acquisition (fix round 1): P7 loads the
        # provider, waits, then invokes C_GetFunctionList through dlsym
        # — after the first BPF row, so the acquisition provably
        # traversed an armed endpoint (SoftHSM: export == table slot)
        # and counts. 28 (27 table + the armed acquisition) qualifies;
        # 27 (dropping it) fails.
        def armed_acquisition_ledger(s, d, count):
            led = dict(s.ledgers)
            pat_acq = re.compile(r"(fn=C_GetFunctionList mech=- n=1 bad=0 phase=setup t0=)(\d+)( t1=)(\d+)")
            pat_init = re.compile(r"(fn=C_Initialize mech=- n=1 bad=0 phase=setup t0=)(\d+)( t1=)(\d+)")
            assert len(pat_acq.findall(led["P7"])) == 1
            assert len(pat_init.findall(led["P7"])) == 1
            acq = pat_acq.search(led["P7"])
            init = pat_init.search(led["P7"])
            # Swap the two setup lines' stamps wholesale, so the phase
            # intervals (and LEDGER-COUNTS/PHASES) are unchanged but the
            # acquisition dlsym lands after C_Initialize ...
            led["P7"] = pat_acq.sub(
                lambda m: f"{m.group(1)}{init.group(2)}{m.group(3)}{init.group(4)}", led["P7"], count=1)
            led["P7"] = pat_init.sub(
                lambda m: f"{m.group(1)}{acq.group(2)}{m.group(3)}{acq.group(4)}", led["P7"], count=1)
            # ... with the first BPF row between them (mid-gap).
            since = (int(acq.group(4)) + int(init.group(2))) // 2
            edge = _edge(d, cid(s, "P7"), s.mid["A"])
            edge["entries"]["coverage"]["since_ns"] = since
            edge["entries"]["first_seen_ns"] = since
            edge["entries"]["count"] = count
            return {"ledgers": led}

        def armed_acquisition_correct(s, d, dash):
            return armed_acquisition_ledger(s, d, 28)
        case("armed-acquisition-counted-pass", None, armed_acquisition_correct)

        def armed_acquisition_short(s, d, dash):
            return armed_acquisition_ledger(s, d, 27)
        case("armed-acquisition-missing-fails", "COUNT-EXACT", armed_acquisition_short)

        # O8 acquisition as the recording call (round 2): P7's natural
        # order (acquisition dlsym before C_Initialize — the fixture's
        # own order) with the first BPF row between them. No legacy
        # line ends before the row, so the acquisition holds the
        # recording call and counts: 28 qualifies with COUNT-EXACT
        # engaged; 27 fails it.
        def natural_acquisition_ledger(s, d, count):
            led = s.ledgers["P7"]
            acq = re.search(r"fn=C_GetFunctionList mech=- n=1 bad=0 phase=setup t0=\d+ t1=(\d+)", led)
            init = re.search(r"fn=C_Initialize mech=- n=1 bad=0 phase=setup t0=(\d+)", led)
            acq_t1, init_t0 = int(acq.group(1)), int(init.group(1))
            assert acq_t1 < init_t0, (acq_t1, init_t0)
            since = (acq_t1 + init_t0) // 2
            edge = _edge(d, cid(s, "P7"), s.mid["A"])
            edge["entries"]["coverage"]["since_ns"] = since
            edge["entries"]["first_seen_ns"] = since
            edge["entries"]["count"] = count

        def natural_acquisition_correct(s, d, dash):
            natural_acquisition_ledger(s, d, 28)
        res = case("acquisition-first-record-natural-pass", None, natural_acquisition_correct)
        if not any(r["run"] == "system" and r["cell"] == "P7" and r["check"] == "COUNT-EXACT"
                   and r["status"] == "pass" for r in res.rows):
            failures.append("acquisition-first-record-natural-misses-exact")

        def natural_acquisition_short(s, d, dash):
            natural_acquisition_ledger(s, d, 27)
        case("acquisition-first-record-natural-short-fails", "COUNT-EXACT", natural_acquisition_short)
        # --- ledger ------------------------------------------------------------------------------------
        case("ledger-bad-rv", "LEDGER-RV", lambda s, d, dash: {"ledgers": {"P1": s.ledgers["P1"].replace(
            "fn=C_Sign mech=0x251 n=3 bad=0", "fn=C_Sign mech=0x251 n=3 bad=1")}})
        case("ledger-count", "LEDGER-COUNTS", lambda s, d, dash: {"ledgers": {"P2": s.ledgers["P2"].replace(
            "fn=C_Digest mech=0x250 n=2", "fn=C_Digest mech=0x250 n=1")}})
        case("ledger-leader-not-zombie", "LEDGER-LX-ZOMBIE", lambda s, d, dash: {"ledgers": {
            "LX": s.ledgers["LX"].replace("state=Z", "state=S")}})
        case("ledger-unflushed", "LEDGER-PARSE", lambda s, d, dash: {"ledgers": {
            "P1": s.ledgers["P1"] + "LEDGER_UNFLUSHED cell=P1 pid=1 reason=lock-held\n"}})
    failures.extend(demotion_self_test())
    if not capacity_self_test():
        failures.append("capacity-self-test")
    if failures:
        print(f"{ORACLE_ID} self-test FAILED: {failures}")
        return 1
    print(f"{ORACLE_ID} self-test passed")
    return 0


CAPACITY_MANIFEST = "p11scope-inventory-capacity/1"


class CapacityCleanupError(ValueError):
    """Retain workload and resource failures after attempting every owned cleanup."""

    def __init__(self, original, failures):
        self.original, self.failures = original, tuple(failures)
        detail = f"{original}; " if original is not None else ""
        detail += "capacity cleanup failures: " + "; ".join(
            f"{label}: {type(error).__name__}: {error}" for label, error in self.failures)
        super().__init__(detail)


class CapacityCustody:
    """Enroll owned resources before validation and defer signals until safe checkpoints."""

    def __init__(self):
        self.children, self.files, self.handlers = [], [], {}
        self.interrupted, self.raised, self.depth = None, False, 0

    def __enter__(self):
        import signal

        self.depth += 1
        try:
            for number in (signal.SIGTERM, signal.SIGINT):
                self.handlers[number] = signal.getsignal(number)
                signal.signal(number, self.record_signal)
            self.depth -= 1
            self.checkpoint()
        except BaseException:
            for number, handler in self.handlers.items():
                signal.signal(number, handler)
            raise
        finally:
            self.depth = 0
        return self

    def record_signal(self, number, _frame):
        if self.interrupted is None:
            self.interrupted = number
        self.checkpoint()

    def checkpoint(self):
        if self.interrupted is not None and not self.raised and self.depth == 0:
            self.raised = True
            raise ValueError(f"capacity runner interrupted by signal{self.interrupted}")

    def launch(self, arguments, **kwargs):
        import subprocess

        self.checkpoint()
        self.depth += 1
        try:
            child = subprocess.Popen(arguments, **kwargs)
            self.children.append(child)
        finally:
            self.depth -= 1
        self.checkpoint()
        return child

    def run(self, arguments, **kwargs):
        import subprocess

        check = kwargs.pop("check", False)
        timeout = kwargs.pop("timeout", None)
        data = kwargs.pop("input", None)
        if data is not None:
            kwargs["stdin"] = subprocess.PIPE
        if kwargs.pop("capture_output", False):
            kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        child = self.launch(arguments, **kwargs)
        stdout, stderr = child.communicate(input=data, timeout=timeout)
        self.checkpoint()
        result = subprocess.CompletedProcess(arguments, child.returncode, stdout, stderr)
        if check:
            result.check_returncode()
        return result

    def open(self, path):
        self.checkpoint()
        self.depth += 1
        try:
            handle = open(path, "w", encoding="utf-8")
            self.files.append(handle)
        finally:
            self.depth -= 1
        self.checkpoint()
        return handle

    def __exit__(self, _kind, original, _traceback):
        import signal
        import subprocess
        import time

        errors = []

        def attempt(label, operation):
            try:
                return True, operation()
            except BaseException as error:
                errors.append((label, error))
                return False, None

        self.depth += 1
        try:
            for child in self.children:
                ok, status = attempt(f"poll pid{child.pid}", child.poll)
                if not ok or status is None:
                    attempt(f"terminate pid{child.pid}", child.terminate)
            deadline = time.monotonic() + 3
            for child in self.children:
                try:
                    child.wait(timeout=max(0, deadline - time.monotonic()))
                    continue
                except subprocess.TimeoutExpired:
                    pass
                except BaseException as error:
                    errors.append((f"wait pid{child.pid}", error))
                attempt(f"kill pid{child.pid}", child.kill)
            deadline = time.monotonic() + 5
            for child in self.children:
                attempt(f"reap pid{child.pid}", lambda child=child: child.wait(timeout=max(0, deadline - time.monotonic())))
                for name in ("stdin", "stdout", "stderr"):
                    ok, handle = attempt(f"get {name} pid{child.pid}", lambda child=child, name=name: getattr(child, name))
                    if ok and handle is not None:
                        attempt(f"close {name} pid{child.pid}", handle.close)
            for handle in self.files:
                attempt("close output", handle.close)
        finally:
            for number, handler in self.handlers.items():
                attempt(f"restore signal{number}", lambda number=number, handler=handler: signal.signal(number, handler))
            self.depth -= 1
        if errors:
            raise CapacityCleanupError(original, errors) from original
        if original is None:
            self.checkpoint()
        return False


def capacity_prepare(directory, population, demand=8192, custody=None):
    """Build owned target inputs; never execute or inspect an observer here."""
    from pathlib import Path
    import runpy
    import shutil
    import subprocess

    run = custody.run if custody else subprocess.run

    root = Path(__file__).resolve().parents[1]
    output = Path(directory)
    output.mkdir(mode=0o755, parents=True)
    output.chmod(0o755)
    binaries = output / "bin"
    binaries.mkdir(mode=0o755)
    binaries.chmod(0o755)
    provider_dir = output / "providers"
    provider_dir.mkdir(mode=0o755)
    provider_dir.chmod(0o755)
    pin = runpy.run_path(str(root / "scripts/mapped-provider-pin.py"))["pin"]

    def compile_fixture(name, source, flags):
        path = binaries / name
        # -I serves the shared pkcs11-types.h the ledger fixture includes.
        run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
             "-I", str(root / "tests/fixtures"),
             "-o", str(path), str(root / source)], check=True, timeout=30)
        path.chmod(0o755)
        return path

    driver = compile_fixture("driver", "tests/fixtures/catalog-driver.c", ["-ldl"])

    def enumerate_surface(path, label):
        ledger = output / f"surface-{label}.jsonl"
        completed = run([str(driver), "--ready", str(output / f"ready-{label}"),
                         "--call", "--surface", str(ledger), "--control", str(path)],
                        input="quit\n", text=True, capture_output=True, timeout=15)
        if completed.returncode:
            raise ValueError(f"independent surface enumeration failed:{completed.stderr}")
        surface = next(row for row in load_jsonl(ledger) if row["kind"] == "surface")
        held_pin = pin(str(path))
        if capacity_object(surface) != capacity_object(held_pin):
            raise ValueError("target surface and independent held-FD mapping differ")
        return surface["offsets"]

    manifest = {"manifest": CAPACITY_MANIFEST, "population": population, "limit": 8192,
                "expect_lane": "scan", "providers": [], "owners": [], "phases": [],
                "native_owner_activation": False}

    def copy_provider(template, offsets, index, implementation=None):
        path = provider_dir / f"provider-{index:03d}.so"
        shutil.copyfile(template, path)
        path.chmod(0o755)
        facts = {"key": f"p{index}", "path": str(path), "pin": pin(str(path)), "offsets": offsets}
        if implementation:
            facts["implementation"] = implementation
        manifest["providers"].append(facts)
        return facts

    if population == "real":
        soft = Path(os.environ.get("MODULE", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"))
        trust = Path(os.environ.get("TRUST_MODULE", "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so"))
        if not soft.is_file() or not trust.is_file():
            raise ValueError("real capacity cell needs installed SoftHSM and p11-kit-trust")
        soft_offsets = enumerate_surface(soft, "softhsm")
        trust_offsets = enumerate_surface(trust, "trust")
        distinct = len(set(soft_offsets))
        count = (6530 - len(set(trust_offsets))) // distinct + 1
        for index in range(count):
            copy_provider(soft, soft_offsets, index, "SoftHSM")
        manifest["providers"].append({"key": "trust", "path": str(trust), "pin": pin(str(trust)),
                                      "offsets": trust_offsets, "implementation": "p11-kit-trust"})
        compile_fixture("ledger", "tests/fixtures/public-cli/inventory-ledger.c", ["-O1", "-ldl", "-lpthread"])
    else:
        if population in ("boundary", "refusal") and demand not in (4097, 6531, 8192, 32769):
            raise ValueError("boundary demand must be4097,6531,8192,32769")
        if population not in ("boundary", "growth", "owners", "refusal"):
            raise ValueError("unknown capacity population")
        full_unique = 1 if population == "owners" else 68
        template = compile_fixture("full.so", "crates/discover/tests/fixture/version_matrix.c",
                                   ["-shared", "-fPIC", f"-DCAPACITY_UNIQUE={full_unique}"])
        offsets = enumerate_surface(template, "full")
        if len(set(offsets)) != full_unique:
            raise ValueError("full canonical surface includes unexpected physical targets")
        if population == "owners":
            count, remainder = 257, 0
            manifest["owner_demand"] = 257
        elif population == "growth":
            count, remainder = 97, 0
        else:
            count, remainder = divmod(demand, len(set(offsets)))
        for index in range(count):
            copy_provider(template, offsets, index)
        if remainder:
            tail = compile_fixture("tail.so", "crates/discover/tests/fixture/version_matrix.c",
                                   ["-shared", "-fPIC", f"-DCAPACITY_UNIQUE={remainder}"])
            tail_offsets = enumerate_surface(tail, "tail")
            if len(set(tail_offsets)) != remainder:
                raise ValueError("tail includes unexpected acquisition exports/table targets")
            copy_provider(tail, tail_offsets, count)
        if population == "growth":
            replacement = copy_provider(template, offsets, count)
            replacement["replacement_source"] = replacement["path"]
            replacement["path"] = manifest["providers"][0]["path"]
    manifest["demand"] = len({(*capacity_object(provider["pin"]), offset)
                              for provider in manifest["providers"] for offset in provider["offsets"]})
    if population == "boundary" and manifest["demand"] != demand:
        raise ValueError("independent mapped object/offset union does not equal requested boundary")
    if population == "refusal":
        if manifest["demand"] != demand:
            raise ValueError("independent mapped object/offset union does not equal requested refusal demand")
        manifest["refusal_limit"] = demand - 1
    with open(output / "capacity.json", "w", encoding="utf-8") as stream:
        json.dump(manifest, stream)
    return manifest


# The attach receipt's backlog marker (DEFERRED_ATTACH_SUBJECT in
# src/discovery/inventory_coordinator.rs): a pass that records or repeats no
# gap with this subject and a per-receipt "still deferred" reason drained
# its kernel attach backlog. Sticky "failed to attach" gaps never drain;
# they are terminal and must not block the gate (the COUNT judgment
# prices them), and neither do the stop-time folded summaries ("still
# deferred at stop"): terminal accounting appended after the last pass,
# not live backlog. The old failure subject stays matched for recorded
# streams that predate the fold.
ATTACH_DEFERRED_SUBJECTS = ("native endpoint attach failed",
                            "native endpoint attach deferred")
ATTACH_DEFERRED_MARKER = "still deferred when the receipt closed"


def capacity_attach_drained(rows):
    """True once a pass committed after the last deferred-attach gap activity.

    Gap rows stamped at `ended` are the shutdown flush (retained gap
    identities re-bumped without new backlog); the live gate never sees
    them, but post-hoc checks must not mistake them for backlog. A final
    receipt's own deferred records stamp earlier and still count.
    """
    ended_ns = next((row.get("at_ns") for row in rows if row.get("kind") == "ended"), None)
    deferred_indexes = set()
    last_deferred_ns = None
    last_pass_ns = None
    for row in rows:
        if row.get("kind") == "ended":
            break
        at_ns = row.get("at_ns") or 0
        if ended_ns is not None and at_ns >= ended_ns \
                and row.get("kind") in ("gap_recorded", "gap_repeated"):
            continue
        event = row.get("event") or {}
        if row.get("kind") == "gap_recorded":
            if event.get("subject") in ATTACH_DEFERRED_SUBJECTS \
                    and ATTACH_DEFERRED_MARKER in (event.get("reason") or ""):
                deferred_indexes.add(event.get("index"))
                last_deferred_ns = at_ns
        elif row.get("kind") == "gap_repeated":
            if event.get("index") in deferred_indexes:
                last_deferred_ns = at_ns
        elif row.get("kind") == "pass_committed" and not event.get("final"):
            last_pass_ns = at_ns
    return last_pass_ns is not None and (last_deferred_ns is None or last_pass_ns > last_deferred_ns)


def wait_until_attach_drained(deadline, rows_fn, custody, observer):
    """Block until the attach backlog drains, the observer exits, or the deadline passes.

    The drained state is checked before the deadline: a late growth-phase
    call whose window already elapsed still returns when the backlog has
    drained instead of failing on the spent budget.
    """
    import time
    while True:
        custody.checkpoint()
        if capacity_attach_drained(rows_fn()):
            return
        if time.monotonic() >= deadline:
            raise ValueError("attach backlog did not drain within the capture window")
        if observer is not None and observer.poll() is not None:
            raise ValueError("observer exited before attach drained")
        time.sleep(2)


def capacity_run(binary, base, lane, population, limit, demand, uid, gid):
    """Root-scheduled public runner. Task2 prepares this; Task3 executes it."""
    with CapacityCustody() as custody:
        return capacity_run_owned(binary, base, lane, population, limit, demand, uid, gid, custody)


def capacity_run_owned(binary, base, lane, population, limit, demand, uid, gid, custody):
    """Real mechanisms retain the existing four-module-per-process ledger."""
    from pathlib import Path
    import select
    import signal
    import subprocess
    import time

    directory = Path(tempfile.mkdtemp(prefix="capacity-", dir=base))
    directory.chmod(0o755)
    manifest = capacity_prepare(directory / "inputs", population, demand, custody)
    inputs = directory / "inputs"
    manifest.update(limit=limit, expect_lane=lane, require_retirement="closed", require_reload=population == "growth",
                    event_log="inventory.jsonl")
    providers = {provider["key"]: provider for provider in manifest["providers"]}
    # Quiet-host drain estimate: the observer paces kernel attach at 512
    # endpoints per pass, so the capture window must fit the drain passes
    # (~30s each with margin) plus the burst, settle, and SIGINT cleanup.
    drain_passes = 2 + (demand + 511) // 512
    duration = int(os.environ.get("CAPACITY_DURATION", str(min(600, max(180, 60 + 30 * drain_passes)))))
    wait_seconds = int(os.environ.get("CAPACITY_WAIT_S", "60"))
    if not 1 <= duration <= 600 or not 1 <= wait_seconds <= 120:
        raise ValueError("capacity duration/wait outside bounded runner ranges")
    controllers, ledger_targets = [], []
    observer = None
    stream = directory / "inventory.jsonl"
    report_path = directory / "inventory.json"

    def open_log(name):
        return custody.open(directory / name)

    def wait_for(predicate, label):
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            custody.checkpoint()
            if predicate():
                return
            if observer is not None and observer.poll() is not None:
                raise ValueError(f"observer exited before{label}")
            time.sleep(0.1)
        raise ValueError(f"bounded wait failed:{label}")

    def events():
        if not stream.exists():
            return []
        rows = []
        for line in stream.read_text().splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                break  # writer's current final line
        return rows

    def passes():
        return sum(row["kind"] == "pass_committed" and not row["event"].get("final") for row in events())

    def settle():
        wanted = passes() + 2
        wait_for(lambda: passes() >= wanted, "two completed passes")

    def wait_for_attach_drain():
        # The observer paces kernel attach per pass; the burst must wait
        # for the backlog to drain or calls land on unarmed endpoints and
        # COUNT fails. The deadline reserves the burst, settle passes, and
        # SIGINT cleanup inside the capture window; failing loudly here
        # beats firing blind.
        deadline = launch_ns + max(duration - 90, 60)
        wait_until_attach_drained(deadline, events, custody, observer)

    def command(child, text):
        custody.checkpoint()
        if child.poll() is not None:
            raise ValueError("capacity target exited")
        child.stdin.write(text + "\n")
        child.stdin.flush()
        readable, _, _ = select.select([child.stdout], [], [], wait_seconds)
        if not readable or child.stdout.readline().strip() != "OK":
            raise ValueError(f"target command did not complete:{text}")

    def workload_directory(name):
        path = directory / name
        path.mkdir(mode=0o700)
        os.chown(path, uid, gid)
        return path

    def target_prefix(conf=None):
        # A direct unprivileged fixture self-test uses its own identity. The
        # public shell runner still requires a root observer and nonroot UID.
        prefix = ([] if uid == os.geteuid() and gid == os.getegid() else
                  ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "--no-new-privs"])
        prefix += ["env", "-i", "PATH=/usr/bin:/bin", "HOME=/nonexistent", "LC_ALL=C"]
        if conf:
            prefix.append(f"SOFTHSM2_CONF={conf}")
        return prefix

    def catalog(name, keys):
        path = workload_directory(name)
        ledger = path / "surface.jsonl"
        ready = path / "ready"
        child = custody.launch([*target_prefix(), str(inputs / "bin/driver"), "--ready", str(ready),
                                  "--surface", str(ledger), "--control", "--call", "--sleep", str(duration + 120),
                                  *[providers[key]["path"] for key in keys]], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=open_log(f"{name}.stderr"), text=True)
        wait_for(lambda: ready.exists() or child.poll() is not None, f"target{name}ready")
        if child.poll() is not None:
            raise ValueError(f"target{name}failed")
        identity = next(row for row in load_jsonl(ledger) if row["kind"] == "owner")
        manifest["owners"].append({**identity, "providers": keys, "ledger": str(ledger.relative_to(directory))})
        controllers.append(child)
        return child, manifest["owners"][-1]

    def record_phase(name, keys):
        settle()
        manifest["phases"].append({"name": name, "providers": list(keys),
                                    "stream": "inventory.jsonl", "until_ns": time.monotonic_ns()})

    def save_manifest():
        with open(directory / "capacity.json", "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)

    custody.checkpoint()
    keys = list(providers)
    if population == "refusal":
        if manifest["demand"] != limit + 1 or limit != manifest.get("refusal_limit"):
            raise ValueError("refusal cell needs demand exactly one above the selected budget")
    elif manifest["demand"] > limit:
        raise ValueError("positive population exceeds selected budget")
    if population == "owners":
        for index, key in enumerate(keys):
            catalog(f"owner-{index:03d}", [key])
    elif population == "growth":
        growth, owner = catalog("growth", keys[:32])
        owner["providers"] = keys
    elif population in ("boundary", "refusal"):
        catalog(population, keys)
    else:
        # The already installed trust provider has a valid read-only
        # Initialize/GetInfo/Finalize protocol; no hardware token login.
        trust_child, _owner = catalog("trust", ["trust"])
        soft_keys = [key for key in keys if key != "trust"]
        for index in range(0, len(soft_keys), 4):
            group = soft_keys[index:index + 4]
            path = workload_directory(f"real-{index // 4:03d}")
            tokens = path / "tokens"
            tokens.mkdir(mode=0o700)
            os.chown(tokens, uid, gid)
            conf = path / "softhsm2.conf"
            conf.write_text(f"directories.tokendir = {tokens}\nobjectstore.backend = file\nlog.level = ERROR\n")
            conf.chmod(0o644)
            initialized = custody.run([*target_prefix(conf), "softhsm2-util", "--init-token", "--free",
                                          "--label", "capacity", "--so-pin", "5678", "--pin", "1234"],
                                         stdout=open_log(f"real-{index}.token"), stderr=subprocess.STDOUT, timeout=15)
            if initialized.returncode:
                raise ValueError("private SoftHSM token initialization failed")
            gate = path / "gate"
            ledger = path / "ledger.out"
            command_line = [*target_prefix(conf), str(inputs / "bin/ledger"), "mech", "--cell", f"R{index}",
                            "--gate", str(gate), "--iters", os.environ.get("ITERS", "4"), "--hold"]
            for key in group:
                command_line += ["--module", providers[key]["path"]]
            ledger_output = custody.open(ledger)
            child = custody.launch(command_line, stdout=ledger_output, stderr=open_log(f"real-{index}.stderr"))
            wait_for(lambda: "READY " in ledger.read_text() or child.poll() is not None, "real ledger readiness")
            if child.poll() is not None:
                raise ValueError("real mechanism setup failed")
            ledger_targets.append((child, ledger, gate, group))
    observer_args = ["env", "--default-signal=INT", "--default-signal=QUIT", binary,
                     "inventory", "--system", "--capture", lane, "--max-endpoints", str(limit),
                     "--max-scan-pids", "512", "--duration", str(duration), "-o", str(report_path),
                     "--event-log", str(stream), "--event-rotate-bytes", "1024M"]
    for path in sorted({provider["path"] for provider in providers.values()}):
        observer_args += ["--module", path]
    backend = os.environ.get("CAPACITY_ATTACH_BACKEND")
    if backend:
        if backend not in ("singles", "multi", "auto"):
            raise ValueError("invalid capacity attach backend")
        observer_args += ["--attach-backend", backend]
    observer = custody.launch(observer_args, stdout=open_log("inventory.stdout"), stderr=open_log("inventory.stderr"))
    launch_ns = time.monotonic()
    wait_for(lambda: passes() >= 2, "observer initial discovery")
    wait_for_attach_drain()
    manifest["started_ns"] = next(row["event"]["started_ns"] for row in events() if row["kind"] == "started")
    if population == "growth":
        command(growth, "call initial 7")
        record_phase("initial", keys[:32])
        for phase_name, begin, end, count in (("middle", 32, 61, 13), ("late", 61, 97, 17)):
            for key in keys[begin:end]:
                command(growth, f"load {providers[key]['path']}")
            settle()
            wait_for_attach_drain()
            command(growth, f"call {phase_name} {count}")
            record_phase(phase_name, keys[:end])
        first = providers[keys[0]]["path"]
        command(growth, f"close {first}")
        settle()
        command(growth, f"load {first}")
        settle()
        wait_for_attach_drain()
        command(growth, "call reloaded 19")
        record_phase("reloaded", keys[:97])
        command(growth, f"close {first}")
        settle()
        os.replace(providers[keys[-1]]["replacement_source"], first)
        command(growth, f"load {first}")
        settle()
        wait_for_attach_drain()
        command(growth, "call replaced 23")
        record_phase("replaced", keys)
    elif population == "real":
        command(trust_child, "init activity 1")
        command(trust_child, "info activity 11")
        command(trust_child, "final activity 1")
        for _child, _ledger, gate, _group in ledger_targets:
            gate.touch()
        for child, ledger, _gate, _group in ledger_targets:
            wait_for(lambda: "DONE " in ledger.read_text() or child.poll() is not None, "real mechanism completion")
        record_phase("activity", keys)
    else:
        for child in controllers:
            command(child, "call activity 11")
        record_phase("activity", keys)
    observer.send_signal(signal.SIGINT)
    try:
        observer.wait(timeout=wait_seconds)
    except subprocess.TimeoutExpired:
        raise ValueError("observer did not finish within bounded output/cleanup wait") from None
    if observer.returncode != 0 or not report_path.exists():
        raise ValueError(f"observer failed:{observer.returncode}")
    manifest["phases"][-1].pop("stream")
    manifest["phases"][-1].pop("until_ns")
    manifest["phases"][-1]["snapshot"] = "inventory.json"
    for child, ledger, _gate, group in ledger_targets:
        errors = []
        images = parse_ledger(ledger.read_text(), errors)
        if errors or len(images) != 1:
            raise ValueError("real workload ledger has no unique intact owner")
        image = next(iter(images.values()))
        if image.done != "ok" or len(group) > 4:
            raise ValueError("real workload did not complete its bounded group")
        normalized = directory / f"real-{child.pid}.jsonl"
        rows = [{"kind": "owner", "pid": image.pid, "start_time": image.start, "exe": image.exe}]
        # Public v2.40 ABI ordinals used by the unchanged real ledger.
        ordinals = {"C_Initialize": 0, "C_Finalize": 1, "C_GetFunctionList": 3, "C_GetSlotList": 4,
                    "C_OpenSession": 12, "C_CloseSession": 13, "C_Login": 18, "C_Logout": 19,
                    "C_DestroyObject": 22, "C_EncryptInit": 29, "C_Encrypt": 30,
                    "C_DigestInit": 37, "C_Digest": 38, "C_SignInit": 42, "C_Sign": 43, "C_GenerateKey": 58}
        maps = Path(f"/proc/{image.pid}/maps").read_text().splitlines()
        for key in group:
            provider = providers[key]
            mapped = [line.split() for line in maps if len(line.split()) >= 6 and line.split()[5] == provider["path"]
                      and "x" in line.split()[1]]
            if not mapped or image.mapped.get(provider["path"]) != provider["pin"]["ino"] or any(
                    (*[int(part, 16) for part in fields[3].split(":")], int(fields[4])) != capacity_object(provider["pin"])
                    for fields in mapped):
                raise ValueError("real owner's executable mapping differs from independent held-FD pin")
            rows.append({"kind": "surface", "pid": image.pid, "start_time": image.start,
                         "path": provider["path"], "dev": provider["pin"]["dev"], "ino": provider["pin"]["ino"],
                         "offsets": provider["offsets"]})
        for entry in image.entries:
            provider = next(providers[key] for key in group if providers[key]["path"] == entry["module"])
            if entry["bad"]:
                raise ValueError("real provider call returned an error")
            if entry["phase"] == "setup" and entry["t1"] >= manifest["started_ns"]:
                raise ValueError("disclosed pre-admission setup overlapped capture")
            rows.append({"kind": "call", "pid": image.pid, "start_time": image.start, "path": entry["module"],
                         "dev": provider["pin"]["dev"], "ino": provider["pin"]["ino"],
                         "offset": provider["offsets"][ordinals[entry["fn"]]], "n": entry["n"], "rv": 0,
                         "t0": entry["t0"], "t1": entry["t1"],
                         "phase": "pre_admission" if entry["phase"] == "setup" else "activity"})
        normalized.write_text("".join(json.dumps(row) + "\n" for row in rows))
        manifest["owners"].append({"pid": image.pid, "start_time": image.start, "exe": image.exe,
                                   "providers": group, "ledger": normalized.name})
    save_manifest()
    result = capacity_oracle(directory)
    for row in result.rows:
        if row["check"] == "CAPACITY-DENOMINATORS":
            print(f"{row['run']}: {row['detail']}")
    print(f"capacity run:{directory}")
    return report(result, str(directory / "capacity-oracle.jsonl"))


def capacity_object(pin):
    device = pin["dev"]
    if not isinstance(device, list) or len(device) != 2 or any(type(part) is not int or part < 0 for part in device):
        raise ValueError("capacity pin has no mapped device")
    if type(pin["ino"]) is not int or pin["ino"] <= 0:
        raise ValueError("capacity pin has no inode")
    return (*device, pin["ino"])


def capacity_lowering_refusal(reason, needed, limit):
    """Whole-module lowering wording, observed on a real N+1 run: names its
    needed count and the selected limit, and refuses to attach a prefix."""
    return (f"module needs {needed} more;" in reason
            and f"only {limit} attach slots are available;" in reason
            and "are in use" in reason
            and "refusing to attach a prefix" in reason)


def capacity_lifetime_refusal(reason, path, needed, limit):
    """Run-lifetime attach-set wording (production unit-pinned): names the
    module path, its needed count and the lifetime occupancy/limit."""
    noun = "endpoint" if needed == 1 else "endpoints"
    return (path in reason
            and f"needs {needed} more {noun}" in reason
            and f"of {limit} capture-lifetime endpoints" in reason
            and "refusing to add a prefix" in reason)


def capacity_stream_view(path, until_ns, final):
    """Production streams publish compact identity and lower-bound counts.

    They do not publish intermediate admission/budget snapshots. Never invent
    those fields from the target demand, or equate a bucketed count with the
    exact terminal total. Terminal JSON independently checks full admission.
    """
    rows = [row for row in load_jsonl(path) if row["at_ns"] <= until_ns]
    if not rows or rows[0]["kind"] != "started" or [row["seq"] for row in rows] != list(range(len(rows))):
        raise ValueError("capacity stream prefix is incomplete")
    callers, modules, edges, gaps = {}, {}, {}, []
    for row in rows:
        event = row["event"]
        if row["kind"] == "edge_observed":
            context = event.get("identity_context", {})
            caller, module = context.get("caller", {}), context.get("module", {})
            if caller.get("pid") is None or module.get("inode") is None:
                raise ValueError("capacity stream edge lacks its independent identity context")
            callers[caller["id"]] = {"id": caller["id"], "pid": caller["pid"], "start_time": caller["start_time"]}
            modules[module["id"]] = {"id": module["id"], "paths": [module["path"]], "identity": {
                "device": {"major": module["device_major"], "minor": module["device_minor"]},
                "inode": module["inode"]}}
            edges[(event["caller"], event["module"])] = event
        elif row["kind"] == "gap_recorded":
            gaps.append(event)
    return {"schema": SCHEMAS["inventory"], "callers": list(callers.values()), "modules": list(modules.values()),
            "edges": list(edges.values()), "gaps": gaps, "stream_only": True,
            "budgets": {"inventory_endpoints": {"limit": rows[0]["event"]["limits"]["inventory_endpoints"]}},
            "observation": final.get("observation", {})}


def capacity_refusal_judgment(directory, manifest, providers, owners, calls, all_calls, result, lane, limit, union):
    """Single-shot N+1 refusal: demand exactly one past the selected budget.

    Judges the terminal snapshot only, never an event stream. The lowering
    refuses whole modules before the attach set sees them (no gap, the
    per-pass `refused` counter untouched); run-lifetime exhaustion refuses
    with the attach-set wording plus a budget gap. Either wording names its
    needed count and limit, every owned provider is admitted whole or
    refused whole, and admitted endpoints plus refused whole-module
    surfaces sum to the independent demand. Late over-budget growth is a
    separate cell with its own multi-snapshot judgment.
    """
    phases = manifest["phases"]
    names = [phase["name"] for phase in phases]
    single = len(phases) == 1 and len(set(names)) == 1 and "snapshot" in phases[0] and "stream" not in phases[0]
    result.ok("capacity", "*", "CAPACITY-REFUSAL-SINGLE-SNAPSHOT", single,
              "refusal cells judge one terminal snapshot; late over-budget growth is a separate cell")
    if not single:
        return
    phase = phases[0]
    name = phase["name"]
    result.ok(name, "*", "CAPACITY-REFUSAL-COVERAGE", set(phase["providers"]) == set(providers),
              "single-shot refusal must judge every owned provider")
    doc = load_json(os.path.join(directory, phase["snapshot"]))
    result.ok(name, "*", "CAPACITY-SCHEMA", doc.get("schema") == SCHEMAS["inventory"], "wrong inventory schema")
    started = doc.get("observation", {}).get("started_ns")
    ended = doc.get("observation", {}).get("ended_ns")
    clock_valid = doc.get("clock") == {"basis": "CLOCK_MONOTONIC", "unit": "ns"} and \
        type(started) is int and type(ended) is int and 0 < started < ended
    result.ok(name, "*", "CAPACITY-WINDOW", clock_valid,
              "terminal report has no valid monotonic capture window")
    if clock_valid:
        result.ok(name, "*", "CAPACITY-WINDOW", all(
            call["t1"] < started if call["phase"] == "pre_admission" else started <= call["t0"] <= call["t1"] <= ended
            for call in all_calls), "disclosed pre-admission or claimed captured calls overlap the wrong window")
    admitted, refused, reasons = {}, {}, {}
    for key in phase["providers"]:
        provider, identity, offsets = providers[key]
        matching = [module for module in doc.get("modules", [])
                    if (module.get("identity", {}).get("device", {}).get("major"),
                        module.get("identity", {}).get("device", {}).get("minor"),
                        module.get("identity", {}).get("inode")) == identity]
        if not result.ok(name, key, "CAPACITY-PROVIDER", len(matching) == 1,
                         f"expected exactly one module for independently pinned {identity}; got {len(matching)}"):
            continue
        module = matching[0]
        result.ok(name, key, "CAPACITY-PROVIDER", provider["path"] in module.get("paths", []) and
                  module["identity"].get("sha256") == provider["pin"]["sha256"], "provider path/hash mismatch")
        admission = module.get("admission", {})
        state = admission.get("state")
        if state == "admitted":
            if result.ok(name, key, "CAPACITY-REFUSAL-VERDICT",
                         admission.get("endpoints") == len(offsets) and admission.get("reasons") == [],
                         f"admitted provider is truncated or partial: {admission}"):
                admitted[key] = module
        elif state == "refused":
            stated = admission.get("reasons", [])
            named = (admission.get("endpoints") is None and isinstance(stated, list) and 1 <= len(stated) <= 8
                     and any(capacity_lowering_refusal(reason, len(offsets), limit)
                             or capacity_lifetime_refusal(reason, provider["path"], len(offsets), limit)
                             for reason in stated if isinstance(reason, str)))
            if result.ok(name, key, "CAPACITY-REFUSAL-VERDICT", named,
                         f"refusal is partial or unnamed: {admission}"):
                refused[key] = module
                reasons[key] = stated
        else:
            result.ok(name, key, "CAPACITY-REFUSAL-VERDICT", False,
                      f"owned provider is neither admitted nor refused: {admission}")
    admitted_endpoints = sum(len(providers[key][2]) for key in admitted)
    refused_endpoints = sum(len(providers[key][2]) for key in refused)
    budget = doc.get("budgets", {}).get("inventory_endpoints", {})
    result.ok(name, "*", "CAPACITY-REFUSAL-BUDGET",
              budget.get("limit") == limit and budget.get("occupied") == admitted_endpoints
              and type(budget.get("occupied")) is int and budget["occupied"] <= limit and bool(refused)
              and admitted_endpoints + refused_endpoints == len(union),
              f"refusal budget/exact demand mismatch: {budget}; "
              f"admitted={admitted_endpoints} refused={refused_endpoints} demand={len(union)}")
    records = doc.get("budgets", {}).get("inventory_attach_modules", {})
    result.ok(name, "*", "CAPACITY-REFUSAL-RECORDS",
              records.get("limit") == limit and records.get("occupied") == len(admitted),
              f"module records must be exactly the admitted modules: {records}")
    census = doc.get("budgets", {}).get("endpoints", {})
    result.ok(name, "*", "CAPACITY-REFUSAL-CENSUS", census.get("occupied") == admitted_endpoints,
              f"retained endpoint census must equal admitted endpoints: {census}")
    refused_sizes = sorted(len(providers[key][2]) for key in refused)
    result.ok(name, "*", "CAPACITY-REFUSAL-MINIMAL",
              bool(refused_sizes) and admitted_endpoints + refused_sizes[0] > limit,
              f"refused set is not the minimal whole-module excess over the limit: "
              f"admitted={admitted_endpoints} refused={refused_sizes} limit={limit}")
    owned_paths = {provider[0]["path"] for provider in providers.values()}
    expected = [gap for gap in doc.get("gaps", []) if gap.get("subject") == "inventory attach set refused module"]
    for gap in expected:
        stated = gap.get("budget") or {}
        result.ok(name, "*", "CAPACITY-REFUSAL-GAP",
                  stated.get("resource") == "inventory_endpoints" and stated.get("limit") == limit
                  and type(stated.get("requested")) is int and limit < stated["requested"] <= len(union)
                  and any(providers[key][0]["path"] in str(gap.get("reason", "")) for key in refused),
                  f"refusal gap must name its resource/limit/requested owned module: {gap}")
    for key in refused:
        if any(isinstance(reason, str) and capacity_lifetime_refusal(reason, providers[key][0]["path"],
               len(providers[key][2]), limit) for reason in reasons[key]):
            result.ok(name, key, "CAPACITY-REFUSAL-GAP",
                      any(providers[key][0]["path"] in str(gap.get("reason", "")) for gap in expected),
                      "lifetime-worded refusal has no recorded budget gap")
    rest = [gap for gap in doc.get("gaps", []) if gap.get("subject") != "inventory attach set refused module"]
    harmful = [gap for gap in rest if LOSS_GAP.search(str(gap.get("reason", "")))
               or LOSS_GAP.search(str(gap.get("subject", ""))) or
               ((any(path in str(gap) for path in owned_paths) or gap.get("budget")) and
                re.search(r"refus|fail|partial|unavailable", str(gap), re.I))]
    result.ok(name, "*", "CAPACITY-LOSS", not harmful and doc.get("gaps_suppressed", 0) == 0,
              f"controlled capacity population has harmful/suppressed gaps: {harmful[:3]}")
    module_keys = {module["id"]: key for key, module in {**admitted, **refused}.items()}
    caller_keys = {caller["id"]: (caller.get("pid"), caller.get("start_time")) for caller in doc.get("callers", [])}
    caller_authorities = {caller["id"]: caller.get("image", {}).get("authority") for caller in doc.get("callers", [])}
    authority_disclosed = any(row.get("subject") == AUTHORITY_DISCLOSURE_SUBJECT
                              for row in doc.get("gaps", []) + doc.get("notes", []))
    edges = {}
    for edge in doc.get("edges", []):
        key = (caller_keys.get(edge.get("caller")), module_keys.get(edge.get("module")))
        entries = edge.get("entries", {})
        if entries.get("count", 0) > 0:
            result.ok(name, "*", "CAPACITY-FOREIGN", key[0] in owners and key[1] in owners[key[0]]["providers"],
                      f"positive on an unexpected caller/provider pair: {key}")
            if lane == "native":
                authority = caller_authorities.get(edge.get("caller"))
                result.ok(name, str(key), "CAPACITY-AUTHORITY",
                          authority == "scan_pinned" and authority_disclosed,
                          f"native positive lacks documented scan-lane caller authority: "
                          f"{authority!r}, disclosed={authority_disclosed}")
        if key in edges:
            result.add(name, "*", "CAPACITY-PAIR", "fail", f"duplicate edge: {key}")
        edges[key] = edge
    expected_counts = {}
    called_union = set()
    for owner_identity, key, call in calls:
        if call["phase"] in names:
            pair = (owner_identity, key)
            expected_counts[pair] = expected_counts.get(pair, 0) + call["n"]
            called_union.add((*providers[key][1], call["offset"]))
    result.ok(name, "*", "CAPACITY-NONEMPTY", bool(expected_counts), "no independent post-admission calls")
    result.ok(name, "*", "CAPACITY-CALL-POPULATION", {pair[1] for pair in expected_counts} >= set(phase["providers"]),
              "some demanded physical providers have no independent post-admission activity")
    for pair, count in expected_counts.items():
        edge = edges.get(pair)
        if lane == "native":
            entries = edge.get("entries", {}) if edge else {}
            actual = entries.get("count", 0)
            if pair[1] in refused:
                # A refused provider owns no counting feed: its edge is
                # absent or reads the producer's unadmitted shape —
                # never counted/observed, even at zero.
                unadmitted = (
                    edge is None
                    or (actual == 0
                        and entries.get("observation") == "unknown (not admitted)"
                        and entries.get("coverage", {}).get("state") == "unknown")
                )
                result.ok(name, str(pair), "CAPACITY-REFUSAL-NO-COUNT", unadmitted,
                          f"refused demand must stay unadmitted with no count: {entries.get('count')}"
                          f" {entries.get('observation')}"
                          f" {entries.get('coverage', {}).get('state')}")
            else:
                result.ok(name, str(pair), "CAPACITY-COUNT", actual == count and
                          entries.get("observation") == "observed" and
                          entries.get("coverage", {}).get("state") == "counted" and
                          entries.get("coverage", {}).get("lossy") is False,
                          f"exact cumulative count expected {count}, got {entries.get('count')}")
    if lane == "native":
        observation = doc.get("observation", {})
        result.ok(name, "*", "CAPACITY-LANE", observation.get("lane") == "native", "required native lane absent")
        if manifest.get("require_retirement"):
            result.ok(name, "*", "CAPACITY-RETIREMENT", observation.get("retirement") == manifest["require_retirement"]
                      and observation.get("settlement") == "unsettled",
                      "required retirement gate or current semantic-settlement contract changed")
        exact_admitted = [pair for pair, count in expected_counts.items() if pair[1] in admitted
                          and (edges.get(pair) or {}).get("entries", {}).get("count") == count and count > 0]
        result.ok(name, "*", "CAPACITY-REFUSAL-ADMITTED", bool(exact_admitted),
                  "no exact admitted native positive: every demanded provider is refused, so the "
                  "refusal retains no observed demand")
    result.add(name, "*", "CAPACITY-DENOMINATORS", "pass",
               f"attached physical endpoints={admitted_endpoints}; refused physical endpoints={refused_endpoints}; "
               f"actually called physical endpoints={len(called_union)}")


def capacity_oracle(directory):
    """Private workload facts establish demand; output only supplies observations.

    Physical endpoints are (mapped device, inode, file offset), deduplicated
    across aliases and paths. An owner exists only in a target-produced ledger.
    No count of snapshot callers or JSON admission slots can supply either
    population. Calls made before attachment remain a separate population.
    """
    manifest = load_json(os.path.join(directory, "capacity.json"))
    if manifest.get("manifest") != CAPACITY_MANIFEST:
        raise ValueError("unsupported capacity manifest")
    lane = manifest["expect_lane"]
    limit = manifest["limit"]
    if lane not in ("scan", "native") or type(limit) is not int or not 1 <= limit <= 131072:
        raise ValueError("invalid capacity lane or selected limit")
    population = manifest["population"]
    if population not in ("boundary", "growth", "owners", "real", "refusal"):
        raise ValueError("unknown capacity population")
    result = Results(lane)
    providers = {}
    union = set()
    for provider in manifest["providers"]:
        key = provider["key"]
        if key in providers:
            raise ValueError("duplicate capacity provider key")
        identity = capacity_object(provider["pin"])
        offsets = provider["offsets"]
        if not offsets or any(type(offset) is not int or offset < 0 for offset in offsets):
            raise ValueError("provider has no bounded physical surface")
        providers[key] = (provider, identity, set(offsets))
        union.update((*identity, offset) for offset in offsets)
    result.ok("capacity", "*", "CAPACITY-UNION", len(union) == manifest["demand"],
              f"independent physical union={len(union)}, declared={manifest['demand']}")
    if population == "refusal":
        result.ok("capacity", "*", "CAPACITY-REFUSAL-PAIR",
                  len(union) in (4097, 6531, 8192, 32769) and len(union) == manifest["demand"] == limit + 1,
                  f"refusal demand must be exactly one past the selected limit: "
                  f"union={len(union)} demand={manifest['demand']} limit={limit}")
    else:
        if population == "boundary":
            result.ok("capacity", "*", "CAPACITY-BOUNDARY", len(union) in (4097, 6531, 8192, 32769),
                      f"exact boundary must be4097,6531,8192,32769; got{len(union)}")
        elif population in ("growth", "real"):
            result.ok("capacity", "*", "CAPACITY-WIDE", len(union) > 6530,
                      f"wide workload has only{len(union)} physical endpoints")
        result.ok("capacity", "*", "CAPACITY-ENVELOPE", len(union) <= limit,
                  f"positive population{len(union)} exceeds selected limit{limit}")
    owners = {}
    calls = []
    all_calls = []
    for owner in manifest["owners"]:
        identity = (owner["pid"], owner["start_time"])
        if identity in owners:
            raise ValueError("duplicate workload owner")
        rows = load_jsonl(os.path.join(directory, owner["ledger"]))
        identities = [row for row in rows if row.get("kind") == "owner"
                      and (row.get("pid"), row.get("start_time")) == identity]
        valid = len(identities) == 1 and all(identities[0].get(key) == owner[key]
                                         for key in ("pid", "start_time", "exe"))
        result.ok("capacity", str(identity), "CAPACITY-OWNERS", valid,
                  "owner has no unique independent process identity")
        if not valid:
            continue
        owners[identity] = owner
        for key in owner["providers"]:
            provider, mapped_identity, offsets = providers[key]
            surfaces = [row for row in rows if row.get("kind") == "surface" and row.get("path") == provider["path"]]
            valid_surface = any((row.get("pid"), row.get("start_time")) == identity
                                and capacity_object(row) == mapped_identity
                                and set(row.get("offsets", [])) == offsets for row in surfaces)
            result.ok("capacity", key, "CAPACITY-SURFACE", valid_surface,
                      "target's executable table surface does not match its held mapped object")
        for row in rows:
            if row.get("kind") != "call":
                continue
            if (row.get("pid"), row.get("start_time")) != identity:
                continue
            matches = [key for key in owner["providers"] if providers[key][0]["path"] == row.get("path")
                       and ("dev" not in row or capacity_object(row) == providers[key][1])]
            valid_call = ((row.get("pid"), row.get("start_time")) == identity and len(matches) == 1
                          and type(row.get("n")) is int and row["n"] > 0 and row.get("rv") == 0
                          and type(row.get("t0")) is int and row["t0"] <= row.get("t1", -1)
                          and row.get("offset") in providers[matches[0]][2])
            result.ok("capacity", str(identity), "CAPACITY-CALL-LEDGER", valid_call,
                      f"invalid target-produced call:{row}")
            if valid_call:
                all_calls.append(row)
            if valid_call and row.get("phase") != "pre_admission":
                calls.append((identity, matches[0], row))
    if population == "owners":
        result.ok("capacity", "*", "CAPACITY-OWNERS", len(owners) == manifest.get("owner_demand") == 257,
                  f"independent owner count={len(owners)}; public owner cell requires257")
        if not manifest.get("native_owner_activation", False):
            result.add("capacity", "*", "CAPACITY-NATIVE-OWNERS", "nonqualifying",
                       "retained native-owner activation unavailable untilP2")
    if population == "real":
        implementations = {providers[key][0].get("implementation") for _owner, key, _call in calls}
        result.ok("capacity", "*", "CAPACITY-IMPLEMENTATIONS", None not in implementations and len(implementations) >= 2,
                  f"actual calls require two declared provider implementations; got{implementations}")
    if population == "refusal":
        capacity_refusal_judgment(directory, manifest, providers, owners, calls, all_calls,
                                  result, lane, limit, union)
        if lane == "scan":
            result.add("capacity", "*", "CAPACITY-NATIVE", "nonqualifying", "scan proves discovery/admission only")
        return result
    phase_names = [phase["name"] for phase in manifest["phases"]]
    if len(set(phase_names)) != len(phase_names) or not phase_names:
        raise ValueError("capacity phases must be unique and nonempty")
    previous = {}
    demands = []
    deep_scanned = set()
    if manifest.get("event_log"):
        events = load_jsonl(os.path.join(directory, manifest["event_log"]))
        result.ok("capacity", "*", "CAPACITY-STREAM", bool(events) and events[0].get("kind") == "started"
                  and events[-1].get("kind") == "ended" and [event.get("seq") for event in events] == list(range(len(events)))
                  and not any(event.get("kind") in ("rotated", "evicted") for event in events),
                  "public stream lacks a complete unrotated contiguous lifetime")
        for event in events:
            row = event.get("event", {})
            if event.get("kind") == "edge_observed" and row.get("mapping", {}).get("evidence") == "deep_scan":
                context = row.get("identity_context", {})
                caller, module = context.get("caller", {}), context.get("module", {})
                deep_scanned.add(((caller.get("pid"), caller.get("start_time")),
                                  module.get("device_major"), module.get("device_minor"), module.get("inode")))
    final = load_json(os.path.join(directory, manifest["phases"][-1]["snapshot"]))
    started = final.get("observation", {}).get("started_ns")
    ended = final.get("observation", {}).get("ended_ns")
    clock_valid = final.get("clock") == {"basis": "CLOCK_MONOTONIC", "unit": "ns"} and \
        type(started) is int and type(ended) is int and 0 < started < ended
    result.ok("capacity", "*", "CAPACITY-WINDOW", clock_valid,
              "terminal report has no valid monotonic capture window")
    if clock_valid:
        result.ok("capacity", "*", "CAPACITY-WINDOW", all(
            call["t1"] < started if call["phase"] == "pre_admission" else started <= call["t0"] <= call["t1"] <= ended
            for call in all_calls), "disclosed pre-admission or claimed captured calls overlap the wrong window")
    for phase_index, phase in enumerate(manifest["phases"]):
        name = phase["name"]
        keys = phase["providers"]
        phase_union = {(*providers[key][1], offset) for key in keys for offset in providers[key][2]}
        demands.append(len(phase_union))
        doc = (capacity_stream_view(os.path.join(directory, phase["stream"]), phase["until_ns"], final)
               if "stream" in phase else load_json(os.path.join(directory, phase["snapshot"])))
        stream_only = doc.get("stream_only", False)
        result.ok(name, "*", "CAPACITY-SCHEMA", doc.get("schema") == SCHEMAS["inventory"], "wrong inventory schema")
        budget = doc.get("budgets", {}).get("inventory_endpoints", {})
        result.ok(name, "*", "CAPACITY-BUDGET", budget.get("limit") == limit and
                  (stream_only or (budget.get("occupied") == len(phase_union) and budget.get("refused") == 0)),
                  f"selected budget / exact physical demand mismatch:{budget}; expected{len(phase_union)}")
        owned_paths = {provider[0]["path"] for provider in providers.values()}
        harmful = [gap for gap in doc.get("gaps", []) if LOSS_GAP.search(str(gap.get("reason", "")))
                   or LOSS_GAP.search(str(gap.get("subject", ""))) or
                   ((any(path in str(gap) for path in owned_paths) or gap.get("budget")) and
                    re.search(r"refus|fail|partial|unavailable", str(gap), re.I))]
        result.ok(name, "*", "CAPACITY-LOSS", not harmful and doc.get("gaps_suppressed", 0) == 0,
                  f"controlled capacity population has harmful/suppressed gaps:{harmful[:3]}")
        module_keys = {}
        for key in keys:
            provider, identity, offsets = providers[key]
            matching = [module for module in doc.get("modules", [])
                        if (module.get("identity", {}).get("device", {}).get("major"),
                            module.get("identity", {}).get("device", {}).get("minor"),
                            module.get("identity", {}).get("inode")) == identity]
            if not result.ok(name, key, "CAPACITY-PROVIDER", len(matching) == 1,
                             f"expected exactly one module for independently pinned{identity}; got{len(matching)}"):
                continue
            module = matching[0]
            module_keys[module["id"]] = key
            result.ok(name, key, "CAPACITY-PROVIDER", provider["path"] in module.get("paths", []) and
                      (stream_only or module["identity"].get("sha256") == provider["pin"]["sha256"]), "provider path/hash mismatch")
            admission = module.get("admission", {})
            if not stream_only:
                result.ok(name, key, "CAPACITY-ADMISSION", admission.get("state") == "admitted" and
                          admission.get("endpoints") == len(offsets), f"owned provider refused or incorrect endpoint count:{admission}")
        caller_keys = {caller["id"]: (caller.get("pid"), caller.get("start_time")) for caller in doc.get("callers", [])}
        caller_authorities = {caller["id"]: caller.get("image", {}).get("authority") for caller in doc.get("callers", [])}
        authority_disclosed = any(row.get("subject") == AUTHORITY_DISCLOSURE_SUBJECT
                                  for row in doc.get("gaps", []) + doc.get("notes", []))
        edges = {}
        for edge in doc.get("edges", []):
            key = (caller_keys.get(edge.get("caller")), module_keys.get(edge.get("module")))
            entries = edge.get("entries", {})
            if entries.get("count", 0) > 0:
                result.ok(name, "*", "CAPACITY-FOREIGN", key[0] in owners and key[1] in owners[key[0]]["providers"],
                          f"positive on an unexpected caller/provider pair:{key}")
                if lane == "native" and not stream_only:
                    authority = caller_authorities.get(edge.get("caller"))
                    result.ok(name, str(key), "CAPACITY-AUTHORITY",
                              authority == "scan_pinned" and authority_disclosed,
                              f"native positive lacks documented scan-lane caller authority: "
                              f"{authority!r}, disclosed={authority_disclosed}")
            if key in edges:
                result.add(name, "*", "CAPACITY-PAIR", "fail", f"duplicate edge:{key}")
            edges[key] = edge
        expected = {}
        called_union = set()
        for owner_identity, key, call in calls:
            if call["phase"] in phase_names[:phase_index + 1]:
                pair = (owner_identity, key)
                expected[pair] = expected.get(pair, 0) + call["n"]
                called_union.add((*providers[key][1], call["offset"]))
        result.ok(name, "*", "CAPACITY-NONEMPTY", bool(expected), "no independent post-admission calls")
        result.ok(name, "*", "CAPACITY-CALL-POPULATION", {pair[1] for pair in expected} >= set(keys),
                  "some demanded physical providers have no independent post-admission activity")
        for pair, count in expected.items():
            edge = edges.get(pair)
            if lane == "native":
                entries = edge.get("entries", {}) if edge else {}
                actual = entries.get("count", 0)
                result.ok(name, str(pair), "CAPACITY-COUNT", (0 < actual <= count if stream_only else actual == count) and
                          entries.get("observation") == "observed" and
                          entries.get("coverage", {}).get("state") == "counted" and
                          entries.get("coverage", {}).get("lossy") is False,
                          f"exact cumulative count expected{count}, got{entries.get('count')}")
            if pair in previous:
                result.ok(name, str(pair), "CAPACITY-HISTORY", edge is not None and
                          edge.get("entries", {}).get("count", 0) >= previous[pair], "old observed count reset")
            if edge:
                previous[pair] = edge.get("entries", {}).get("count", 0)
        if population == "owners":
            for owner_identity, owner in owners.items():
                for key in owner["providers"]:
                    edge = edges.get((owner_identity, key))
                    actually_scanned = (edge is not None and edge.get("mapping", {}).get("evidence") == "deep_scan"
                                        or (owner_identity, *providers[key][1]) in deep_scanned)
                    result.ok(name, str(owner_identity), "CAPACITY-DEEP-SCAN", actually_scanned,
                              "owner was not actually decoded by a deep scan")
        if not stream_only and lane == "native":
            observation = doc.get("observation", {})
            result.ok(name, "*", "CAPACITY-LANE", observation.get("lane") == "native", "required native lane absent")
            if manifest.get("require_retirement"):
                result.ok(name, "*", "CAPACITY-RETIREMENT", observation.get("retirement") == manifest["require_retirement"]
                          and observation.get("settlement") == "unsettled",
                          "required retirement gate or current semantic-settlement contract changed")
        result.add(name, "*", "CAPACITY-DENOMINATORS", "pass",
                   f"{'demanded' if stream_only else 'attached'} physical endpoints={len(phase_union)}; actually called physical endpoints={len(called_union)}")
    if population == "growth":
        result.ok("capacity", "*", "CAPACITY-GROWTH", demands[0] < 4096 and any(4096 < value <= 6530 for value in demands[1:-1])
                  and demands[-1] > 6530, f"one lifetime did not cross4096and6530:{demands}")
        if manifest.get("require_reload"):
            all_rows = [row for owner in manifest["owners"] for row in load_jsonl(os.path.join(directory, owner["ledger"]))]
            unloads = [row for row in all_rows if row.get("kind") == "unload"]
            surfaces = [row for row in all_rows if row.get("kind") == "surface"]
            reloaded = any(sum(other.get("path") == row.get("path") and capacity_object(other) == capacity_object(row)
                               for other in surfaces) >= 2 for row in unloads)
            replaced = any(other.get("path") == row.get("path") and capacity_object(other) != capacity_object(row)
                           for row in unloads for other in surfaces)
            result.ok("capacity", "*", "CAPACITY-RELOAD", reloaded and replaced,
                      "one lifetime lacks same-object reload or changed-inode path replacement")
    if lane == "scan":
        result.add("capacity", "*", "CAPACITY-NATIVE", "nonqualifying", "scan proves discovery/admission only")
    return result


def capacity_self_test():
    """Run independent pure oracle mutations; fixture executions live in shell self-test."""
    from pathlib import Path
    import runpy
    import unittest

    namespace = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tests/python/test_inventory_capacity_oracle.py"))
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(namespace["CapacityOracleTests"])
    return strict_result(unittest.TextTestRunner(stream=sys.stdout).run(suite))


def strict_result(result):
    """A unittest result passes only when tests ran and every one passed: a
    skip, an expected failure or an unexpected success is never a pass."""
    return bool(result.testsRun > 0 and result.wasSuccessful() and not result.skipped
                and not result.expectedFailures and not result.unexpectedSuccesses)


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if len(argv) == 2 and argv[0] == "demotion-segment":
        code, result = demotion_segment(argv[1])
        print(json.dumps(result, sort_keys=True))
        return code
    if len(argv) == 2 and argv[0] == "capacity-check":
        try:
            result = capacity_oracle(argv[1])
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"FAILED CAPACITY-INPUT: {error}")
            return EXIT["failed"]
        return report(result)
    if len(argv) == 4 and argv[0] == "capacity-prepare":
        try:
            manifest = capacity_prepare(argv[1], argv[2], int(argv[3]))
        except (OSError, ValueError) as error:
            print(f"capacity preparation failed:{error}", file=sys.stderr)
            return EXIT["failed"]
        print(f"independently measured demand={manifest['demand']} providers={len(manifest['providers'])}")
        return 0
    if len(argv) == 9 and argv[0] == "capacity-run":
        try:
            return capacity_run(argv[1], argv[2], argv[3], argv[4], *[int(value) for value in argv[5:]])
        except (OSError, ValueError) as error:
            print(f"capacity runner failed:{error}", file=sys.stderr)
            return EXIT["failed"]
    if len(argv) == 2 and argv[0] in ("check", "ledgers"):
        res = oracle(argv[1], ledgers_only=argv[0] == "ledgers")
        return report(res, os.path.join(argv[1], f"oracle-{argv[0]}.jsonl"), argv[0] == "ledgers")
    if len(argv) == 3 and argv[0] == "count-kind" and argv[2] in EVENT_KINDS:
        return count_kind(argv[1], argv[2])
    if argv == ["probe-help"]:
        return probe_help(sys.stdin.read())
    if argv[:1] == ["record-pty"]:
        return record_pty(argv[1:])
    print(__doc__, file=sys.stderr)
    return EXIT["usage"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
