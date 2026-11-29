#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Validate canary capture evidence without import-time side effects."""

import ast
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import re
import runpy
import struct
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent

REGISTERED = 0x250
ALIASES_BY_BITS = {
    32: {
        "mechanism": 0xF0010101,
        "pss_hash": 0xF0020201,
        "pss_mgf": 0xF0030301,
        "pss_salt": 0xF0040401,
        "gcm220_iv": 0xF0050501,
        "gcm220_aad": 0xF0060601,
        "gcm220_tag": 0xF0070701,
        "gcm240_iv": 0xF0080801,
        "gcm240_aad": 0xF0090901,
        "gcm240_tag": 0xF00A0A01,
        "template_type": 0xF00B0B01,
    },
    64: {
        "mechanism": 0xF001000000000101,
        "pss_hash": 0xF002000000000201,
        "pss_mgf": 0xF003000000000301,
        "pss_salt": 0xF004000000000401,
        "gcm220_iv": 0xF005000000000501,
        "gcm220_aad": 0xF006000000000601,
        "gcm220_tag": 0xF007000000000701,
        "gcm240_iv": 0xF008000000000801,
        "gcm240_aad": 0xF009000000000901,
        "gcm240_tag": 0xF00A000000000A01,
        "template_type": 0xF00B000000000B01,
    },
}


def target_oracle(bits):
    return dict(ALIASES_BY_BITS[bits]), (1 << bits) - 1


ALIASES = None
MAXIMUM = None
UNKNOWN = None
TARGET_BITS = None
POLICY_BOOLEANS = {
    "CKA_TOKEN", "CKA_PRIVATE", "CKA_SENSITIVE", "CKA_ENCRYPT",
    "CKA_DECRYPT", "CKA_WRAP", "CKA_UNWRAP", "CKA_SIGN", "CKA_VERIFY",
    "CKA_DERIVE", "CKA_EXTRACTABLE",
}
POLICY_BOOLEAN_TYPES = (
    0x01, 0x02, 0x103, 0x104, 0x105, 0x106,
    0x107, 0x108, 0x10A, 0x10C, 0x162,
)
# The owned-map inventory is read from the one checked-in BPF list rather than
# frozen again here: a second copy went stale across Slice 1b-2 (11 names
# against the observer's 15) and every map missing from it was a map this
# matrix never scanned.
BPF_MAP_DEFS = None
SAFE_MAPS = None
FEATURE_MAPS = None
EXPECTED_SENTINEL_FAMILIES = {
    "PIN", "KEY", "LABEL", "ID", "PLAINTEXT", "IV", "AAD", "BOOLLONG",
    "USERNAME", "CIPHERTEXT", "SIGNATURE", "WRAPPED", "RANDOM", "OUTPUT",
    "ARG7", "ARG8", "ARG9", "ASYNC", "INTERFACE", "UNTERMINATED",
    "INTERFACEALIAS", "OBJECT",
}
EXPECTED_SOURCE_FAMILIES = {
    "canary_workload.c": EXPECTED_SENTINEL_FAMILIES - {"ASYNC"},
    "privacy-stack-workload.c": {
        "PIN", "USERNAME", "KEY", "LABEL", "SIGNATURE", "ASYNC", "OUTPUT",
        "ARG7", "ARG8", "ARG9",
    },
}


def fixture_sentinels():
    by_family = {}
    for source in (SCRIPT_DIR / "fixtures/canary_workload.c",
                   SCRIPT_DIR / "fixtures/privacy-stack-workload.c"):
        found = re.findall(rb'"(CANARY_[A-Za-z0-9_]+)"', source.read_bytes())
        assert len(found) == len(set(found)), f"duplicate canary literal in {source}"
        families = {value.split(b"_", 2)[1].decode() for value in found}
        assert families == EXPECTED_SOURCE_FAMILIES[source.name], (
            source, families, EXPECTED_SOURCE_FAMILIES[source.name]
        )
        for value in found:
            family = value.split(b"_", 2)[1].decode()
            prior = by_family.setdefault(family, value)
            assert prior == value, f"conflicting {family} canaries: {red(prior)}, {red(value)}"
    assert set(by_family) == EXPECTED_SENTINEL_FAMILIES, (
        set(by_family), EXPECTED_SENTINEL_FAMILIES
    )
    return by_family


SENTINELS = None


def initialize(bits):
    """Initialize width-dependent policy and checked-in source inputs."""
    global ALIASES, MAXIMUM, UNKNOWN, TARGET_BITS
    global BPF_MAP_DEFS, SAFE_MAPS, FEATURE_MAPS, SENTINELS
    if bits not in (32, 64):
        raise ValueError("target bits must be 32 or 64")
    ALIASES, MAXIMUM = target_oracle(bits)
    UNKNOWN = ALIASES["mechanism"]
    TARGET_BITS = bits
    BPF_MAP_DEFS = runpy.run_path(
        str(SCRIPT_DIR / "check-bpf-map-defs.py"), run_name="canary_map_inventory"
    )
    SAFE_MAPS = set(BPF_MAP_DEFS["SAFE_MAPS"])
    FEATURE_MAPS = set(BPF_MAP_DEFS["UNSAFE_MAPS"])
    SENTINELS = fixture_sentinels() | {
        "ASYNC_ALIAS": b"AliasAsync_7a91c45d", "LEGACY_NAME": b"C_Encrypu",
    }
HEX_TOKEN = re.compile(rb"0x([0-9a-fA-F]{2})(?![0-9a-fA-F])")
MECH_NONE = (1 << 64) - 1
FUNCTION_NONE = (1 << 32) - 1
ARG_READ_FAILURE = 1 << 4
CALL_START_SIZE = 288
# H7 finite object-required markers accepted at CallStart offset 264
# (marker = eligible function ordinal + 2). Derived from the frozen
# standard catalog order and the closed object-policy eligible set (27
# functions; packet 6.07c adds the KEM markers 94/95); the Rust
# `object_producer_canary_matches_rust_marker_rule` contract
# re-derives this set and fails on any drift.
OBJECT_ELIGIBLE_MARKERS = frozenset({
    19, 22, 23, 24, 25, 26, 27, 29, 31, 35, 42, 44, 48, 50, 54,
    60, 61, 62, 63, 64, 74, 79, 84, 89, 94, 95, 96,
})
# One EVENTS ring record: the 328-byte Event plus its private 40-byte
# continuity tail (ebpf-common EventRecord, Task 3 Stage A). H7 slice D
# adds the 608-byte object form (the same base plus the private 240-byte
# validated tail) for marker-bound CALLs on the attested allowlisted lane;
# every other lane and call keeps the 368-byte form.
EVENT_SIZE = 368
OBJECT_EVENT_SIZE = 608
OBJECT_TAIL_SIZE = 240
DISCOVERY_RECORD_SIZE = 920
# Every owned ringbuf, with the exact record lengths its mmap oracle accepts
# (a tuple: EVENTS mixes both selected forms, each walked at its own stride).
# Keyed by name only because a record layout is per-map; which maps are
# ringbufs is decided by `type`, from the one checked-in BPF inventory.
RING_RECORD_SIZES = {"EVENTS": EVENT_SIZE, "DISCOVERY": DISCOVERY_RECORD_SIZE}
RING_RECORD_LENGTHS = {
    "EVENTS": (EVENT_SIZE, OBJECT_EVENT_SIZE),
    "DISCOVERY": (DISCOVERY_RECORD_SIZE,),
}
# What one record costs a ring's byte positions: the 8-byte record header
# plus the payload rounded up to 8, exactly as `parse_ring_records` walks it.
# `producer_pos` and `consumer_pos` are byte counters, so every claim about
# how many records a ring carried is a claim about the exact per-record
# strides below; a mixed EVENTS span is never a multiple of one stride.
RING_RECORD_STRIDES = {
    name: (8 + size + 7) & ~7 for name, size in RING_RECORD_SIZES.items()
}


def ring_stride(length):
    return (8 + length + 7) & ~7
START_SNAPSHOT_LANES = {
    "default-safe-start", "feature-safe-start", "feature-unsafe-fault",
    "object-lp64-blocked", "object-ia32-blocked",
}
OBJECT_COMPLETION_LANES = {"object-lp64", "object-ia32"}
OWNED_METRICS_LANES = {"owned-default-metrics", "owned-feature-metrics"}


# Loader and pause identities the observer holds privately. None of them may
# reach profile/metrics JSON, trace output, an observer or workload log,
# private temporary output, or an observer-owned map value (design §9.3, §9.4).
LOADER_PAUSE_IDENTITIES = {
    "attach_cookie": 0x5C00_11E5_0000_0200,
    "context_id": 0xFA,
    "delta": -4096,
    "absent_state_sentinel": 512,
    "process_generation": 0x0000_0007_C0FF_EE01,
    "child_pid": 4242424,
    "child_tid": 4242425,
    "r_debug_vaddr": 0x7FFF_F7FF_E180,
    "hook_ip": 0x7FFF_F7FE_1B00,
    "marker": 0xDEAD_BEEF_CAFE_F00D,
    "loader_path": "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "loader_sha256": "ab" * 32,
    "loader_build_id": "aabbccddeeff0011",
    "interface_name_bytes": "PKCS 11",
}
# A narrow value's raw 64-bit word is the same byte run any zero-padded small
# integer produces — `512` little-endian is indistinguishable from the padding
# around a `2` in an adjacent map slot — so scanning for it would fire on every
# clean dump and mask the leaks that matter. Narrow values are therefore
# searched in the spellings a leak actually takes in text (JSON, trace, logs),
# while wide distinctive values are searched raw as well; the checker's exact
# key sets are what close the structural case.
DISTINCTIVE_FLOOR = 1 << 20


def red(value):
    """Render an untrusted capture value for diagnostics without its bytes.

    Mirrors check-capture-evidence.py: failure text reaches the release-body
    logs, which are uploaded on failure, so a privacy regression must never
    be republished by the diagnostic that reports it. Only None/bool and
    sub-distinctive-floor ints render literally; every other value renders
    as type and shape.
    """
    if value is None or value is True or value is False:
        return repr(value)
    if isinstance(value, int):
        if -DISTINCTIVE_FLOOR < value < DISTINCTIVE_FLOOR:
            return repr(value)
        return "<int>"
    if isinstance(value, float):
        return "<float>"
    if isinstance(value, str):
        return f"<str len={len(value)}>"
    if isinstance(value, (bytes, bytearray)):
        return f"<bytes len={len(value)}>"
    if isinstance(value, dict):
        return f"<dict keys={len(value)}>"
    if isinstance(value, (list, tuple)):
        return f"<{type(value).__name__} len={len(value)}>"
    if isinstance(value, (set, frozenset)):
        return f"<{type(value).__name__} len={len(value)}>"
    return f"<{type(value).__name__}>"


# --- Allowlisted diagnostics -------------------------------------------------
# Mirrors check-capture-evidence.py: field names render literally only on
# the fixed schema vocabulary, every other key/path renders as a marker,
# and the CLI installs allowlist streams so no token outside this file's
# own vocabulary (plus plain counts) can reach stdout/stderr at all.

_FIELD_ALLOWLIST = None
_DIAG_VOCABULARY = None
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


def _own_source_paths():
    # capture-stopped-canary.py installs these streams for its own CLI, so
    # its literal vocabulary (e.g. CANARY_READY_BOUND_DECLARED) is part of
    # the same fixed allowlist.
    sibling = Path(__file__).with_name("capture-stopped-canary.py")
    paths = [Path(__file__)]
    if sibling.exists():
        paths.append(sibling)
    return paths


def _own_source_tree(path):
    try:
        return ast.parse(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def _field_allowlist():
    global _FIELD_ALLOWLIST
    if _FIELD_ALLOWLIST is None:
        fields = set()
        for name, value in list(globals().items()):
            if name.endswith(("_KEYS", "_FIELDS", "_REQUIRED")) and isinstance(
                    value, (set, frozenset, tuple, list)):
                fields.update(item for item in value if isinstance(item, str))
        for path in _own_source_paths():
            tree = _own_source_tree(path)
            if tree is not None:
                for node in ast.walk(tree):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                            and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", node.value):
                        fields.add(node.value)
        _FIELD_ALLOWLIST = frozenset(fields)
    return _FIELD_ALLOWLIST


def field_name(name):
    """An untrusted JSON key, literal only when on the fixed field list."""
    if isinstance(name, str) and name in _field_allowlist():
        return name
    return "<redacted-field>"


def key_names(keys):
    """A key set rendered through the field allowlist, count-capped."""
    names = [field_name(key) for key in sorted(keys, key=lambda key: str(key))]
    if len(names) > 16:
        names = names[:16] + [f"+{len(names) - 16} more"]
    return "[" + ", ".join(names) + "]"


def _diag_vocabulary():
    global _DIAG_VOCABULARY
    if _DIAG_VOCABULARY is None:
        vocab = {"redacted", "unlisted", "more"}
        for path in _own_source_paths():
            tree = _own_source_tree(path)
            if tree is None:
                continue
            docstrings = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef,
                                     ast.AsyncFunctionDef)) and node.body \
                        and isinstance(node.body[0], ast.Expr) \
                        and isinstance(node.body[0].value, ast.Constant):
                    docstrings.add(id(node.body[0].value))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and id(node) not in docstrings:
                    if isinstance(node.value, str):
                        vocab.update(_TOKEN_RE.findall(node.value))
                    elif isinstance(node.value, bytes):
                        vocab.update(_TOKEN_RE.findall(
                            node.value.decode("utf-8", "ignore")))
                elif isinstance(node, ast.Name):
                    vocab.add(node.id)
                elif isinstance(node, ast.Attribute):
                    vocab.add(node.attr)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    vocab.add(node.name)
                elif isinstance(node, ast.arg):
                    vocab.add(node.arg)
        _DIAG_VOCABULARY = frozenset(vocab)
    return _DIAG_VOCABULARY


def allowlisted_text(text):
    """Final emit boundary: only vocabulary tokens and counts survive."""
    vocab = _diag_vocabulary()

    def keep(match):
        token = match.group(0)
        if token.isdigit() or (len(token) <= 64 and token in vocab):
            return token
        return "<redacted>"

    return _TOKEN_RE.sub(keep, text)


class _AllowlistStream:
    """Line-buffering stream wrapper applying allowlisted_text to all output."""

    def __init__(self, wrapped):
        self._wrapped = wrapped
        self._pending = ""

    def write(self, text):
        self._pending += text
        while "\n" in self._pending:
            line, self._pending = self._pending.split("\n", 1)
            self._wrapped.write(allowlisted_text(line) + "\n")
        return len(text)

    def flush(self):
        if self._pending:
            self._wrapped.write(allowlisted_text(self._pending))
            self._pending = ""
        return self._wrapped.flush()

    def __getattr__(self, name):
        return getattr(self._wrapped, name)


def install_allowlisted_streams():
    """The single write path for everything this process prints or uploads."""
    sys.stdout = _AllowlistStream(sys.stdout)
    sys.stderr = _AllowlistStream(sys.stderr)


def identity_patterns(values):
    patterns = []
    for value in values:
        if isinstance(value, str):
            patterns.append(value.encode())
            continue
        word = value & ((1 << 64) - 1)
        patterns.append(f"0x{word:x}".encode())
        patterns.append(f"0x{word:016x}".encode())
        if abs(value) >= DISTINCTIVE_FLOOR:
            patterns.append(str(value).encode())
            patterns.append(struct.pack("<Q", word))
            patterns.append(struct.pack(">Q", word))
    return patterns


_IDENTITY_NAME_BY_VALUE = {value: name for name, value in LOADER_PAUSE_IDENTITIES.items()}
assert len(_IDENTITY_NAME_BY_VALUE) == len(LOADER_PAUSE_IDENTITIES), \
    "loader/pause identity values must be unique for named reports"


def assert_no_loader_pause_identity(label, data, values=None):
    values = list(LOADER_PAUSE_IDENTITIES.values()) if values is None else values
    if isinstance(data, str):
        data = data.encode()
    for value in values:
        for pattern in identity_patterns([value]):
            offset = data.find(pattern)
            if offset >= 0:
                name = _IDENTITY_NAME_BY_VALUE.get(value, "unlisted")
                raise AssertionError(
                    f"{label} published loader/pause identity {name} "
                    f"at offset {red(offset)} (value redacted)"
                )


# The published loader/pause field names, mirroring
# `scripts/check-capture-evidence.py`. Anything else in that namespace is an
# identity the capture document may not carry, wherever it appears.
PUBLISHED_LOADER_PAUSE_FIELDS = {
    "attach_gap_ms", "pause", "pause_attempts", "pause_confirmed",
    "pause_partial", "pause_unavailable", "pause_engine_incomplete_retirements",
    "loader_discovery",
    "child_still_running",
    # SYSPLAN residual F-15: the run lane's own child, handed back alive.
    # The operator started this process; naming it leaks no target identity
    # they could not already see (mirrors check-capture-evidence.py).
    "handoff_child_pid",
    # A loader-timing class count (`loader_discovery.*_timing` and
    # `initial_set_capture`): providers published before attach but held by
    # the pause until the probes existed. A count, never an identity
    # (mirrors LOADER_TIMING_KEYS in check-capture-evidence.py).
    "pause_protected",
}
IDENTITY_PREFIXES = ("pause", "loader", "child", "attach_gap")
IDENTITY_SUFFIXES = ("_pid", "_tid", "_tids", "_tasks", "_task_set")
STRING_IDENTITIES = [value for value in LOADER_PAUSE_IDENTITIES.values()
                     if isinstance(value, str)]
# A workload's own stderr legitimately names the interface it went looking for
# ("no exact PKCS 11 v3.2 table"). The prohibition binds what the *observer*
# publishes, so the target's own log is scanned for every identity except that
# one; every observer surface is scanned for all of them.
WORKLOAD_IDENTITIES = [value for name, value in LOADER_PAUSE_IDENTITIES.items()
                       if name != "interface_name_bytes"]
# Only diagnostic PID/TID positions are exempted. Named executable atoms stay
# in the privacy scan in their raw and JSON-decoded forms.
TRACE_JSON_STRING = r'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
TRACE_EVENT = re.compile(
    r"^\d{2}:\d{2}:\d{2}\.\d{6} (?:pid \d+ tid \d+|"
    r"Unknown executable \(PID [0-9]+, TID [0-9]+\)|"
    rf"(?P<basename>{TRACE_JSON_STRING}) \(PID [0-9]+, TID [0-9]+\) exe=(?P<path>{TRACE_JSON_STRING})) (?P<rest>.*)$")
TRACE_CONTEXT_LINES = frozenset((
    "Trace - completed call events in arrival order",
    "Executable identity unavailable; event PID/TID remain diagnostic identifiers.",
    "Executable labels use verified observed paths; event PID/TID remain diagnostic identifiers.",
    "Trace times are UTC.",
    "Calls on unverified functions are not decoded (names only).",
))
TRACE_TOTALS = re.compile(
    r"\d+ completed calls?; \d+ returned errors?; \d+ entr(?:y|ies) without an observed return\.")
TRACE_TAIL_LINES = frozenset((
    "run with -v for details",
))


def assert_json_identity_structure(label, value, path="$"):
    """Structural field check for a capture document.

    Keys are checked against the closed loader/pause namespace and strings
    against the loader path/digest/build-id/interface-name spellings. Numbers
    are deliberately not byte-scanned here: `rv_counts` keys, mechanism ids and
    latency totals are allowlisted arbitrary values whose spellings collide
    with a narrow private constant in a clean document, which is the false
    trigger the plan forbids. The checker's exact key sets and u64 ranges close
    the numeric case structurally instead.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            published = (
                key in PUBLISHED_LOADER_PAUSE_FIELDS
                or not (key.startswith(IDENTITY_PREFIXES)
                        or key.endswith(IDENTITY_SUFFIXES))
            )
            assert published, \
                f"{label} publishes loader/pause identity {path}.{field_name(key)}"
            assert_json_identity_structure(label, item, f"{path}.{field_name(key)}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            assert_json_identity_structure(label, item, f"{path}[{index}]")
    elif isinstance(value, str):
        assert_no_loader_pause_identity(f"{label} {path}", value, STRING_IDENTITIES)


def trace_scannable(label, text):
    """A trace with only its allowlisted call-event identity positions removed.

    `pid`/`tid` are published output for an ordinary call event, and only
    there. Scanning the whole surface would fire on a legitimate field;
    exempting the whole surface would mask a leak elsewhere in the same file.
    Every line must match one of the frozen shapes, so an unfrozen line cannot
    smuggle an identity past either.
    """
    kept = []
    for line in text.splitlines():
        if line in TRACE_CONTEXT_LINES:
            kept.append(line)
            continue
        if not line or line.startswith((
            "CAPTURE ", "COUNT_EVIDENCE ", "EVIDENCE ", "LOST "
        )):
            kept.append(line)
            continue
        if line in TRACE_TAIL_LINES or line.startswith("coverage: "):
            kept.append(line)
            continue
        if TRACE_TOTALS.fullmatch(line):
            kept.append(line)
            continue
        event = TRACE_EVENT.match(line)
        assert event, f"{label} rendered an unfrozen trace line: {red(line)}"
        rest = event.group("rest")
        body = rest
        # Keep the session in the scanned suffix, but validate its one reserved
        # position deterministically before checking for a repeated identity.
        if body.startswith("sess#"):
            session, separator, body = body.partition(" ")
            assert separator and re.fullmatch(r"sess#[0-9]+", session), \
                f"{label} rendered a malformed trace session: {red(line)}"
        assert body and not body.startswith(("pid ", "Unknown executable ", "sess#", '"')) and not re.match(r"[A-Za-z_][A-Za-z0-9_]*=", body), \
            f"{label} rendered duplicate trace identity/session: {red(line)}"
        if event.group("basename") is not None:
            atoms = [event.group("basename"), event.group("path")]
            values = [json.loads(atom) for atom in atoms]
            try:
                for value in values:
                    value.encode("utf-8")
            except UnicodeEncodeError as error:
                raise AssertionError(f"{label} rendered non-UTF-8 executable identity") from error
            kept.append(f"{atoms[0]} exe={atoms[1]} {rest}")
            kept.extend(values)
        else:
            kept.append(rest)
    return "\n".join(kept)


def selection_terminal(ev):
    # This is a shallow privacy/shape guard. check-capture-evidence.py performs
    # the exact schema validation for every produced profile and terminal record.
    assert {
        "interface_selection", "attach_mechanisms", "pid_descendant_gaps",
        "multi_rebuild_gaps",
    } <= set(ev), red(ev)
    selection = ev["interface_selection"]
    assert set(selection) == {
        "providers", "standard_exports", "inventory_surfaces", "tuples",
        "selection_truncated",
    }, red(selection)
    assert all(isinstance(selection[name], list) for name in (
        "providers", "standard_exports", "inventory_surfaces", "tuples",
    )), red(selection)
    assert isinstance(selection["selection_truncated"], bool), red(selection)
    mechanisms = ev["attach_mechanisms"]
    assert mechanisms == sorted(set(mechanisms)), red(mechanisms)
    assert set(mechanisms) <= {"per-offset", "uprobe-multi"}, red(mechanisms)
    for name in ("pid_descendant_gaps", "multi_rebuild_gaps"):
        assert isinstance(ev[name], int) and not isinstance(ev[name], bool)
        assert 0 <= ev[name] <= (1 << 64) - 1, red(ev[name])


def exact_role_counts(description):
    assert description == {
        "observer_calls": 0, "inspect_calls": 0, "helper_calls": 10,
    }, red(description)


def sealed_completeness(ev):
    """COMPLETE only behind a proven stop-gate drain and a clean verdict
    (owner ruling B, SG-T7B); every other terminal document is PARTIAL."""
    if ev.get("drain_proven") is True and ev.get("verdict_detail") == "clean_proven":
        return "COMPLETE"
    return "PARTIAL"


def profile_terminal(doc, schema="p11scope/observed-profile/v3"):
    assert doc["schema"] == schema, red(doc["schema"])
    ev = doc["evidence"]
    assert "secret_selection_payload" not in ev, red(ev)
    assert ev["completeness"] == sealed_completeness(ev), red(ev)
    assert isinstance(ev["task_uprobe_link_losses"], int) and not isinstance(
        ev["task_uprobe_link_losses"], bool
    ) and 0 <= ev["task_uprobe_link_losses"] <= (1 << 64) - 1, red(ev)
    if schema == "p11scope/observed-profile/v3":
        selection_terminal(ev)


def trace_terminal(text, privacy):
    lines = text.splitlines()
    evidence = [index for index, line in enumerate(lines)
                if line.startswith("EVIDENCE ")]
    counts = [index for index, line in enumerate(lines)
              if line.startswith("COUNT_EVIDENCE ")]
    assert len(evidence) == 1, f"expected one terminal EVIDENCE record, got {len(evidence)}"
    assert len(counts) == 1, f"expected one COUNT_EVIDENCE record, got {len(counts)}"
    assert counts[0] + 1 == evidence[0], "COUNT_EVIDENCE must immediately precede EVIDENCE"
    count = json.loads(lines[counts[0]].removeprefix("COUNT_EVIDENCE "))
    assert set(count) == {"stats_entered", "stats_returned", "raw_calls"}, red(count)
    assert all(isinstance(value, int) and not isinstance(value, bool)
               and 0 <= value <= (1 << 64) - 1 for value in count.values()), red(count)
    ev = json.loads(lines[evidence[0]].removeprefix("EVIDENCE "))
    assert ev["privacy_mode"] == privacy, red(ev)
    assert ev["completeness"] == sealed_completeness(ev), red(ev)
    assert ev["capture_aborted"] is None, red(ev)
    assert ev["final_drain"] is (ev.get("drain_proven") is True), red(ev)
    assert ev["counters_available"] is True, red(ev)
    selection_terminal(ev)
    return ev


def trace_abort_terminal(text, privacy):
    counts = [line for line in text.splitlines()
              if line.startswith("COUNT_EVIDENCE ")]
    assert not counts, f"expected no abort COUNT_EVIDENCE record, got {len(counts)}"
    records = [line.removeprefix("EVIDENCE ") for line in text.splitlines()
               if line.startswith("EVIDENCE ")]
    assert len(records) == 1, f"expected one terminal abort EVIDENCE record, got {len(records)}"
    ev = json.loads(records[0])
    assert ev == {
        "completeness": "PARTIAL",
        "privacy_mode": privacy,
        "capture_aborted": "object_lease_break",
        "final_drain": False,
        "counters_available": False,
        "event_loss": None,
    }, red(ev)
    return ev


def mechanism_map(doc):
    return {item["mechanism"]: item for item in doc["mechanisms"]}


def assert_safe_profile(doc):
    assert doc["capture"]["mode"] == "profile", red(doc["capture"])
    assert doc["capture"]["privacy_mode"] == "allowlisted", red(doc["capture"])
    profile_terminal(doc)
    mechanisms = mechanism_map(doc)
    assert REGISTERED in mechanisms, "registered standard mechanism was not useful"
    assert mechanisms[REGISTERED]["registered"] is True, red(mechanisms[REGISTERED])
    if TARGET_BITS == 32:
        # Narrow unknown ids publish as approved registered:false rows:
        # the numeric id with its call count, null params, never named.
        for value in (UNKNOWN, MAXIMUM):
            assert value in mechanisms, f"32-bit safe profile missed {value:#x}"
            row = mechanisms[value]
            assert row["registered"] is False, red(row)
            assert row["params"] is None and row.get("params_omitted") == "policy", red(row)
            assert row["calls"] == 1, red(row)
            assert "name" not in row, red(row)
            assert row.get("mechanism_hex") == f"0x{value:x}", red(row)
        assert {mid for mid, row in mechanisms.items()
                if row.get("registered") is False} == {UNKNOWN, MAXIMUM}, \
            red(mechanisms.keys())
    else:
        # Wider-than-32-bit words are counted, never published.
        assert UNKNOWN not in mechanisms and MAXIMUM not in mechanisms, red(mechanisms.keys())
        assert all(row.get("registered") is not False for row in mechanisms.values()), \
            red(mechanisms)
    # F-21: the policy null names its cause.
    assert all(item["params"] is None and item.get("params_omitted") == "policy"
               for item in mechanisms.values()), red(mechanisms)
    cgroups = doc.get("cgroups", [])
    assert isinstance(cgroups, list), red(doc.get("cgroups"))
    for entry in cgroups:
        rows = entry.get("mechanisms", [])
        assert isinstance(rows, list), red(entry)
        for row in rows:
            assert set(row) == {"mechanism", "mechanism_hex", "name",
                                "registered", "attribution_basis",
                                "calls", "errors"}, red(row)
            assert isinstance(row["mechanism"], int) and row["mechanism_hex"] == f"0x{row['mechanism']:x}", red(row)
            assert row["attribution_basis"] == "manifest", red(row)
            assert row["name"] is None or isinstance(row["name"], str), red(row)
            if row["mechanism"] == REGISTERED:
                assert row["name"] == "CKM_SHA256", red(row)
            if TARGET_BITS == 32:
                if row["registered"] is False:
                    assert row["mechanism"] in (UNKNOWN, MAXIMUM), red(row)
                    assert row["name"] is None, red(row)
            else:
                assert row["registered"] is True, red(row)
    assert doc["templates"]["operations"] == [], red(doc["templates"])
    ev = doc["evidence"]
    assert ev["unregistered_mechanisms"] == 2, red(ev)
    assert ev["semantic_capture_failures"] == 3, red(ev)
    assert ev["async_target_failures"] == 2, red(ev)


def assert_safe_trace(text):
    assert text.startswith("CAPTURE privacy=allowlisted\n"), red(text[:200])
    ev = trace_terminal(text, "allowlisted")
    events = [line for line in text.splitlines()
              if line and not line.startswith((
                  "CAPTURE ", "COUNT_EVIDENCE ", "EVIDENCE ", "LOST "
              ))]
    assert events, "safe trace has no rendered call"
    assert "C_DigestInit 0x250" in text, "registered mechanism missing from trace"
    for value in set(ALIASES.values()) - {UNKNOWN}:
        assert str(value) not in text and f"0x{value:x}" not in text, red(value)
    if TARGET_BITS == 32:
        # The narrow unknown ids may appear only as mechanism tokens
        # (` C_<name> 0x... -> `, exactly one occurrence on the line).
        for value in (UNKNOWN, MAXIMUM):
            assert str(value) not in text, red(value)
            token = f"0x{value:x}"
            hits = [line for line in events if token in line]
            assert hits, f"unregistered {token} missing from trace"
            assert all(
                re.search(rf" C_[A-Za-z]+ {token} -> ", line) is not None
                and line.count(token) == 1
                for line in hits
            ), red(hits)
    else:
        for value in (UNKNOWN, MAXIMUM):
            assert str(value) not in text and f"0x{value:x}" not in text, red(value)
    assert ev["unregistered_mechanisms"] == 2, red(ev)
    assert ev["semantic_capture_failures"] == 3, red(ev)
    assert ev["async_target_failures"] == 2, red(ev)


def assert_unsafe_profile(doc):
    assert doc["capture"]["mode"] == "profile", red(doc["capture"])
    assert doc["capture"]["privacy_mode"] == "unsafe-unvalidated-metadata"
    profile_terminal(doc)
    mechanisms = mechanism_map(doc)
    for mechanism in (REGISTERED, UNKNOWN, MAXIMUM, 0xD, 0x1087):
        assert mechanism in mechanisms, f"diagnostic profile missed {mechanism:#x}"
    for mechanism in (REGISTERED, 0xD, 0x1087):
        assert mechanisms[mechanism]["registered"] is True, red(mechanisms[mechanism])
    for mechanism in (UNKNOWN, MAXIMUM):
        assert mechanisms[mechanism]["registered"] is False, red(mechanisms[mechanism])
    assert doc["evidence"]["unregistered_mechanisms"] == 0

    pss = mechanisms[0xD]["params"]
    assert pss == [{
        "shape": "rsa_pkcs_pss", "hash_alg": ALIASES["pss_hash"],
        "hash_alg_hex": f"0x{ALIASES['pss_hash']:x}", "mgf": ALIASES["pss_mgf"],
        "salt_len": ALIASES["pss_salt"], "count": 1,
    }], red(pss)
    gcm = {(item["layout"], item["iv_len"], item["aad_len"], item["tag_bits"])
           for item in mechanisms[0x1087]["params"]}
    assert gcm == {
        ("v2.20", ALIASES["gcm220_iv"], ALIASES["gcm220_aad"], ALIASES["gcm220_tag"]),
        ("v2.40", ALIASES["gcm240_iv"], ALIASES["gcm240_aad"], ALIASES["gcm240_tag"]),
    }, red(gcm)

    operations = [item for item in doc["templates"]["operations"]
                  if "C_CreateObject" in item["names"]]
    assert len(operations) == 1, red(operations)
    operation = operations[0]
    assert operation["requested"] is True
    attr_types = {item["attr_type"] for item in operation["attr_types"]}
    assert ALIASES["template_type"] in attr_types, red(attr_types)
    assert set(operation["policy_booleans"]["observed_true"]) == POLICY_BOOLEANS
    assert operation["policy_booleans"]["observed_false"] == []
    faults = {item["names"][0]: item for item in doc["templates"]["operations"]
              if item["names"] in (["C_CopyObject"], ["C_SetAttributeValue"])}
    assert set(faults) == {"C_CopyObject", "C_SetAttributeValue"}, red(faults)
    for name, attr_type in (("C_CopyObject", 2), ("C_SetAttributeValue", 1)):
        fault = faults[name]
        assert [item["attr_type"] for item in fault["attr_types"]] == [attr_type], red(fault)
        assert fault["policy_booleans"] == {
            "observed_true": [], "observed_false": []
        }, red(fault)
    ev = doc["evidence"]
    assert ev["semantic_capture_failures"] == 7, red(ev)
    assert ev["async_target_failures"] == 2, red(ev)
    assert ev["templates_truncated"] is False, red(ev)


def assert_unsafe_trace(text):
    assert text.startswith("CAPTURE privacy=unsafe-unvalidated-metadata\n"), red(text[:200])
    ev = trace_terminal(text, "unsafe-unvalidated-metadata")
    for value in [UNKNOWN, MAXIMUM, *[ALIASES[name] for name in (
        "pss_hash", "pss_mgf", "pss_salt", "gcm220_iv", "gcm220_aad",
        "gcm220_tag", "gcm240_iv", "gcm240_aad", "gcm240_tag")]]:
        assert str(value) in text or f"0x{value:x}" in text, f"trace missed {value:#x}"
    assert ev["semantic_capture_failures"] == 7, red(ev)
    assert ev["async_target_failures"] == 2, red(ev)


def _assert_aggregate_metrics(doc, expected_calls):
    assert set(doc) == {"schema", "lane", "capture", "evidence", "functions", "layer_totals"}, red(doc)
    assert doc["schema"] == "p11scope/observed-profile/v3-metrics"
    assert doc["lane"] == "metrics", red(doc)
    assert doc["capture"]["mode"] == "metrics"
    assert doc["capture"]["privacy_mode"] == "aggregate-only"
    assert "secret_selection_payload" not in doc["evidence"], red(doc["evidence"])
    profile_terminal(doc, "p11scope/observed-profile/v3-metrics")
    assert sum(item["calls"] for item in doc["functions"]) == expected_calls, red(doc["functions"])
    # Single-layer canary captures never forward: logical carries the
    # whole ledger, forwarding stays zero.
    assert doc["layer_totals"] == {
        "logical": {"calls": expected_calls, "errors": 0, "in_flight": 0},
        "forwarding": {"calls": 0, "errors": 0, "in_flight": 0},
    }, red(doc["layer_totals"])


def assert_aggregate_metrics(doc):
    _assert_aggregate_metrics(doc, 28)


def assert_owned_aggregate_metrics(doc):
    _assert_aggregate_metrics(doc, 30)


def assert_scan_only_hostile_output(doc, text, hostile):
    """The scan-only COUNT_ONLY rendering contract, independent of live BPF."""
    assert doc["capture"]["mode"] == "profile", red(doc["capture"])
    assert doc["capture"]["privacy_mode"] == "allowlisted", red(doc["capture"])
    profile_terminal(doc)
    evidence = doc["evidence"]
    assert evidence["table_entries"] == evidence["slots"] == 1, red(evidence)
    assert evidence["attached_probes"] == 2, red(evidence)
    assert evidence["surfaces"] == [{
        "source": "/opt/p11.so table 2.40", "walk": "full", "acquisition": "ok", "functions": 1,
    }], red(evidence)
    assert len(evidence["discovery"]) == 1, red(evidence)
    discovered = evidence["discovery"][0]
    module = {"dev": [8, 1], "ino": 42, "sha256": "11" * 32}
    assert {field: discovered[field] for field in module} == module, red(discovered)
    assert discovered["sources"] == ["scan"], red(discovered)
    assert discovered["tables"] == [
        {"version": [2, 40], "entries": 1, "source": "scan"},
    ], red(discovered)
    assert doc["capture"]["modules"] == [{
        **module, "path": "/opt/p11.so", "build_id": "aabb",
    }], red(doc["capture"])
    assert doc["functions"] == [{
        "names": ["C_OpenSession"], "aliased": False, "module": module,
        # The owner relation is exclusive: an owned cell states both reasons
        # false, so a leaked owner key cannot hide behind a missing field.
        "module_ambiguous": False, "module_unresolved": False,
        "calls": 25, "errors": 3,
        "pending_returns": 5, "in_flight": 0,
        "latency_ns": {
            "approximate": True, "p50": 64, "p95": 64, "p99": 64,
            "total": 2500, "max": 100,
        },
        "rv_counts": {
            "0x0000000000000000": 17,
            "0x0000000000000005": 3,
            "0x0000000000000204": 5,
        },
    }], red(doc["functions"])
    assert doc["mechanisms"] == [], red(doc["mechanisms"])
    assert doc["sessions"] == {
        "opened": 0, "inherited": 0, "closed": 0, "async_opened": 0,
        "peak_concurrent": 0, "balance": 0,
    }, red(doc["sessions"])
    assert doc["logins"] == {}, red(doc["logins"])
    assert doc["templates"]["operations"] == [], red(doc["templates"])
    assert doc["cgroups"] == [{
        "cgroup_id": 7, "label": None, "calls": 25, "errors": 3,
        "mechanisms": [],
    }], red(doc["cgroups"])
    rendered = json.dumps(doc, sort_keys=True) + "\n" + text
    for index, sentinel in enumerate(hostile):
        offset = rendered.find(sentinel)
        assert offset < 0, (
            f"scan-only output leaked hostile value {index} "
            f"at offset {red(offset)} (value redacted)"
        )
    assert text.startswith("CAPTURE privacy=allowlisted\n"), red(text[:200])
    terminal = trace_terminal(text, "allowlisted")
    assert terminal["table_entries"] == terminal["slots"] == 1, red(terminal)
    assert terminal["attached_probes"] == 2, red(terminal)
    assert terminal["semantic_capture_failures"] == 0, red(terminal)
    events = [line for line in text.splitlines()
              if line and not line.startswith((
                  "CAPTURE ", "COUNT_EVIDENCE ", "EVIDENCE ", "LOST "
              ))]
    assert events == [
        "00:00:00.000000 pid 100 tid 1 C_OpenSession [semantics unverified] -> CKR_OK 100ns",
        "00:00:00.000001 pid 100 tid 1 C_OpenSession [semantics unverified] -> CKR_GENERAL_ERROR 100ns",
        "00:00:00.000024 pid 100 tid 1 C_OpenSession [semantics unverified] -> CKR_PENDING 100ns",
    ], red(events)


def read_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def bpftool_bytes(value, expected):
    assert isinstance(value, list) and all(
        isinstance(item, str) and re.fullmatch(r"0x[0-9a-fA-F]{2}", item)
        for item in value
    ), red(value)
    raw = bytes(int(item, 16) for item in value)
    assert len(raw) == expected, f"bpftool blob is {len(raw)} bytes, expected {expected}"
    return raw


def u64(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def u32(raw, offset):
    return struct.unpack_from("<I", raw, offset)[0]


def decode_start(raw):
    assert len(raw) == CALL_START_SIZE
    marker = u64(raw, 264)
    assert marker == 0 or marker in OBJECT_ELIGIBLE_MARKERS, \
        f"CallStart object marker {red(marker)} is not finite and required"
    return {
        "raw": raw, "session": u64(raw, 8), "slot_id": u64(raw, 16),
        "mechanism": u64(raw, 24), "mechanism_ptr": u64(raw, 32),
        "flags": u64(raw, 40), "out_ptr": u64(raw, 48),
        "user_type": u32(raw, 56), "shape": u32(raw, 60),
        "p0": u64(raw, 64), "p1": u64(raw, 72), "p2": u64(raw, 80),
        "async_value": u64(raw, 88),
        "attrs": struct.unpack_from("<8Q", raw, 96), "attr_count": u32(raw, 160),
        "attr_total": u32(raw, 164), "attr_bools": u32(raw, 168),
        "attr_seen": u32(raw, 172), "attrs1": struct.unpack_from("<8Q", raw, 176),
        "attr_count1": u32(raw, 240), "attr_total1": u32(raw, 244),
        "attr_bools1": u32(raw, 248), "attr_seen1": u32(raw, 252),
        "capture": u32(raw, 256), "target": u32(raw, 260),
    }


def decode_event(raw):
    assert len(raw) in (EVENT_SIZE, OBJECT_EVENT_SIZE), len(raw)
    root_affiliation = u64(raw, 320)
    assert root_affiliation in (0, 1), f"invalid root affiliation {red(root_affiliation)}"
    event = {
        "raw": raw, "pid_tgid": u64(raw, 16), "session": u64(raw, 32),
        "mechanism": u64(raw, 48), "p0": u64(raw, 72), "p1": u64(raw, 80),
        "p2": u64(raw, 88), "slot": u32(raw, 104), "target": u32(raw, 108),
        "shape": u32(raw, 116), "attrs": struct.unpack_from("<8Q", raw, 120),
        "attr_count": u32(raw, 184), "attr_total": u32(raw, 188),
        "attr_bools": u32(raw, 192), "attr_seen": u32(raw, 196),
        "attrs1": struct.unpack_from("<8Q", raw, 200),
        "attr_count1": u32(raw, 264), "attr_total1": u32(raw, 268),
        "attr_bools1": u32(raw, 272), "attr_seen1": u32(raw, 276),
        "capture": u32(raw, 280), "event_type": u32(raw, 284),
        "root_affiliation": root_affiliation,
    }
    if len(raw) == OBJECT_EVENT_SIZE:
        assert event["event_type"] == 0, "extended records are CALL-only"
        event["object"] = decode_object_tail(raw[EVENT_SIZE:])
    else:
        event["object"] = None
    return event


# H7 slice D: descriptor indices with a request template pair (BPF marks
# them uninspected; an unmarked all-zero first list would be a lie the
# validator cannot see). Ordinals from the frozen standard catalog.
OBJECT_TEMPLATE_INDICES = frozenset({21, 22, 59, 60, 63, 62, 25})
OBJECT_GET_INDEX = 25
OBJECT_FIND_ACTION = 10
OBJECT_ACTION_MAX = 14


def decode_object_tail(tail):
    """Structural object-tail validation mirroring `validate_object_tail`.

    Returns the decoded header facts. Descriptor-table agreement (which
    positions are present) is enforced by BPF emission and userspace
    decode; the oracle checks every table-free rule plus the canary
    honesty rule that a template family's first request list is never
    an unmarked all-zero list.
    """
    assert len(tail) == OBJECT_TAIL_SIZE, len(tail)
    version, size = struct.unpack_from("<HH", tail, 0)
    index, flags = struct.unpack_from("<II", tail, 4)
    layout, action, entry_derive = tail[12], tail[13], tail[14]
    assert (version, size) == (1, OBJECT_TAIL_SIZE), red((version, size))
    assert 1 <= index <= 104, index
    assert index - 1 in {marker - 2 for marker in OBJECT_ELIGIBLE_MARKERS}, index
    assert flags & ~0xFF == 0, red(flags)
    assert layout in (1, 2), red(layout)
    assert 1 <= action <= OBJECT_ACTION_MAX, red(action)
    assert entry_derive <= 4, red(entry_derive)
    assert tail[15] == 0 and tail[127] == 0 and tail[236:240] == bytes(4), "tail padding"

    def check_word(status, word, where):
        assert status <= 10, red((where, status))
        if status == 1:
            assert word != 0, red((where, "zero VALUE word"))
        else:
            assert word == 0, red((where, status, word))

    input_handles = struct.unpack_from("<2Q", tail, 16)
    result_handles = struct.unpack_from("<2Q", tail, 32)
    find_handles = struct.unpack_from("<8Q", tail, 48)
    for position in range(2):
        check_word(tail[112 + position], input_handles[position], f"input{position}")
        check_word(tail[114 + position], result_handles[position], f"result{position}")
    find_status = tail[116:124]
    for position in range(8):
        check_word(find_status[position], find_handles[position], f"find{position}")
    find_len, find_flags, find_valid = tail[124], tail[125], tail[126]
    assert find_len <= 8 and find_flags & ~0x3F == 0 and find_valid <= 1
    if action == OBJECT_FIND_ACTION:
        assert not (find_valid == 0 and find_len != 0), "refused Find keeps no length"
        for position in range(find_len, 8):
            assert find_status[position] == 0 and find_handles[position] == 0
    else:
        assert (find_handles == (0,) * 8 and find_status == bytes(8)
                and (find_len, find_flags, find_valid) == (0, 0, 0)), "Find section"

    def check_list(blob, where):
        assert len(blob) == 36, red(where)
        inspected, list_flags = blob[32], blob[33]
        assert blob[34] == 0 and blob[35] == 0, red((where, "list padding"))
        assert list_flags & ~0x1F == 0, red((where, list_flags))
        if list_flags & 0x10:
            assert (inspected, list_flags) == (0, 0x10) and blob[:32] == bytes(32), \
                red((where, "dishonest uninspected marker"))
            return
        assert inspected <= 8, red((where, inspected))
        if inspected:
            assert list_flags & 1, red((where, "present bit"))
        if list_flags & 2:
            assert inspected == 8, red((where, "truncated short list"))
        for position in range(inspected, 8):
            assert blob[4 * position:4 * position + 3] == bytes(3), red((where, position))
        for position in range(inspected):
            kind, status = blob[4 * position], blob[4 * position + 1]
            value = struct.unpack_from("<H", blob, 4 * position + 2)[0]
            assert kind <= 6 and status <= 10, red((where, position, kind, status))
            if value:
                assert status == 1, red((where, position, value))

    requested = [tail[128:164], tail[164:200]]
    check_list(requested[0], "requested0")
    check_list(requested[1], "requested1")
    result_list = tail[200:236]
    if action == 11:
        check_list(result_list, "result")
    else:
        assert result_list == bytes(36), "non-Get result list"
    if index in OBJECT_TEMPLATE_INDICES and action != 11:
        assert not (requested[0] == bytes(36)), \
            "template family with unmarked all-zero first request list"
    return {"index": index, "action": action, "layout": layout, "flags": flags}


def zero_metadata(record):
    return (record["shape"], record["p0"], record["p1"], record["p2"],
            *record["attrs"], record["attr_count"], record["attr_total"],
            record["attr_bools"], record["attr_seen"], *record["attrs1"],
            record["attr_count1"], record["attr_total1"],
            record["attr_bools1"], record["attr_seen1"]) == (0,) * 28


def manifest_map(path, name):
    matches = [item for item in read_json(path) if item["name"] == name]
    assert len(matches) == 1, f"expected one {name} in {path}, got {red(matches)}"
    return matches[0]


def assert_async_targets(records):
    rows = [record for record in records
            if record["session"] in {0x11d, 0x11e, 0x11f, 0x302, 0x303, 0x304}]
    by_session = {record["session"]: record for record in rows}
    assert len(rows) == len(by_session), "duplicate async identity records"
    expected = {0x11d: 30, 0x11e: FUNCTION_NONE, 0x11f: FUNCTION_NONE}
    if 0x302 in by_session:
        expected = {0x302: 30, 0x303: FUNCTION_NONE, 0x304: FUNCTION_NONE}
    assert set(by_session) == set(expected), red((set(by_session), set(expected)))
    assert {session: by_session[session]["target"] for session in expected} == expected


def assert_hostile_records(starts, pointers):
    assert len(starts) == 4, f"hostile START has {len(starts)} entries"
    by_session = {start["session"]: start for start in starts}
    assert set(by_session) == {0x301, 0x302, 0x303, 0x304}, red(set(by_session))
    for start in starts:
        assert start["mechanism"] == MECH_NONE and zero_metadata(start), red(start)
        assert (start["slot_id"], start["flags"], start["out_ptr"],
                start["user_type"], start["async_value"]) == (
                    0, 0, 0, (1 << 32) - 1, 0
                ), red(start)
        assert struct.pack("<Q", UNKNOWN) not in start["raw"]
    assert_async_targets(starts)
    assert {session: by_session[session]["mechanism_ptr"] for session in by_session} == {
        0x301: pointers["unknown_mechanism"], 0x302: 0, 0x303: 0, 0x304: 0,
    }
    assert {session: by_session[session]["capture"] for session in by_session} == {
        0x301: 0, 0x302: 0, 0x303: ARG_READ_FAILURE, 0x304: ARG_READ_FAILURE,
    }
    assert all(isinstance(pointer, int) and pointer > 0 for pointer in pointers.values())
    assert len(set(pointers.values())) == 4, red(pointers)
    meaningful = b"".join(start["raw"][:268] for start in starts)
    for name, pointer in pointers.items():
        encoded = struct.pack("<Q", pointer)
        expected = 1 if name == "unknown_mechanism" else 0
        assert meaningful.count(encoded) == expected, red((name, pointer, expected))
    encoded_unknown = struct.pack("<Q", pointers["unknown_mechanism"])
    assert by_session[0x301]["raw"][:268].find(encoded_unknown) == 32


def assert_hostile_starts(manifest, workload_log, workload_pid):
    item = manifest_map(manifest, "START")
    assert item["oracle"] == "dump" and item["type"] == "hash", red(item)
    entries = read_json(item["file"])
    starts = []
    for entry in entries:
        key = bpftool_bytes(entry["key"], 16)
        assert u64(key, 0) >> 32 == workload_pid, red((u64(key, 0), workload_pid))
        starts.append(decode_start(bpftool_bytes(entry["value"], CALL_START_SIZE)))
    log_lines = [line.removeprefix("P11SCOPE_POINTERS ")
                 for line in Path(workload_log).read_text().splitlines()
                 if line.startswith("P11SCOPE_POINTERS ")]
    assert len(log_lines) == 1, red(log_lines)
    assert_hostile_records(starts, json.loads(log_lines[0]))


def value_total(value):
    if isinstance(value, dict):
        encoded = value.get("value")
        if isinstance(encoded, list) and encoded and all(isinstance(item, str) for item in encoded):
            try:
                raw = bytes(int(item, 16) for item in encoded)
            except ValueError:
                raise AssertionError(
                    f"non-hex hostile cell value: {red(encoded)}"
                ) from None
            assert len(raw) % 8 == 0, len(raw)
            return sum(struct.unpack(f"<{len(raw) // 8}Q", raw))
        return sum(value_total(child) for child in value.values())
    if isinstance(value, list):
        return sum(value_total(child) for child in value)
    return 0


def assert_fault_records(starts, evidence_total):
    assert len(starts) == 2, f"fault START has {len(starts)} entries"
    by_session = {start["session"]: start for start in starts}
    assert set(by_session) == {0x401, 0x402}, red(set(by_session))
    for session, attr_type in ((0x401, 2), (0x402, 1)):
        start = by_session[session]
        assert start["attrs"] == (attr_type, 0, 0, 0, 0, 0, 0, 0), red(start)
        assert (start["attr_count"], start["attr_total"]) == (1, 1), red(start)
        assert (start["attr_bools"], start["attr_seen"]) == (0, 0), red(start)
        assert start["capture"] & ARG_READ_FAILURE, red(start)
    assert evidence_total == 2, red(evidence_total)


def assert_fault_starts(manifest, workload_pid):
    start_item = manifest_map(manifest, "START")
    entries = read_json(start_item["file"])
    starts = []
    for entry in entries:
        key = bpftool_bytes(entry["key"], 16)
        assert u64(key, 0) >> 32 == workload_pid
        starts.append(decode_start(bpftool_bytes(entry["value"], CALL_START_SIZE)))
    evidence = read_json(manifest_map(manifest, "EVIDENCE")["file"])
    cells = [entry for entry in evidence if u32(bpftool_bytes(entry["key"], 4), 0) == 5]
    assert len(cells) == 1, red(cells)
    assert_fault_records(starts, value_total(cells[0].get("values", [])))


def ring_raw_path(prefix, name):
    """Where a ringbuf's mmap-oracled records land for the privacy scan."""
    return Path(f"{prefix}.{name}.raw")


# Object-attributes capture mode. `present` is the FULL build: inspected
# six-field lists wherever the workload's templates authorize capture.
# `absent` is the P0-only `stub-object-attributes` build: entry acquires
# nothing, so stopped side rows keep allocated-zero attribute state, while
# completion tails mark every descriptor-present pair UNINSPECTED at
# emission (never an all-zero list passed off as inspected). Absent mode
# flips ONLY the attribute-value expectations below; every count, shape,
# ledger, ring, control-cell and roster assertion stays exactly as-is, so
# an empty or unrun capture still refuses.
OBJECT_ATTRIBUTE_MODES = ("present", "absent")
_OBJECT_ATTRIBUTES = "present"
# The honest never-inspected 36-byte list: 32 zero cells plus the
# (inspected=0, flags=0x10) marker the tail validator accepts.
OBJECT_ATTR_UNINSPECTED = bytes(32) + bytes((0, 0x10, 0, 0))


def set_object_attributes(mode):
    """Select the object-attributes capture mode; unknown modes refuse."""
    global _OBJECT_ATTRIBUTES
    if mode not in OBJECT_ATTRIBUTE_MODES:
        raise ValueError(f"unknown object-attributes mode: {mode!r}")
    _OBJECT_ATTRIBUTES = mode


def object_attributes_absent():
    """True when the stub build's zero/uninspected attribute bytes are expected."""
    return _OBJECT_ATTRIBUTES == "absent"


# H7 slice D object cell: every named function in workload ledger order
# with its completion session. Sessions are 0x601 plus the ledger
# position; the blocked phase parks (Create, Pair, Find, Get) at
# 0x501..0x504. Ordinals from the frozen standard catalog.
OBJECT_LEDGER = (
    (20, "C_CreateObject"), (21, "C_CopyObject"), (22, "C_DestroyObject"),
    (23, "C_GetObjectSize"), (24, "C_GetAttributeValue"),
    (25, "C_SetAttributeValue"), (27, "C_FindObjects"),
    (29, "C_EncryptInit"), (33, "C_DecryptInit"), (40, "C_DigestKey"),
    (42, "C_SignInit"), (46, "C_SignRecoverInit"), (48, "C_VerifyInit"),
    (52, "C_VerifyRecoverInit"), (58, "C_GenerateKey"),
    (59, "C_GenerateKeyPair"), (60, "C_WrapKey"), (61, "C_UnwrapKey"),
    (62, "C_DeriveKey"), (17, "C_SetOperationState"),
    (72, "C_MessageEncryptInit"), (77, "C_MessageDecryptInit"),
    (82, "C_MessageSignInit"), (87, "C_MessageVerifyInit"),
    (94, "C_VerifySignatureInit"),
)
OBJECT_RESULT_PRESETS = {
    20: (0x0B1E0000 + 20,), 21: (0x0B1E0000 + 21,), 58: (0x0B1E0000 + 58,),
    59: (0x0B1E0000 + 59, 0x0B1E1000 + 59),
    62: (0x0B1E0000 + 62,), 61: (0x0B1E0000 + 61,),
}
OBJECT_FIND_PRESETS = tuple(0x0B1E2000 + position for position in range(8))
OBJECT_INPUT_PRESETS = {
    21: (0x221,), 22: (0x222,), 23: (0x223,), 24: (0x224,), 25: (0x225,),
    27: (), 29: (0x229,), 33: (0x233,), 40: (0x240,), 42: (0x242,),
    46: (0x246,), 48: (0x248,), 52: (0x252,), 58: (), 59: (),
    60: (0x260, 0x261), 61: (0x261,), 62: (0x262,), 17: (0x263, 0x264),
    72: (0x272,), 77: (0x277,), 82: (0x282,), 87: (0x287,), 94: (0x294,),
    20: (),
}
OBJECT_BLOCKED_WORKERS = (
    (20, 0x501, 21, 1), (59, 0x502, 60, 4), (27, 0x503, 28, 10), (24, 0x504, 25, 11),
)
OBJECT_GET_RVS = ((0x701, 17, 2), (0x702, 18, 3), (0x703, 336, 1),
                  (0x704, 5, None), (0x705, 1, None))


def object_ledger_entries(workload_log):
    """25 named functions plus five actual Get partial/error/cancel returns."""
    lines = [line.removeprefix("P11SCOPE_OBJECT ")
             for line in Path(workload_log).read_text().splitlines()
             if line.startswith("P11SCOPE_OBJECT ")]
    assert len(lines) == 30, f"object ledger has {len(lines)} entries, expected 30"
    entries = [json.loads(line) for line in lines]
    assert [(entry["index"], entry["name"]) for entry in entries] == \
        list(OBJECT_LEDGER) + [(24, "C_GetAttributeValue")] * 5
    for position, entry in enumerate(entries):
        assert set(entry) == {"index", "name", "session", "rv", "ready"}, red(entry)
        session, rv = ((0x601 + position, 0) if position < 25
                       else OBJECT_GET_RVS[position - 25][:2])
        assert (entry["session"], entry["rv"], entry["ready"]) == (session, rv, 1), red(entry)
    return entries


def assert_object_completion_records(raw_records, lane, workload_pid):
    """All 30 actual calls completed as validated finite 608-byte CALL records."""
    assert len(raw_records) == 30, f"{lane}: {len(raw_records)} records, expected 30"
    events = [decode_event(raw) for raw in raw_records]
    assert all(len(event["raw"]) == OBJECT_EVENT_SIZE for event in events), lane
    assert all(event["pid_tgid"] >> 32 == workload_pid for event in events)
    assert all(event["event_type"] == 0 for event in events)
    by_session = {event["session"]: event for event in events}
    assert set(by_session) == ({0x601 + position for position in range(25)} |
                              {entry[0] for entry in OBJECT_GET_RVS}), \
        red({hex(session) for session in by_session})
    for position, (ordinal, name) in enumerate(OBJECT_LEDGER):
        tail = by_session[0x601 + position]["object"]
        assert tail["index"] == ordinal + 1, red((name, tail))
        assert tail["layout"] == (2 if lane == "object-ia32" else 1), red((name, "target width"))
        raw_tail = by_session[0x601 + position]["raw"][EVENT_SIZE:]
        assert u64(by_session[0x601 + position]["raw"], 64) == 0, red((name, "RV"))
        zero_list = bytes(36)
        public = object_canary_attributes((4, 16, 1, 32, 2048, 1))
        private = object_canary_attributes((2, 3, 0, 24, 4096, 2))
        if object_attributes_absent():
            # The stub emits no inspected values: descriptor-present pairs
            # carry the honest UNINSPECTED marking, absent pairs stay zero.
            # Get's pair zero is present (marked here) though FULL never
            # request-inspects it -- it stays zero there.
            public = private = OBJECT_ATTR_UNINSPECTED
        requested0_present = ordinal in {20, 21, 58, 59, 61, 62}
        if object_attributes_absent() and ordinal == 24:
            requested0_present = True
        assert raw_tail[128:164] == (public if requested0_present else zero_list), \
            red((name, "requested0 six fields/absence"))
        assert raw_tail[164:200] == (private if ordinal == 59 else zero_list), \
            red((name, "pair separation/absent requested1"))
        assert raw_tail[200:236] == (public if ordinal == 24 else zero_list), \
            red((name, "Get six results/absence"))
        if ordinal in OBJECT_RESULT_PRESETS:
            for slot, preset in enumerate(OBJECT_RESULT_PRESETS[ordinal]):
                status = raw_tail[114 + slot]
                word = struct.unpack_from("<Q", raw_tail, 32 + 8 * slot)[0]
                assert (status, word) == (1, preset), red((name, slot, status, hex(word)))
        if ordinal == 27:
            assert raw_tail[124] == 8 and raw_tail[126] == 1, "Find length/valid"
            for slot, preset in enumerate(OBJECT_FIND_PRESETS):
                status = raw_tail[116 + slot]
                word = struct.unpack_from("<Q", raw_tail, 48 + 8 * slot)[0]
                assert (status, word) == (1, preset), red(("C_FindObjects", slot))
        for slot, preset in enumerate(OBJECT_INPUT_PRESETS[ordinal]):
            status = raw_tail[112 + slot]
            word = struct.unpack_from("<Q", raw_tail, 16 + 8 * slot)[0]
            assert (status, word) == (1, preset), red((name, slot, status, hex(word)))
    for session, rv, curve in OBJECT_GET_RVS:
        event = by_session[session]
        assert u64(event["raw"], 64) == rv, red((session, "Get RV"))
        assert event["object"] == {"index": 25, "action": 11,
                                   "layout": 2 if lane == "object-ia32" else 1, "flags": 0}
        tail = event["raw"][EVENT_SIZE:]
        if object_attributes_absent():
            # Same present pair zero as the ledger Get: marked, with pair
            # one absent.
            assert tail[128:200] == OBJECT_ATTR_UNINSPECTED + bytes(36), \
                red((session, "Get requested pair marked, pair one absent"))
        else:
            assert tail[128:200] == bytes(72), red((session, "Get has no requested values"))
        if object_attributes_absent():
            # The stub establishes no Get results at any return value; the
            # tail keeps the fill's UNINSPECTED marking on all five returns.
            expected = OBJECT_ATTR_UNINSPECTED
        else:
            expected = (object_canary_attributes((4, 16, 1, 32, 2048, curve)) if curve is not None
                        else bytes(32) + bytes((0, 16, 0, 0)))
        assert tail[200:236] == expected, red((session, "accepted Get results or unread refusal"))
        assert (tail[112], u64(tail, 16)) == (1, 0x224), red((session, "Get input"))


def object_canary_attributes(values):
    """Independent expected finite bytes for six selected plus two forbidden slots."""
    return (b"".join(struct.pack("<BBH", kind, 1, value)
                     for kind, value in enumerate(values, 1))
            + bytes(8) + bytes((8, 1, 0, 0)))


def decode_object_start(raw):
    assert len(raw) == 432, len(raw)
    image = {"task_cookie": u64(raw, 0), "exec_id": u64(raw, 8)}
    return {
        "raw": raw, "image": image, "entry_ns": u64(raw, 16),
        "descriptor_index": struct.unpack_from("<I", raw, 24)[0],
        "layout": raw[28], "action": raw[29], "derive": raw[30], "phase": raw[31],
        "inputs": struct.unpack_from("<2Q", raw, 32),
        "result_ptrs": struct.unpack_from("<2Q", raw, 48),
        "get_template_base": u64(raw, 64), "inspected_header_end": u64(raw, 72),
        "find_capacity": u64(raw, 80), "find_count_ptr": u64(raw, 88),
        "slots": raw[96:352], "requested": [raw[352:388], raw[388:424]],
        "input_statuses": tuple(raw[424:426]),
        "result_statuses": tuple(raw[426:428]),
        "flags": struct.unpack_from("<H", raw, 428)[0],
        "get_inspected": raw[430], "reserved": raw[431],
    }


def assert_object_starts(completed_manifest, blocked_manifest, completed_log,
                         blocked_log, completed_pid, blocked_pid, target_bits):
    """H7 slice D object-cell oracle: ledger, 608-byte records, stopped
    offsets, sentinel absence and post-return cleanup."""
    entries = object_ledger_entries(completed_log)
    assert [entry["index"] for entry in entries] == [index for index, _ in OBJECT_LEDGER] + [24] * 5
    # Completed phase: 25 validated 608-byte records; side storage empty.
    completed_events = ring_raw_records(completed_manifest, "object-completed")
    assert_object_completion_records(
        completed_events, "object-ia32" if target_bits == 32 else "object-lp64", completed_pid)
    completed_side = manifest_map(completed_manifest, "OBJECT_START")
    assert read_json(completed_side["file"]) == [], "completed OBJECT_START not empty"
    # Blocked phase: four parked calls at exact offsets; nothing emitted.
    blocked_events = ring_raw_records(blocked_manifest, "object-blocked")
    assert blocked_events == [], f"blocked phase emitted {len(blocked_events)} records"
    starts = {}
    for entry in read_json(manifest_map(blocked_manifest, "START")["file"]):
        key = bpftool_bytes(entry["key"], 16)
        assert u64(key, 0) >> 32 == blocked_pid
        starts[u64(key, 0) & 0xFFFFFFFF] = decode_start(
            bpftool_bytes(entry["value"], CALL_START_SIZE))
    assert {start["session"] for start in starts.values()} == {0x501, 0x502, 0x503, 0x504}
    side_rows = []
    for entry in read_json(manifest_map(blocked_manifest, "OBJECT_START")["file"]):
        key = bpftool_bytes(entry["key"], 16)
        assert u64(key, 0) >> 32 == blocked_pid
        side_rows.append((key, decode_object_start(bpftool_bytes(entry["value"], 432))))
    lines = [line.removeprefix("P11SCOPE_OBJECT_POINTERS ")
             for line in Path(blocked_log).read_text().splitlines()
             if line.startswith("P11SCOPE_OBJECT_POINTERS ")]
    assert len(lines) == 1, red(lines)
    assert_object_side_rows(side_rows, starts, json.loads(lines[0]), target_bits)
    # Sentinel absence on every object surface the oracle reads itself;
    # the final all-lane scan covers the same artifacts globally.
    for path in (completed_log, blocked_log):
        assert sentinel_hits(Path(path).read_bytes()) == set(), path


def assert_object_side_rows(side_rows, starts, pointers, target_bits):
    layout = 1 if target_bits == 64 else 2
    assert set(pointers) == {"template", "peer_template", "out_create", "out_pub", "out_priv",
                             "found", "found_count", "get_values"}
    assert isinstance(pointers["get_values"], list) and len(pointers["get_values"]) == 6
    words = [value for name, value in pointers.items() if name != "get_values"] + pointers["get_values"]
    assert all(type(pointer) is int and 0 < pointer < 1 << target_bits for pointer in words)
    assert len(set(words)) == 13, "fixture pointers must own disjoint starting addresses"
    assert len(side_rows) == 4, len(side_rows)
    expect = {session: (index, action) for _, session, index, action in OBJECT_BLOCKED_WORKERS}
    seen = set()
    for key, row in side_rows:
        tid = u64(key, 0) & 0xFFFFFFFF
        assert tid in starts, red(hex(tid))
        session = starts[tid]["session"]
        assert session in expect and session not in seen, red(hex(session))
        seen.add(session)
        index, action = expect[session]
        assert row["descriptor_index"] == index, red((hex(session), row["descriptor_index"]))
        assert (row["layout"], row["action"], row["derive"], row["phase"]) == (
            layout, action, 0, 2), red((hex(session), row["layout"], row["action"]))
        assert row["image"]["task_cookie"] != 0 and row["entry_ns"] != 0
        # Build the exact allowed row. Only the existing image/entry clock
        # controls vary. Every pointer/capacity exception below has its exact
        # field, width and value; all neighbors/padding must still be zero.
        allowed = bytearray(432)
        allowed[:24] = row["raw"][:24]
        struct.pack_into("<I4B", allowed, 24, index, layout, action, 0, 2)
        stub = object_attributes_absent()
        if session == 0x501:
            struct.pack_into("<Q", allowed, 48, pointers["out_create"])
            if not stub:
                allowed[352:388] = object_canary_attributes((4, 16, 1, 32, 2048, 1))
        elif session == 0x502:
            struct.pack_into("<QQ", allowed, 48, pointers["out_pub"], pointers["out_priv"])
            if not stub:
                allowed[352:388] = object_canary_attributes((4, 16, 1, 32, 2048, 1))
                allowed[388:424] = object_canary_attributes((2, 3, 0, 24, 4096, 2))
        elif session == 0x503:
            struct.pack_into("<Q", allowed, 48, pointers["found"])
            struct.pack_into("<QQ", allowed, 80, 8, pointers["found_count"])
        else:
            width = target_bits // 8
            struct.pack_into("<Q", allowed, 32, 0x224)
            allowed[424] = 1
            # Scalar input capture is ungated and stays asserted; only Get
            # attribute retention (template base, slots, inspected count)
            # is stub-absent, so those placements run on FULL only.
            if not stub:
                struct.pack_into("<QQ", allowed, 64, pointers["template"], pointers["template"] + 24 * width)
                allowed[430] = 8
                for slot, (pointer, capacity) in enumerate(zip(pointers["get_values"], (width, width, 1, width, width, 10))):
                    struct.pack_into("<QQQBBB5x", allowed, 96 + 32 * slot,
                                     pointer, capacity, 0, slot + 1, slot, 0)
        assert row["raw"] == bytes(allowed), red((hex(session), "side row field/zero-neighbor mismatch"))


def ring_raw_records(manifest, lane):
    """Framed ring payloads from a lane's EVENTS raw surface."""
    manifest_path = Path(manifest)
    prefix = manifest_path.parent / manifest_path.name.removeprefix(
        "mapdump_manifest_").removesuffix(".json")
    raw = ring_raw_path(str(prefix), "EVENTS").read_bytes()
    records, offset = [], 0
    while offset < len(raw):
        assert len(raw) - offset >= 8, f"{lane}: raw surface ends mid-header"
        length, flags = struct.unpack_from("<II", raw, offset)
        assert flags == 0, f"{lane}: raw surface carries flags"
        assert length in RING_RECORD_LENGTHS["EVENTS"], f"{lane}: size {red(length)}"
        assert len(raw) - offset - 8 >= length, f"{lane}: raw surface ends mid-record"
        records.append(bytes(raw[offset + 8:offset + 8 + length]))
        offset += 8 + length
    return records


RING_REFUSAL_CATEGORIES = frozenset((
    "capacity", "mapping", "positions", "overwritten", "busy", "discard",
    "length", "truncated", "stride",
))
CONTINUITY_MAP_CATEGORIES = frozenset((
    "unknown", "coverage-disabled", "coverage-failed", "slot-files-empty",
    "slot-files-invalid", "watched-files-empty", "watched-files-invalid", "map-facts-present",
))


class RingRecordRefusal(AssertionError):
    """A framing refusal with finite context for the capture sanitizer."""

    def __init__(self, category, ring_name=None):
        self.category, self.ring_name = category, ring_name
        super().__init__("retained ring record refused")


def ring_diagnostic(error):
    """Render only revalidated fields from this module's exact trusted type."""
    if type(error) is not RingRecordRefusal:
        return None
    name, category = getattr(error, "ring_name", None), getattr(error, "category", None)
    if (type(name) is not str or name not in RING_RECORD_SIZES
            or type(category) is not str or category not in RING_REFUSAL_CATEGORIES):
        return None
    continuity = getattr(error, "continuity_category", None)
    if continuity is None:
        return f"ring={name} refusal={category}"
    if (name != "EVENTS" or category != "discard" or type(continuity) is not str
            or continuity not in CONTINUITY_MAP_CATEGORIES):
        return None
    return f"ring={name} refusal={category} continuity={continuity}"


def parse_ring_records(data, capacity, consumer_pos, producer_pos,
                       record_lengths=(EVENT_SIZE,), *, ring_name=None):
    def check(condition, category):
        if not condition:
            raise RingRecordRefusal(category, ring_name)

    if isinstance(record_lengths, int):
        record_lengths = (record_lengths,)
    check(capacity >= mmap.PAGESIZE and capacity & (capacity - 1) == 0, "capacity")
    check(capacity % mmap.PAGESIZE == 0 and len(data) == 2 * capacity, "mapping")
    check(producer_pos >= consumer_pos, "positions")
    check(producer_pos - consumer_pos <= capacity, "overwritten")
    records = []
    position = consumer_pos
    while position < producer_pos:
        offset = position & (capacity - 1)
        header = u32(data, offset)
        check(not header & (1 << 31), "busy")
        check(not header & (1 << 30), "discard")
        length = header & ((1 << 30) - 1)
        check(length in record_lengths, "length")
        record_size = ring_stride(length)
        check(position + record_size <= producer_pos, "truncated")
        records.append(bytes(data[offset + 8:offset + 8 + length]))
        position += record_size
    check(position == producer_pos, "stride")
    return records


class RetainedRingReader:
    """Own one ring map FD and both read-only mappings across an acquisition."""

    def __init__(self, item):
        assert platform.machine() == "x86_64", "raw ring oracle requires Linux x86-64"
        assert isinstance(item, dict) and item.get("oracle") == "mmap" and "file" not in item, red(item)
        assert (item.get("type"), item.get("key_size"), item.get("value_size")) == (
            "ringbuf", 0, 0), red(item)
        assert (type(item.get("id")) is int and item["id"] > 0
                and item.get("name") in RING_RECORD_SIZES), red(item)
        capacity = item.get("max_entries")
        assert (type(capacity) is int and capacity >= mmap.PAGESIZE
                and capacity & (capacity - 1) == 0
                and capacity % mmap.PAGESIZE == 0), red(item)
        self.item = item
        self.fd = None
        self.consumer = None
        self.producer = None
        map_id = item["id"]
        attr = ctypes.create_string_buffer(struct.pack("=III", map_id, 0, 0))
        libc = ctypes.CDLL(None, use_errno=True)
        self.fd = libc.syscall(321, 14, ctypes.byref(attr), ctypes.sizeof(attr))
        if self.fd < 0:
            self.fd = None
            error = ctypes.get_errno()
            raise OSError(error, f"BPF_MAP_GET_FD_BY_ID for {red(item['name'])} id {red(map_id)}")
        page = mmap.PAGESIZE
        try:
            self.consumer = mmap.mmap(self.fd, page, flags=mmap.MAP_SHARED,
                                      prot=mmap.PROT_READ, offset=0)
            self.producer = mmap.mmap(
                self.fd, page + 2 * capacity, flags=mmap.MAP_SHARED,
                prot=mmap.PROT_READ, offset=page)
        except BaseException:
            self._close(preserve_error=True)
            raise

    def positions(self):
        if self.consumer is None or self.producer is None:
            raise RuntimeError("retained ring reader is closed")
        return u64(self.consumer, 0), u64(self.producer, 0)

    def read_records(self, positions=None):
        if self.producer is None:
            raise RuntimeError("retained ring reader is closed")
        positions = self.positions() if positions is None else positions
        if (not isinstance(positions, tuple) or len(positions) != 2
                or any(type(position) is not int or position < 0 for position in positions)):
            raise RuntimeError("invalid retained ring positions")
        page = mmap.PAGESIZE
        return parse_ring_records(
            self.producer[page:], self.item["max_entries"], *positions,
            RING_RECORD_LENGTHS[self.item["name"]], ring_name=self.item["name"])

    def _close(self, *, preserve_error=False):
        cleanup_error = None
        resources = (self.producer, self.consumer, self.fd)
        self.producer = self.consumer = self.fd = None
        for resource in resources:
            if resource is None:
                continue
            try:
                resource.close() if hasattr(resource, "close") else os.close(resource)
            except Exception as error:
                if cleanup_error is None:
                    cleanup_error = error
        if cleanup_error is not None and not preserve_error:
            raise cleanup_error

    def close(self):
        self._close()

    def __enter__(self):
        return self

    def __exit__(self, error_type, _error, _traceback):
        self._close(preserve_error=error_type is not None)
        return False


def ring_records(manifest, name="EVENTS"):
    """Retained records and the `(consumer_pos, producer_pos)` they were read at.

    Both, never just the records: a ring the observer drains itself retains
    nothing on a healthy run, and only the positions still say what it carried.
    """
    item = dict(manifest_map(manifest, name))
    item.setdefault("name", name)
    with RetainedRingReader(item) as reader:
        before = reader.positions()
        records = reader.read_records(before)
        after = reader.positions()
        assert after == before, f"ring moved during snapshot: {before} -> {after}"
        return records, before


def assert_event_records(raw_records, lane, workload_pid):
    if lane in OBJECT_COMPLETION_LANES:
        assert_object_completion_records(raw_records, lane, workload_pid)
        return
    expected = 0 if lane == "aggregate-only-metrics" or lane in OWNED_METRICS_LANES else 28
    assert len(raw_records) == expected, f"{lane}: {len(raw_records)} records, expected {expected}"
    if not raw_records:
        return
    events = [decode_event(raw) for raw in raw_records]
    assert all(event["pid_tgid"] >> 32 == workload_pid for event in events)
    assert all(event["event_type"] == 0 for event in events)
    assert_async_targets(events)
    if "unsafe" not in lane:
        assert all(zero_metadata(event) for event in events), lane
        mechanisms = {event["mechanism"] for event in events}
        if TARGET_BITS == 32:
            # The narrow unknown ids publish as event mechanisms; the
            # packed bytes may touch only the mechanism field and the
            # three frozen-constant artifact offsets below — the final
            # alias scan exempts this approved spill on 32-bit
            # safe-lane EVENTS dumps (see
            # assert_safe_lane_alias_privacy), so this oracle pins
            # every other offset fail-closed.
            assert mechanisms <= {MECH_NONE, REGISTERED, UNKNOWN, MAXIMUM,
                                  0xD, 0x1087}, red(mechanisms)
            assert {REGISTERED, UNKNOWN, MAXIMUM, 0xD, 0x1087} <= mechanisms, \
                red(mechanisms)
            for event in events:
                raw = event["raw"]
                for value in (UNKNOWN, MAXIMUM):
                    packed = struct.pack("<Q", value)
                    start = 0
                    while True:
                        found_at = raw.find(packed, start)
                        if found_at < 0:
                            break
                        # The mechanism-set assertion above pins the value,
                        # so UNKNOWN can only match at 48 and MAXIMUM only
                        # at 48 or 52-55 (MECH_NONE followed by zeros spells
                        # packed MAXIMUM at 52). Anything else there would
                        # corrupt the pinned value. The three exact (offset,
                        # value) pairs are the frozen 0xFFFFFFFF constants
                        # abutting zeros: SESSION_NONE beside a slot_id with
                        # a zero low half (0 for session-less calls) at 36,
                        # FUNCTION_NONE target beside a zero user_type at 108
                        # (synthetic zero-fields) and USER_TYPE_NONE beside
                        # zero shape at 112 (live). A different value at those
                        # offsets, or anything elsewhere, is a leak.
                        if value == UNKNOWN:
                            approved = (found_at == 48)
                        else:
                            approved = found_at in (36, 48, 52, 53, 54, 55, 108, 112)
                        assert approved, red((lane, hex(value), found_at))
                        start = found_at + 1
        else:
            assert mechanisms <= {MECH_NONE, REGISTERED, 0xD, 0x1087}, red(mechanisms)
            assert {REGISTERED, 0xD, 0x1087} <= mechanisms
        return
    mechanisms = {event["mechanism"] for event in events}
    assert {REGISTERED, UNKNOWN, MAXIMUM, 0xD, 0x1087} <= mechanisms, red(mechanisms)
    pss = [(event["shape"], event["p0"], event["p1"], event["p2"])
           for event in events
           if event["mechanism"] == 0xD and event["shape"] != 0]
    assert pss == [(1, ALIASES["pss_hash"], ALIASES["pss_mgf"], ALIASES["pss_salt"])], red(pss)
    gcm = {(event["shape"], event["p0"], event["p1"], event["p2"])
           for event in events
           if event["mechanism"] == 0x1087 and event["shape"] != 0}
    assert gcm == {
        (3, ALIASES["gcm220_iv"], ALIASES["gcm220_aad"], ALIASES["gcm220_tag"]),
        (4, ALIASES["gcm240_iv"], ALIASES["gcm240_aad"], ALIASES["gcm240_tag"]),
    }, red(gcm)
    templates = [event for event in events
                 if event["attrs"][0] == ALIASES["template_type"]]
    assert [(event["attrs"], event["attr_count"], event["attr_total"],
             event["attr_bools"], event["attr_seen"]) for event in templates] == [
        ((ALIASES["template_type"], *POLICY_BOOLEAN_TYPES[:6], 0), 7, 7, 0x3F, 0x3F),
        ((ALIASES["template_type"], *POLICY_BOOLEAN_TYPES[6:], 0, 0), 6, 6, 0x7C0, 0x7C0),
    ], red(templates)
    faults = [event for event in events
              if event["attrs"][0] in {1, 2}
              and event["capture"] & ARG_READ_FAILURE]
    assert sorted(event["attrs"][0] for event in faults) == [1, 2], red(faults)
    for event in faults:
        assert (event["attr_count"], event["attr_total"], event["attr_bools"],
                event["attr_seen"]) == (1, 1, 0, 0), red(event)


def assert_start_event_records(raw_records, lane):
    assert lane in START_SNAPSHOT_LANES, lane
    assert not raw_records, (
        f"{lane}: blocked START snapshot contains {len(raw_records)} completed EVENTS"
    )


def ring_position_fault(name, positions, records):
    """Why a ring's retained positions cannot describe its retained bytes.

    `None` when they can. The retained records are exactly the unconsumed tail
    between the two kernel byte counters, so the byte span is fixed by the
    positions and the exact per-record strides; anything else means the bytes
    on disk were not read at the positions filed beside them. `records` is
    the retained record list (mixed 368/608-byte EVENTS forms each walk at
    their own stride) or, for the single-stride DISCOVERY ring, a count.
    """
    if (not isinstance(positions, (list, tuple)) or len(positions) != 2
            or any(type(position) is not int or position < 0 for position in positions)):
        return f"{name} positions are not a (consumer, producer) byte pair"
    consumer, producer = positions
    if producer < consumer:
        return f"{name} producer {producer} precedes consumer {consumer}"
    if isinstance(records, int):
        records = [RING_RECORD_SIZES[name]] * records
    lengths = [len(record) if isinstance(record, bytes) else record for record in records]
    if any(length not in RING_RECORD_LENGTHS[name] for length in lengths):
        return f"{name} retains a record outside {RING_RECORD_LENGTHS[name]}: {lengths}"
    expected = sum(ring_stride(length) for length in lengths)
    if producer - consumer != expected:
        return (f"{name} retains {len(lengths)} records but positions "
                f"{consumer}..{producer} span {producer - consumer} bytes, "
                f"expected {expected}")
    return None


def owned_metrics_position_fault(positions):
    """Why an owned metrics lane's ring positions refute the run it claims.

    `None` when they corroborate it. This is the whole ring-shaped claim these
    lanes can make, because the retained residue cannot carry it: `p11scope
    run` owns the DISCOVERY ring and drains it on every capture tick
    (`drain_discovery_tick`, unconditional on the `--pause never` path these
    lanes use) before it prints the readiness frame the canary waits for, so
    an empty DISCOVERY residue is the expected result of a *healthy* owned run
    and a non-empty one only means the canary won a race. `producer_pos` is
    the kernel's monotonic count of bytes ever published, which the observer's
    own drain cannot walk back, so it still names the records that existed.
    """
    events = positions["EVENTS"][1]
    if events:
        return (f"EVENTS produced {events} bytes; aggregate policy must never "
                "emit a call record")
    stride = RING_RECORD_STRIDES["DISCOVERY"]
    produced = positions["DISCOVERY"][1]
    if produced < stride or produced % stride:
        return (f"DISCOVERY produced {produced} bytes, not a positive multiple "
                f"of the {stride}-byte record stride")
    return None


def assert_retained_ring_records(retained, lane, workload_pid, positions):
    """Validate already-retained ring bytes without opening or mapping BPF maps."""
    assert isinstance(retained, dict) and set(retained) == set(RING_RECORD_SIZES), red(retained)
    assert isinstance(positions, dict) and set(positions) == set(RING_RECORD_SIZES), red(positions)
    for name, expected_size in RING_RECORD_SIZES.items():
        records = retained[name]
        assert isinstance(records, list), red((name, type(records).__name__))
        assert all(type(record) is bytes and len(record) in RING_RECORD_LENGTHS[name]
                   for record in records), name
        fault = ring_position_fault(name, positions[name], records)
        assert fault is None, f"{lane}: {fault}"
    if lane in START_SNAPSHOT_LANES:
        assert_start_event_records(retained["EVENTS"], lane)
    else:
        assert_event_records(retained["EVENTS"], lane, workload_pid)
    if lane in OWNED_METRICS_LANES:
        # Never `assert retained["DISCOVERY"]` here: see the drain described in
        # `owned_metrics_position_fault`. That residue is a race outcome, so it
        # was nondeterministic in the passing direction too; the positions are
        # what the drain cannot erase.
        fault = owned_metrics_position_fault(positions)
        assert fault is None, f"{lane}: {fault}"


def assert_raw_records(manifest, lane, workload_pid, prefix):
    """Reads every owned ringbuf through the mmap oracle and keeps its bytes.

    `EVENTS` additionally gets its frozen per-call policy oracle; the rest are
    kept for the matrix scan, which is what makes a ringbuf a scanned privacy
    surface rather than a map the dump loop silently walked past.
    """
    retained, positions = {}, {}
    for item in read_json(manifest):
        if item["type"] != "ringbuf":
            continue
        records, positions[item["name"]] = ring_records(manifest, item["name"])
        retained[item["name"]] = records
        ring_raw_path(prefix, item["name"]).write_bytes(b"".join(records))
    assert_retained_ring_records(retained, lane, workload_pid, positions)


def assert_stopped_snapshot(manifest, prefix):
    """Replay an opt-in V1 receipt against every surface actually scanned.

    Legacy Task 1/2 manifests remain usable while Task 3C is staged. Any row
    claiming snapshot evidence requires the complete contract on every row.
    Digests bind retained bytes, not the truth of process custody: only the
    retained-pidfd coordinator may issue a live qualification receipt.
    """
    api = runpy.run_path(str(SCRIPT_DIR / "dump-owned-bpf-maps.py"))
    uint = api["snapshot_uint"]
    maximum = api["TASK_STORAGE_MAX_BYTES"]
    context = "stopped snapshot"

    def require(condition, message):
        if not condition:
            raise RuntimeError(f"{context}: {message}")

    def read_bounded(path, bound):
        with Path(path).open("rb") as handle:
            raw = handle.read(bound + 1)
        require(len(raw) <= bound, "surface or receipt exceeds byte bound")
        return raw

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result

    def read_json_bytes(raw):
        return json.loads(raw, object_pairs_hook=unique_object)

    def byte_array(value, size):
        require(isinstance(value, list) and len(value) == size, "malformed control value")
        result = bytearray()
        for byte in value:
            if type(byte) is str and re.fullmatch(r"(?:0x)?[0-9a-fA-F]{2}", byte):
                byte = int(byte, 16)
            require(uint(byte, 8), "malformed control value")
            result.append(byte)
        return bytes(result)

    try:
        require(isinstance(manifest, list) and 0 < len(manifest) <= 128,
                "invalid manifest bound")
        claim = manifest[0].get("snapshot")
        require(isinstance(claim, dict) and set(claim) == {
            "contract", "acquisition_id", "phase", "receipt"}, "incomplete claim")
        require(claim["contract"] == api["STOPPED_SNAPSHOT_CONTRACT"], "unknown contract")
        acquisition = claim["acquisition_id"]
        require(type(acquisition) is str and re.fullmatch(r"[0-9a-f]{32}", acquisition),
                "invalid acquisition identity")
        require(claim["phase"] == "stopped", "invalid receipt phase")
        require(type(claim["receipt"]) is str and len(claim["receipt"]) <= 4096
                and Path(claim["receipt"]).is_absolute(), "invalid receipt path")
        require(all(item.get("snapshot") == claim for item in manifest), "partial or mixed claim")
        receipt = read_json_bytes(read_bounded(claim["receipt"], 16 * 1024 * 1024))
        require(isinstance(receipt, dict) and set(receipt) == {
            "contract", "acquisition_id", "phase", "lane", "small_state",
            "expected", "before", "after", "surfaces"}, "incomplete roster receipt")
        require(all(receipt[key] == claim[key] for key in ("contract", "acquisition_id", "phase")),
                "receipt acquisition or phase mismatch")
        rows = receipt["surfaces"]
        require(isinstance(rows, list) and len(rows) == len(manifest), "incomplete surface set")
        require(all(isinstance(row, dict) and uint(row.get("id"), 32, positive=True)
                    for row in rows), "invalid surface identity")
        surfaces = {row["id"]: row for row in rows}
        require(len(surfaces) == len(rows), "duplicate surface identity")
        require(all(uint(item.get("id"), 32, positive=True) for item in manifest),
                "invalid map identity")
        require(set(surfaces) == {item["id"] for item in manifest}, "surface map identity mismatch")
        metadata_rows = [{"id": item.get("id"), "name": item.get("name"),
                          "type": item.get("type"), "oracle": item.get("oracle"),
                          "bytes_key": item.get("key_size"),
                          "bytes_value": item.get("value_size"),
                          "max_entries": item.get("max_entries"),
                          "map_flags": item.get("map_flags")}
                         for item in manifest]
        for metadata in metadata_rows:
            api["snapshot_map_metadata"](metadata)
        names = [metadata["name"] for metadata in metadata_rows]
        require(len(set(names)) == len(names), "duplicate map names")
        require(set(api["TASK_STORAGE_NAMES"]) | {
            "COOKIE_CTL", "OWNER_CTL", "ROOT_CTL", "INSTANCE_GEN", "START", "EVENTS", "DISCOVERY"
        } <= set(names), "missing required acquisition map")
        records, maps, controls = [], [], {}
        total, record_count = 0, 0
        epoch_raw, instance_gen = None, None
        for item, metadata in zip(manifest, metadata_rows):
            name = metadata["name"]
            context = f"stopped map id={item['id']} name={name}"
            surface = surfaces[item["id"]]
            task_storage = metadata["type"] == "task_storage"
            sampled = name == "PROC_EPOCH"
            ring = metadata["type"] == "ringbuf"
            require(not ring or name in RING_RECORD_SIZES, "unknown ring surface")
            fields = {"id", "acquisition_id", "phase", "size", "sha256"}
            require(set(surface) == fields | ({"record_count"} if sampled else
                                             {"records"} if task_storage else set())
                    | ({"positions"} if ring else set()),
                    "malformed surface metadata")
            require(surface["acquisition_id"] == acquisition
                    and surface["phase"] == ("sampled" if sampled else "stopped"),
                    "surface acquisition or phase mismatch")
            require(uint(surface["size"]) and surface["size"] <= maximum - total,
                    "surface exceeds aggregate byte bound")
            if metadata["type"] == "ringbuf":
                path = ring_raw_path(prefix, name)
            else:
                require(type(item.get("file")) is str and len(item["file"]) <= 4096,
                        "missing surface path")
                path = Path(item["file"])
            raw = read_bounded(path, surface["size"])
            require(len(raw) == surface["size"] and hashlib.sha256(raw).hexdigest() == surface["sha256"],
                    "surface size or digest mismatch")
            total += len(raw)
            if name == "START":
                require((item["type"], item["key_size"], item["value_size"],
                         item["max_entries"], item["map_flags"]) == (
                             "hash", 16, CALL_START_SIZE, 1 if receipt["small_state"] else 16384, 0),
                        "START metadata contradicts state-map configuration")
            elif name in ("EVENTS", "DISCOVERY"):
                require(item["type"] == "ringbuf" and item["oracle"] == "mmap"
                        and item["key_size"] == item["value_size"] == 0 and "file" not in item,
                        "invalid ring surface metadata")
                # A drained ring retains nothing, so its bytes alone cannot say
                # whether it ever carried a record. The positions can, and they
                # are only evidence while they still account for those bytes.
                # The surface frames each record with its 8-byte ring header
                # (length plus zero flags) so mixed 368/608-byte EVENTS forms
                # split exactly; the kernel padding lives only in the stride.
                ring_records = []
                offset = 0
                while offset < len(raw):
                    require(len(raw) - offset >= 8, "ring surface ends mid-header")
                    length, flags = struct.unpack_from("<II", raw, offset)
                    require(flags == 0, "ring surface carries a busy/discarded record")
                    require(length in RING_RECORD_LENGTHS[name],
                            f"ring surface record size {red(length)}")
                    require(len(raw) - offset - 8 >= length, "ring surface ends mid-record")
                    ring_records.append(bytes(raw[offset + 8:offset + 8 + length]))
                    offset += 8 + length
                positions = surface["positions"]
                require(isinstance(positions, list) and len(positions) == 2
                        and all(uint(position) for position in positions),
                        "malformed ring positions")
                require(ring_position_fault(name, positions, ring_records) is None,
                        "ring positions contradict the retained ring bytes")
            if task_storage:
                maps.append(metadata)
                if sampled:
                    count = surface["record_count"]
                    require(uint(count) and count <= api["TASK_STORAGE_MAX_RECORDS"] - record_count,
                            "invalid sampled control count bound")
                    require(len(raw) == count * api["PROC_EPOCH_RECORD"].size,
                            "sampled control byte count mismatch")
                    record_count += count
                    epoch_raw = raw
                    continue
                identities = surface["records"]
                require(isinstance(identities, list)
                        and len(identities) <= api["TASK_STORAGE_MAX_RECORDS"] - record_count,
                        "invalid record population bound")
                record_count += len(identities)
                size = item["value_size"]
                require(uint(size, 32, positive=True) and len(raw) == len(identities) * size,
                        "record population byte count mismatch")
                for index, identity in enumerate(identities):
                    require(isinstance(identity, dict) and set(identity) == {"pid", "tid", "generation"},
                            "malformed record identity")
                    records.append({**identity, "map_id": item["id"],
                                    "value": raw[index * size:(index + 1) * size]})
            elif metadata["oracle"] == "refused-lookup":
                # Validate the refusal, never merely hash it: a surface with a
                # value in it cannot have come from a map with no lookup.
                api["normalize_refused_lookup"](read_json_bytes(raw), metadata)
            elif name in ("COOKIE_CTL", "OWNER_CTL", "ROOT_CTL"):
                cells = read_json_bytes(raw)
                require(isinstance(cells, list) and len(cells) == 1
                        and isinstance(cells[0], dict) and set(cells[0]) == {"key", "value"},
                        "malformed control cell")
                require(byte_array(cells[0]["key"], 4) == bytes(4), "invalid control key")
                controls[name] = {**metadata, "value": byte_array(cells[0]["value"], item["value_size"])}
            elif name == "INSTANCE_GEN":
                instance_gen = {**metadata, "cells": read_json_bytes(raw)}
        api["reconcile_task_storage"](
            maps, records, expected=receipt["expected"], before=receipt["before"],
            after=receipt["after"], controls=controls, instance_gen=instance_gen, lane=receipt["lane"],
            small_state=receipt["small_state"])
        require(epoch_raw is not None, "missing sampled continuity control")
        attach_generation = api["instance_attach_generation"](instance_gen)
        size = api["PROC_EPOCH_RECORD"].size
        # Leader/duplicate checks belong to acquisition. Discarded iterator IDs
        # cannot support those checks or establish row origins during replay:
        # replay validates retained values, never a frozen global population.
        require(all(api["proc_epoch_value_valid"](epoch_raw[offset:offset + size], attach_generation)
                    for offset in range(0, len(epoch_raw), size)),
                "invalid sampled continuity control value")
    except RuntimeError as error:
        raise AssertionError(str(error)) from None
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        # Native/JSON exceptions may quote input or raw values. Never forward them.
        raise AssertionError("stopped snapshot: malformed or unavailable evidence") from None


def owned_map_surfaces(label, manifest, expected, prefix):
    """Every owned map paired with the file the privacy scan reads it from.

    Dispatch is by map *type*, never by name: a ringbuf has no key/value
    iteration, so `bpftool map dump` cannot read it at all and it is read
    through the mmap oracle instead, landing as its raw records; a cgroup_array
    has no userspace lookup at all, so it lands as the kernel's own per-key
    refusal; every other map is read as its `bpftool` dump. A map with no
    surface on disk is a failure, never a skip — an unscanned owned map is
    exactly the privacy hole this gate exists to close.
    """
    if any("snapshot" in item for item in manifest):
        assert_stopped_snapshot(manifest, prefix)
    names = {item["name"] for item in manifest}
    assert names == expected, f"{label}: map inventory {red(names)} != {expected}"
    ids = [item['id'] for item in manifest]
    assert all(isinstance(map_id, int) and map_id > 0 for map_id in ids), red(ids)
    assert len(ids) == len(set(ids)), f"{label}: duplicate observer-owned map ids {red(ids)}"
    surfaces = []
    for item in manifest:
        if item["type"] == "ringbuf":
            assert item["oracle"] == "mmap" and "file" not in item, red(item)
            assert item["key_size"] == item["value_size"] == 0, red(item)
            path = ring_raw_path(prefix, item["name"])
        elif item["type"] == "task_storage":
            assert item["oracle"] == "task-storage", red(item)
            path = Path(item.get("file", ""))
        elif item["type"] == "cgroup_array":
            assert item["oracle"] == "refused-lookup", red(item)
            path = Path(item.get("file", ""))
        else:
            assert item["oracle"] == "dump", red(item)
            path = Path(item.get("file", ""))
        assert path.is_file(), f"{label}: {red(item['name'])} has no scanned surface {path}"
        surfaces.append(path)
    return surfaces


def assert_exact_owned_map_inventory(work, lane, expected):
    return owned_map_surfaces(
        lane,
        read_json(f"{work}/mapdump_manifest_{lane}.json"),
        expected,
        f"{work}/{lane}",
    )


def alias_hits(content, reconstructed=b""):
    lower = content.lower()
    return {name for name, value in ALIASES.items()
            if str(value).encode() in lower or f"0x{value:x}".encode() in lower
            or struct.pack("<Q", value) in content
            or struct.pack("<Q", value) in reconstructed}


def sentinel_hits(content, reconstructed=b""):
    lower = content.lower()
    return {name for name, value in SENTINELS.items()
            if value in content or value.hex().encode() in lower or value in reconstructed}


def reconstruct(content):
    return bytes(int(value, 16) for value in HEX_TOKEN.findall(content))


def positive_control_content(value=None):
    value = SENTINELS["PIN"] if value is None else value
    return b'{"value":[' + b",".join(
        f'"0x{byte:02x}"'.encode() for byte in value) + b"]}\n"


def assert_final_artifact_privacy(artifacts):
    artifacts = list(dict.fromkeys(map(Path, artifacts)))
    for path in artifacts:
        content = path.read_bytes()
        if path.suffix == ".output":
            rendered = content.decode("utf-8", "surrogateescape")
            if rendered.lstrip().startswith("{"):
                assert_json_identity_structure(str(path), json.loads(rendered))
            else:
                assert_no_loader_pause_identity(
                    str(path), trace_scannable(str(path), rendered)
                )
        elif path.suffix == ".json":
            # Custody receipts carry IDs; narrow scalars also occur as single
            # map bytes. Scan distinctive fixture identities in the raw text
            # while retaining the existing decoded-value policy for all IDs.
            distinctive = [value for value in LOADER_PAUSE_IDENTITIES.values()
                           if isinstance(value, str) or abs(value) >= DISTINCTIVE_FLOOR]
            assert_no_loader_pause_identity(str(path), content, distinctive)
            assert_no_loader_pause_identity(str(path), reconstruct(content))
        elif path.name.endswith(".workload.log"):
            assert_no_loader_pause_identity(str(path), content, WORKLOAD_IDENTITIES)
        else:
            assert_no_loader_pause_identity(str(path), content)

    leaks = {}
    for path in artifacts:
        content = path.read_bytes()
        decoded = reconstruct(content) if path.suffix == ".json" else b""
        if path.suffix == ".output" and not content.lstrip().startswith(b"{"):
            decoded = trace_scannable(str(path), content.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape")
        found = sentinel_hits(content, decoded)
        if found:
            leaks[str(path)] = sorted(found)
    assert not leaks, f"ordinary pointer canaries leaked: {leaks}"


# Safe profile/trace lanes whose own capture document legitimately
# carries the narrow unknown ids on 32-bit targets (approved shape
# only: id fields in profile JSON rows, approved profile-table rows
# in observer logs, mechanism tokens in trace text, the same trace
# lines duplicated verbatim in observer logs, and the mechanism field
# in retained EVENTS bytes). Every other lane and every other
# artifact — map dumps, receipts, manifests, metrics, START and
# object/journal lanes — gets no allowance.
SAFE_PROFILE_TRACE_LANES = frozenset({
    "default-safe-profile", "feature-safe-profile",
    "default-safe-trace", "feature-safe-trace",
})
SAFE_TRACE_LANES = frozenset({
    "default-safe-trace", "feature-safe-trace",
})
SAFE_PROFILE_LANES = frozenset({
    "default-safe-profile", "feature-safe-profile",
})


def strip_approved_unregistered_rows(content):
    """Remove only the approved id fields from approved rows.

    Only `mechanism` and `mechanism_hex` are removed, and only from
    rows whose mechanism is UNKNOWN or MAXIMUM, whose registered flag
    is False, and whose hex spelling exactly matches the id. Every
    other field (calls, errors, ops, params, note, any future key)
    stays for the unchanged alias scan, in the top-level mechanisms[]
    breakdown and in each cgroups[] entry's own breakdown. A duplicated
    JSON key refuses the strip: the raw content is scanned instead.
    """
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result

    try:
        doc = json.loads(content, object_pairs_hook=unique_object)
    except ValueError:
        return content
    approved = {UNKNOWN, MAXIMUM}

    def strip_row(row):
        if (isinstance(row, dict) and row.get("mechanism") in approved
                and isinstance(row["mechanism"], int)
                and row.get("registered") is False
                and row.get("mechanism_hex") == f"0x{row['mechanism']:x}"):
            return {key: value for key, value in row.items()
                    if key not in ("mechanism", "mechanism_hex")}
        return row

    def strip_rows(rows):
        return [strip_row(row) for row in rows]

    mechanisms = doc.get("mechanisms")
    if not isinstance(mechanisms, list):
        return content
    stripped = dict(doc)
    stripped["mechanisms"] = strip_rows(mechanisms)
    cgroups = stripped.get("cgroups")
    if isinstance(cgroups, list):
        stripped["cgroups"] = [
            {**entry, "mechanisms": strip_rows(entry["mechanisms"])}
            if isinstance(entry, dict) and isinstance(entry.get("mechanisms"), list)
            else entry
            for entry in cgroups
        ]
    return json.dumps(stripped).encode()


def strip_approved_mechanism_tokens(content):
    """Drop exact ` C_<name> 0x<approved> -> ` tokens from trace text."""
    stripped = content
    for value in (UNKNOWN, MAXIMUM):
        token = f"0x{value:x}".encode()
        stripped = re.sub(rb" C_[A-Za-z]+ " + re.escape(token) + " -> ".encode(),
                          b" ", stripped)
    return stripped


def strip_approved_profile_text_rows(content):
    """Drop only the approved id token from approved profile-table rows.

    Removes the `0x<approved>` token, and only that token, from lines
    that are exactly a profile MECHANISM table row (hex id plus calls
    and errors counts, nothing else). The counts stay for the
    unchanged alias scan, as with the JSON row strip. Any other
    spelling (decimal, a non-approved id, an extra field, packed
    bytes) survives it.
    """
    approved = {f"0x{value:x}".encode() for value in (UNKNOWN, MAXIMUM)}
    stripped = []
    for line in content.splitlines(keepends=True):
        bare = line.rstrip(b"\r\n")
        ending = line[len(bare):]
        fields = bare.split()
        if (len(fields) == 3 and fields[0] in approved
                and fields[1].isdigit() and fields[2].isdigit()):
            bare = bare.replace(fields[0], b" ", 1)
        stripped.append(bare + ending)
    return b"".join(stripped)


def strip_approved_events_raw(content):
    """Zero the approved mechanism field in framed EVENTS bytes.

    Re-frames the raw surface (8-byte headers plus 368/608-byte
    records) and zeroes bytes [48,56) of each record whose u64 at
    offset 48 is UNKNOWN. A framing failure scans the raw content.
    """
    try:
        raw = bytes(content)
        out = bytearray()
        offset = 0
        while offset < len(raw):
            if len(raw) - offset < 8:
                return content
            length, flags = struct.unpack_from("<II", raw, offset)
            if flags != 0 or length not in RING_RECORD_LENGTHS["EVENTS"]:
                return content
            if len(raw) - offset - 8 < length:
                return content
            record = bytearray(raw[offset + 8:offset + 8 + length])
            if len(record) >= 56 and struct.unpack_from("<Q", record, 48)[0] == UNKNOWN:
                record[48:56] = b"\x00" * 8
            out += raw[offset:offset + 8]
            out += record
            offset += 8 + length
        return bytes(out)
    except (ValueError, struct.error, IndexError):
        return content


def assert_safe_lane_alias_privacy(lane, paths):
    for path in map(Path, paths):
        content = path.read_bytes()
        if (TARGET_BITS == 32 and lane in SAFE_PROFILE_TRACE_LANES
                and path.name == f"{lane}.output"):
            if lane.endswith("-profile"):
                content = strip_approved_unregistered_rows(content)
            elif lane.endswith("-trace"):
                content = strip_approved_mechanism_tokens(content)
        elif (TARGET_BITS == 32 and lane in SAFE_TRACE_LANES
                and path.name == f"{lane}.observer.log"):
            # The stopped-phase harness merges the observer's stdout
            # and stderr into this log, so it duplicates approved trace
            # lines byte-for-byte. Strip only lines that also appear
            # verbatim in the lane output; log-only lines are scanned
            # whole, and a missing output strips nothing.
            output_lines = set()
            for candidate in map(Path, paths):
                if candidate.name == f"{lane}.output":
                    try:
                        output_lines = set(candidate.read_bytes().splitlines())
                    except OSError:
                        output_lines = set()
                    break
            else:
                try:
                    output_lines = set(
                        (path.parent / f"{lane}.output").read_bytes().splitlines())
                except OSError:
                    output_lines = set()
            kept = []
            for line in content.splitlines(keepends=True):
                bare = line.rstrip(b"\r\n")
                ending = line[len(bare):]
                if bare in output_lines:
                    bare = strip_approved_mechanism_tokens(bare)
                kept.append(bare + ending)
            content = b"".join(kept)
        elif (TARGET_BITS == 32 and lane in SAFE_PROFILE_LANES
                and path.name == f"{lane}.observer.log"):
            # The stopped-phase harness merges the observer's stdout
            # into this log, so it duplicates the profile MECHANISM
            # table: bare approved hex ids with call/error counts (the
            # profile table is a documented publication surface). The
            # JSON output has no verbatim text lines, so instead of
            # the trace-log verbatim rule, only exact approved-shape
            # rows are stripped, keeping their counts for the scan.
            content = strip_approved_profile_text_rows(content)
        elif (TARGET_BITS == 32 and lane in SAFE_PROFILE_TRACE_LANES
                and path.name == f"{lane}.EVENTS.raw"):
            # The retained records legitimately carry UNKNOWN at the
            # mechanism offset; re-frame here and zero only that field,
            # so every other spelling still fails without relying on
            # the stop-time oracle having run in this process.
            content = strip_approved_events_raw(content)
        reconstructed = reconstruct(content) if path.suffix == ".json" else b""
        found = alias_hits(content, reconstructed)
        assert not found, f"{lane}: scalar aliases {found} in {path}"


def final_lane_artifacts(work, lane, surfaces, *, combined_log=False):
    work = Path(work)
    paths = [work / f"{lane}.output", work / f"{lane}.observer.log"]
    if not combined_log:
        paths.append(work / f"{lane}.workload.log")
    paths.extend(map(Path, surfaces))
    manifest_path = work / f"mapdump_manifest_{lane}.json"
    paths.append(manifest_path)
    manifest = read_json(manifest_path)
    assert isinstance(manifest, list) and manifest, f"{lane}: empty lane map manifest"
    claim = manifest[0].get("snapshot") if isinstance(manifest[0], dict) else None
    # Required in EVERY lane, on the owned lanes' own fail-closed terms. A
    # manifest claiming no snapshot would otherwise lose both the semantic
    # replay -- `owned_map_surfaces` runs it only for a claiming manifest --
    # and the receipt scan below, while the lane still reported OK: a privacy
    # scan passing over bytes nobody read, which is the exact failure G3 exists
    # to prevent and worse here than a crash. Every producer of a lane manifest
    # stamps the claim (`capture-stopped-canary.py` `manifest()`), so this is a
    # no-op on a real run and a loud failure if that ever stops being true.
    assert isinstance(claim, dict), f"{lane}: missing stopped snapshot claim"
    # A stopped receipt is a scanned privacy surface in EVERY lane, not just the
    # two owned rows. Replaying a receipt semantically and scanning the lane's
    # surface set says nothing about the receipt's own bytes, so a sentinel
    # landing in one of the 10 external receipts used to escape the final scan
    # outright. The path is taken from the manifest claim: the receipt is
    # reached by being NAMED, never by walking the lane directory, which is what
    # keeps this scanner tree-walk-free and the nested seed out-dir outside the
    # scan surface (see verify-canaries.sh).
    receipt = Path(claim.get("receipt", ""))
    assert receipt.is_absolute(), f"{lane}: invalid stopped receipt path"
    paths.append(receipt)
    return paths


def assert_object_pilot(work, target_bits):
    """Scan the two selected object cells after their live semantic oracle."""
    object_lane = "object-ia32" if target_bits == 32 else "object-lp64"
    paths_by_lane = {}
    for lane in (object_lane, object_lane + "-blocked"):
        surfaces = assert_exact_owned_map_inventory(work, lane, SAFE_MAPS)
        paths_by_lane[lane] = final_lane_artifacts(work, lane, surfaces)
    assert_final_artifact_privacy(path for paths in paths_by_lane.values() for path in paths)
    for lane, paths in paths_by_lane.items():
        assert_safe_lane_alias_privacy(lane, paths)
    print("object canary pilot OK: 2 cells; no ordinary or safe-policy alias leak")


def extract_object_attributes(argv):
    """Strip optional `--object-attributes` flags, selecting their mode.

    Accepts `--object-attributes=MODE` and `--object-attributes MODE` in
    any position; every occurrence is validated, so an earlier unknown
    mode cannot be silently overwritten by a later one. Absent flag
    keeps `present`, today's FULL behavior.
    """
    kept, mode = [], "present"
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--object-attributes":
            index += 1
            if index >= len(argv):
                raise ValueError("--object-attributes requires a mode")
            mode = argv[index]
            set_object_attributes(mode)
        elif token.startswith("--object-attributes="):
            mode = token.removeprefix("--object-attributes=")
            set_object_attributes(mode)
        else:
            kept.append(token)
        index += 1
    set_object_attributes(mode)
    return kept


def main(argv=None):
    install_allowlisted_streams()
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv:
        print("usage: check-canary-evidence.py [--object-attributes=MODE] MODE ... BITS",
              file=sys.stderr)
        return 2
    try:
        argv = extract_object_attributes(argv)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    if not argv:
        print("usage: check-canary-evidence.py [--object-attributes=MODE] MODE ... BITS",
              file=sys.stderr)
        return 2
    if argv == ["--self-test"]:
        argv.append("64")
    try:
        target_bits = int(argv[-1])
        initialize(target_bits)
    except (ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        return 2
    work = argv[0]
    if work == "--object-pilot":
        if len(argv) != 3:
            print("usage: check-canary-evidence.py --object-pilot WORK BITS", file=sys.stderr)
            return 2
        assert_object_pilot(argv[1], target_bits)
        return 0
    if work == "--raw-events":
        assert_raw_records(argv[1], argv[2], int(argv[3]), argv[4])
        return 0
    if work == "--hostile-starts":
        assert_hostile_starts(argv[1], argv[2], int(argv[3]))
        return 0
    if work == "--fault-starts":
        assert_fault_starts(argv[1], int(argv[2]))
        return 0
    if work == "--object-starts":
        assert_object_starts(argv[1], argv[2], argv[3], argv[4], int(argv[5]),
                             int(argv[6]), target_bits)
        return 0


    if work == "--self-test":
        if object_attributes_absent():
            print("--self-test asserts FULL bytes; it runs in present mode only",
                  file=sys.stderr)
            return 2
        try:
            set_object_attributes("bogus")
        except ValueError:
            pass
        else:
            raise AssertionError("unknown object-attributes mode was accepted")
        print("object-attributes mode gate: OK")

        def reject(label, action):
            try:
                action()
            except AssertionError:
                return
            raise AssertionError(f"{label} mutation was accepted")

        macro_names = {
            "mechanism": "ALIAS_MECHANISM_ID",
            "pss_hash": "ALIAS_PSS_HASH",
            "pss_mgf": "ALIAS_PSS_MGF",
            "pss_salt": "ALIAS_PSS_SALT",
            "gcm220_iv": "ALIAS_GCM_V220_IV_LEN",
            "gcm220_aad": "ALIAS_GCM_V220_AAD_LEN",
            "gcm220_tag": "ALIAS_GCM_V220_TAG_BITS",
            "gcm240_iv": "ALIAS_GCM_V240_IV_LEN",
            "gcm240_aad": "ALIAS_GCM_V240_AAD_LEN",
            "gcm240_tag": "ALIAS_GCM_V240_TAG_BITS",
            "template_type": "ALIAS_TEMPLATE_TYPE",
        }

        def assert_target_oracle(bits, aliases, maximum):
            definitions = dict(re.findall(
                r"^#define\s+(\S+)\s+(\S+)$",
                subprocess.check_output(
                    ["gcc", f"-m{bits}", "-dM", "-E",
                     str(SCRIPT_DIR / "fixtures/canary_workload.c")],
                    text=True,
                ),
                re.MULTILINE,
            ))
            actual = {
                name: int(definitions[macro].removesuffix("UL"), 0)
                for name, macro in macro_names.items()
            }
            actual_maximum = (1 << (8 * int(definitions["__SIZEOF_LONG__"]))) - 1
            assert aliases == actual and maximum == actual_maximum, (
                bits, aliases, maximum, actual, actual_maximum
            )

        for bits in (32, 64):
            assert_target_oracle(bits, *target_oracle(bits))
        reject(
            "target-width scalar oracle mismatch",
            lambda: assert_target_oracle(32, *target_oracle(64)),
        )
        print("target-width scalar oracles: OK")

        full_fixture = {
            "attached_probes": 136, "table_entries": 68,
            "surfaces": [{"walk": "full", "acquisition": "ok"}],
            "shape_decode_failures": 0,
            "task_uprobe_link_losses": 0,
        }
        selection_fixture = {
            "interface_selection": {
                "providers": [], "standard_exports": [],
                "inventory_surfaces": [], "tuples": [],
                "selection_truncated": False,
            },
            "attach_mechanisms": ["per-offset"],
            "pid_descendant_gaps": 0, "multi_rebuild_gaps": 0,
        }
        exact_role_counts({"observer_calls": 0, "inspect_calls": 0, "helper_calls": 10})
        reject("reversed observer/helper roles", lambda: exact_role_counts({
            "observer_calls": 10, "inspect_calls": 0, "helper_calls": 0,
        }))

        def terminal(privacy, semantic, unregistered=0):
            return {
                **full_fixture,
                "privacy_mode": privacy, "completeness": "PARTIAL",
                "capture_aborted": None,
                "final_drain": False, "counters_available": True,
                "semantic_capture_failures": semantic,
                "unregistered_mechanisms": unregistered, "async_target_failures": 2,
                **selection_fixture,
            }

        def count_line():
            return "COUNT_EVIDENCE " + json.dumps({
                "stats_entered": 7, "stats_returned": 5, "raw_calls": 3,
            }) + "\n"

        # The safe profile/trace/raw sections pin both widths
        # explicitly (64-bit rule first, then the 32-bit approved
        # shape); the remainder of the self-test runs at entry width.
        entry_bits = TARGET_BITS
        initialize(64)
        safe = {
            "schema": "p11scope/observed-profile/v3",
            "capture": {"mode": "profile", "privacy_mode": "allowlisted"},
            "evidence": {**full_fixture, **selection_fixture,
                         "completeness": "PARTIAL", "unregistered_mechanisms": 2,
                         "semantic_capture_failures": 3, "async_target_failures": 2},
            "mechanisms": [{"mechanism": REGISTERED, "params": None,
                            "params_omitted": "policy", "registered": True}],
            "templates": {"operations": []},
        }
        assert_safe_profile(safe)
        unmarked = json.loads(json.dumps(safe))
        del unmarked["mechanisms"][0]["params_omitted"]
        reject("safe profile params null without its policy marker",
               lambda: assert_safe_profile(unmarked))
        v3 = json.loads(json.dumps(safe))
        v3["evidence"].update(
            interface_selection={
                "providers": [], "standard_exports": [],
                "inventory_surfaces": [], "tuples": [],
                "selection_truncated": False,
            },
            attach_mechanisms=[], pid_descendant_gaps=0, multi_rebuild_gaps=0,
        )
        assert_safe_profile(v3)
        # SG-T7B: COMPLETE needs the proven latch and a clean verdict.
        proven = json.loads(json.dumps(v3))
        proven["evidence"].update(
            completeness="COMPLETE", drain_proven=True, verdict_detail="clean_proven",
        )
        assert_safe_profile(proven)
        for unproven in ({"drain_proven": False}, {"verdict_detail": "clean_but_unproven"}):
            forged = json.loads(json.dumps(proven))
            forged["evidence"].update(unproven)
            reject(f"COMPLETE without a proven drain {unproven}",
                   lambda forged=forged: assert_safe_profile(forged))
        reject("v3 missing interface selection", lambda: assert_safe_profile({
            **v3, "evidence": {
                key: value for key, value in v3["evidence"].items()
                if key != "interface_selection"
            },
        }))
        extra_v3 = json.loads(json.dumps(v3))
        extra_v3["evidence"]["interface_selection"]["secret"] = "canary"
        reject("v3 extra selection field", lambda: assert_safe_profile(extra_v3))
        secret_v3 = json.loads(json.dumps(v3))
        secret_v3["evidence"]["attach_mechanisms"] = ["secret-canary"]
        reject("v3 secret canary", lambda: assert_safe_profile(secret_v3))
        stale_v2 = json.loads(json.dumps(v3))
        stale_v2["schema"] = "p11scope/observed-profile/v2"
        reject("stale live profile v2", lambda: assert_safe_profile(stale_v2))
        extra_evidence = json.loads(json.dumps(v3))
        extra_evidence["evidence"]["secret_selection_payload"] = "CANARY"
        reject("v3 extra evidence field", lambda: assert_safe_profile(extra_evidence))
        reject("safe profile unknown-id", lambda: assert_safe_profile({
            **safe, "mechanisms": safe["mechanisms"] + [
                {"mechanism": UNKNOWN, "params": None, "params_omitted": "policy"}]
        }))
        bad_safe = json.loads(json.dumps(safe))
        bad_safe["evidence"]["semantic_capture_failures"] = 4
        reject("safe profile failure total", lambda: assert_safe_profile(bad_safe))
        # 64-bit targets publish no unregistered row at all.
        extra_unreg = json.loads(json.dumps(safe))
        extra_unreg["mechanisms"].append(
            {"mechanism": ALIASES["pss_hash"], "params": None,
             "params_omitted": "policy", "registered": False, "calls": 1})
        reject("safe profile 64-bit extra unregistered row",
               lambda: assert_safe_profile(extra_unreg))
        cgroup_unreg64 = json.loads(json.dumps(safe))
        cgroup_unreg64["cgroups"] = [{
            "cgroup_id": 13377, "label": None, "calls": 1, "errors": 0,
            "mechanisms": [
                {"mechanism": UNKNOWN, "mechanism_hex": f"0x{UNKNOWN:x}",
                 "name": None, "registered": False,
                 "attribution_basis": "manifest", "calls": 1, "errors": 0},
            ],
        }]
        reject("safe profile 64-bit cgroup unregistered row",
               lambda: assert_safe_profile(cgroup_unreg64))
        cgroup_extra64 = json.loads(json.dumps(safe))
        cgroup_extra64["cgroups"] = [{
            "cgroup_id": 13377, "label": None, "calls": 1, "errors": 0,
            "mechanisms": [
                {"mechanism": REGISTERED, "mechanism_hex": f"0x{REGISTERED:x}",
                 "name": "CKM_SHA256", "registered": True,
                 "attribution_basis": "manifest", "calls": 1, "errors": 0,
                 "note": "x"},
            ],
        }]
        reject("safe profile 64-bit cgroup extra key",
               lambda: assert_safe_profile(cgroup_extra64))

        # 32-bit targets publish the narrow unknown ids as approved
        # registered:false rows; 64-bit targets keep them absent (the
        # self-test otherwise runs on 64-bit globals).
        initialize(32)
        safe32 = {
            "schema": "p11scope/observed-profile/v3",
            "capture": {"mode": "profile", "privacy_mode": "allowlisted"},
            "evidence": {**full_fixture, **selection_fixture,
                         "completeness": "PARTIAL", "unregistered_mechanisms": 2,
                         "semantic_capture_failures": 3, "async_target_failures": 2},
            "mechanisms": [
                {"mechanism": REGISTERED, "params": None,
                 "params_omitted": "policy", "registered": True, "calls": 1},
                {"mechanism": UNKNOWN, "mechanism_hex": f"0x{UNKNOWN:x}",
                 "params": None, "params_omitted": "policy",
                 "registered": False, "calls": 1},
                {"mechanism": MAXIMUM, "mechanism_hex": f"0x{MAXIMUM:x}",
                 "params": None, "params_omitted": "policy",
                 "registered": False, "calls": 1},
            ],
            "templates": {"operations": []},
        }
        assert_safe_profile(safe32)
        param_leak = json.loads(json.dumps(safe32))
        param_leak["mechanisms"][1]["params"] = [{
            "shape": "rsa_pkcs_pss", "hash_alg": ALIASES["pss_hash"],
            "hash_alg_hex": f"0x{ALIASES['pss_hash']:x}",
            "mgf": ALIASES["pss_mgf"], "salt_len": ALIASES["pss_salt"],
            "count": 1,
        }]
        reject("safe profile parameter value inside a registered:false row",
               lambda: assert_safe_profile(param_leak))
        # The 32-bit unregistered set is exactly {UNKNOWN, MAXIMUM}.
        extra32 = json.loads(json.dumps(safe32))
        extra32["mechanisms"].append(
            {"mechanism": ALIASES["pss_hash"], "params": None,
             "params_omitted": "policy", "registered": False, "calls": 1})
        reject("safe profile 32-bit extra unregistered row",
               lambda: assert_safe_profile(extra32))
        wrong_hex = json.loads(json.dumps(safe32))
        wrong_hex["mechanisms"][1]["mechanism_hex"] = "0x0"
        reject("safe profile 32-bit unregistered hex mismatch",
               lambda: assert_safe_profile(wrong_hex))
        cgood = json.loads(json.dumps(safe32))
        cgood["cgroups"] = [{
            "cgroup_id": 13377, "label": None, "calls": 3, "errors": 0,
            "mechanisms": [
                {"mechanism": UNKNOWN, "mechanism_hex": f"0x{UNKNOWN:x}",
                 "name": None, "registered": False,
                 "attribution_basis": "manifest", "calls": 1, "errors": 0},
                {"mechanism": REGISTERED, "mechanism_hex": f"0x{REGISTERED:x}",
                 "name": "CKM_SHA256", "registered": True,
                 "attribution_basis": "manifest", "calls": 1, "errors": 0},
            ],
        }]
        assert_safe_profile(cgood)
        cextra = json.loads(json.dumps(cgood))
        cextra["cgroups"][0]["mechanisms"][0]["note"] = "x"
        reject("safe profile 32-bit cgroup extra key",
               lambda: assert_safe_profile(cextra))
        cwrong = json.loads(json.dumps(cgood))
        cwrong["cgroups"][0]["mechanisms"][0]["mechanism"] = ALIASES["pss_hash"]
        reject("safe profile 32-bit cgroup unregistered id",
               lambda: assert_safe_profile(cwrong))
        cbasis = json.loads(json.dumps(cgood))
        cbasis["cgroups"][0]["mechanisms"][1]["attribution_basis"] = "standard_layout"
        reject("safe profile 32-bit cgroup non-manifest basis",
               lambda: assert_safe_profile(cbasis))
        cnoname = json.loads(json.dumps(cgood))
        del cnoname["cgroups"][0]["mechanisms"][1]["name"]
        reject("safe profile 32-bit cgroup missing name",
               lambda: assert_safe_profile(cnoname))
        cwrongname = json.loads(json.dumps(cgood))
        cwrongname["cgroups"][0]["mechanisms"][1]["name"] = "CKM_SHA512"
        reject("safe profile 32-bit cgroup wrong registered name",
               lambda: assert_safe_profile(cwrongname))
        cnamednarrow = json.loads(json.dumps(cgood))
        cnamednarrow["cgroups"][0]["mechanisms"][0]["name"] = "CKM_SHA256"
        reject("safe profile 32-bit cgroup named narrow row",
               lambda: assert_safe_profile(cnamednarrow))
        initialize(64)

        initialize(64)
        safe_trace = "CAPTURE privacy=allowlisted\nC_DigestInit 0x250\n" + count_line() + \
            "EVIDENCE " + json.dumps(
            terminal("allowlisted", 3, 2)
        )
        assert_safe_trace(safe_trace)
        reject("safe trace alias", lambda: assert_safe_trace(
            safe_trace.replace("C_DigestInit 0x250", f"C_DigestInit 0x250 0x{UNKNOWN:x}")
        ))
        reject("safe trace needs rendered call", lambda: assert_safe_trace(
            "CAPTURE privacy=allowlisted\n" + count_line() +
            "EVIDENCE " + json.dumps(terminal("allowlisted", 3, 2))
        ))
        reject("safe trace missing count evidence", lambda: assert_safe_trace(
            safe_trace.replace(count_line(), "")
        ))
        reject("safe trace count evidence ordering", lambda: assert_safe_trace(
            safe_trace.replace(count_line(), "").replace(
                "C_DigestInit 0x250\n", count_line() + "C_DigestInit 0x250\n"
            )
        ))
        reject("safe trace count evidence shape", lambda: assert_safe_trace(
            safe_trace.replace('"raw_calls": 3', '"raw_calls_extra": 3')
        ))

        # 32-bit targets render the narrow unknown ids only as mechanism
        # tokens (` C_<name> 0x... -> `); parameter values stay absent.
        initialize(32)
        trace32 = ("CAPTURE privacy=allowlisted\nC_DigestInit 0x250\n"
                   f"op C_EncryptInit 0x{UNKNOWN:x} -> CKR_OK 1ns\n"
                   f"op C_DecryptInit 0x{MAXIMUM:x} -> CKR_OK 1ns\n"
                   + count_line() + "EVIDENCE " + json.dumps(
                       terminal("allowlisted", 3, 2)))
        assert_safe_trace(trace32)
        reject("safe trace 32-bit parameter value", lambda: assert_safe_trace(
            trace32.replace("C_DigestInit 0x250",
                            f"C_DigestInit 0x250 0x{ALIASES['pss_hash']:x}")
        ))
        reject("safe trace 32-bit misplaced mechanism value",
               lambda: assert_safe_trace(trace32.replace(
                   f"0x{UNKNOWN:x} -> CKR_OK",
                   f"0x{UNKNOWN:x} -> CKR_OK 0x{UNKNOWN:x}")))
        reject("safe trace 32-bit digit in function name",
               lambda: assert_safe_trace(trace32.replace(
                   "C_EncryptInit", "C_Encrypt123")))

        # The lane-scan strip removes only the approved positions: a
        # parameter alias smuggled into a row, a misplaced token, or
        # packed bytes all survive it for the unchanged alias scan.
        stripped = strip_approved_unregistered_rows(json.dumps(safe32).encode())
        assert alias_hits(stripped) == set(), red(stripped)
        smuggled = json.loads(json.dumps(safe32))
        smuggled["mechanisms"].append(
            {"mechanism": ALIASES["pss_hash"], "params": None,
             "params_omitted": "policy", "registered": False, "calls": 1})
        assert alias_hits(strip_approved_unregistered_rows(
            json.dumps(smuggled).encode())) == {"pss_hash"}
        cgrouped = json.loads(json.dumps(safe32))
        cgrouped["cgroups"] = [{
            "cgroup_id": 13377, "label": None, "calls": 3, "errors": 0,
            "mechanisms": [
                {"mechanism": UNKNOWN, "mechanism_hex": f"0x{UNKNOWN:x}",
                 "registered": False, "calls": 1, "errors": 0},
                {"mechanism": ALIASES["pss_hash"], "params": None,
                 "params_omitted": "policy", "registered": False, "calls": 1},
            ],
        }]
        assert alias_hits(strip_approved_unregistered_rows(
            json.dumps(cgrouped).encode())) == {"pss_hash"}
        # A leak inside an approved row survives the strip: only the id
        # fields are removed, never the whole row.
        for label, mutate in (
            ("top-level calls", lambda doc: doc["mechanisms"][1].update(
                calls=ALIASES["pss_hash"])),
            ("top-level extra key", lambda doc: doc["mechanisms"][1].update(
                note=f"0x{ALIASES['pss_hash']:x}")),
        ):
            leaky = json.loads(json.dumps(safe32))
            mutate(leaky)
            assert alias_hits(strip_approved_unregistered_rows(
                json.dumps(leaky).encode())) == {"pss_hash"}, label
        for label, mutate in (
            ("cgroup calls", lambda row: row.update(calls=ALIASES["pss_hash"])),
            ("cgroup extra key", lambda row: row.update(
                note=f"0x{ALIASES['pss_hash']:x}")),
        ):
            cleaky = json.loads(json.dumps(safe32))
            cleaky["cgroups"] = [{
                "cgroup_id": 13377, "label": None, "calls": 3, "errors": 0,
                "mechanisms": [
                    {"mechanism": UNKNOWN, "mechanism_hex": f"0x{UNKNOWN:x}",
                     "registered": False, "calls": 1, "errors": 0},
                ],
            }]
            mutate(cleaky["cgroups"][0]["mechanisms"][0])
            assert alias_hits(strip_approved_unregistered_rows(
                json.dumps(cleaky).encode())) == {"pss_hash"}, label
        # A wrong hex spelling is not the approved shape: the row stays
        # whole, so the mechanism decimal still fails the scan.
        bad_hex = json.loads(json.dumps(safe32))
        bad_hex["mechanisms"][1]["mechanism_hex"] = "0x0"
        assert alias_hits(strip_approved_unregistered_rows(
            json.dumps(bad_hex).encode())) == {"mechanism"}
        # A duplicated JSON key refuses the strip: the raw bytes are
        # scanned, so the approved decimal still fails.
        dup = ('{"mechanisms": [{"mechanism": %d, "mechanism": %d, '
               '"mechanism_hex": "0x%x", "registered": false, "calls": 1}]}'
               % (UNKNOWN, UNKNOWN, UNKNOWN)).encode()
        assert alias_hits(strip_approved_unregistered_rows(dup)) == {"mechanism"}
        token_line = f"op C_EncryptInit 0x{UNKNOWN:x} -> CKR_OK\n".encode()
        assert alias_hits(strip_approved_mechanism_tokens(token_line)) == set()
        misplaced = token_line + f"note 0x{UNKNOWN:x}\n".encode()
        assert alias_hits(strip_approved_mechanism_tokens(misplaced)) == {"mechanism"}
        packed = struct.pack("<Q", UNKNOWN)
        assert alias_hits(strip_approved_mechanism_tokens(packed)) == {"mechanism"}
        digit_name = f"op C_Encrypt123 0x{UNKNOWN:x} -> CKR_OK\n".encode()
        assert alias_hits(strip_approved_mechanism_tokens(digit_name)) == {"mechanism"}
        with tempfile.TemporaryDirectory() as tmp:
            lane_out = Path(tmp) / "default-safe-trace.output"
            lane_log = Path(tmp) / "default-safe-trace.observer.log"
            lane_out.write_bytes(token_line)
            lane_log.write_bytes(token_line + b"p11scope: capture ended\n")
            assert_safe_lane_alias_privacy("default-safe-trace", [lane_out, lane_log])
            lane_log.write_bytes(
                token_line + f"leak 0x{UNKNOWN:x}\n".encode())
            reject("observer log misplaced mechanism value",
                   lambda: assert_safe_lane_alias_privacy(
                       "default-safe-trace", [lane_out, lane_log]))
            log_only = f"diagnostic C_EncryptInit 0x{UNKNOWN:x} -> note\n".encode()
            lane_log.write_bytes(token_line + log_only)
            reject("observer log token on a log-only line",
                   lambda: assert_safe_lane_alias_privacy(
                       "default-safe-trace", [lane_out, lane_log]))
        # The profile-text strip drops only the approved token from
        # exact table rows: a decimal id, a non-approved id, an extra
        # field, a smuggled count or packed bytes all survive it.
        profile_row = f"0x{UNKNOWN:x}                          1      0\n".encode()
        assert alias_hits(strip_approved_profile_text_rows(profile_row)) == set()
        for label, leaked in (
            ("decimal id", f"{UNKNOWN}                          1      0\n".encode()),
            ("non-approved id",
             f"0x{ALIASES['pss_hash']:x}                          1      0\n".encode()),
            ("extra field", profile_row[:-1] + b" note\n"),
            ("smuggled count",
             f"0x{UNKNOWN:x}                          {UNKNOWN}      0\n".encode()),
            ("packed bytes", struct.pack("<Q", UNKNOWN)),
        ):
            assert alias_hits(strip_approved_profile_text_rows(leaked)) != set(), label
        with tempfile.TemporaryDirectory() as tmp:
            lane_out = Path(tmp) / "default-safe-profile.output"
            lane_log = Path(tmp) / "default-safe-profile.observer.log"
            lane_out.write_bytes(b"{}")
            lane_log.write_bytes(profile_row + b"p11scope: capture ended\n")
            assert_safe_lane_alias_privacy("default-safe-profile", [lane_out, lane_log])
            lane_log.write_bytes(profile_row + f"leak 0x{UNKNOWN:x}\n".encode())
            reject("profile observer log misplaced mechanism value",
                   lambda: assert_safe_lane_alias_privacy(
                       "default-safe-profile", [lane_out, lane_log]))
        # The EVENTS.raw final scan zeroes only the approved mechanism
        # field: a packed parameter alias, or UNKNOWN outside [48,56),
        # still fails.
        def framed(mechanism, extra=()):
            record = bytearray(EVENT_SIZE)
            struct.pack_into("<Q", record, 48, mechanism)
            for offset, value in extra:
                struct.pack_into("<Q", record, offset, value)
            return struct.pack("<II", EVENT_SIZE, 0) + bytes(record)

        with tempfile.TemporaryDirectory() as tmp:
            raw_path = Path(tmp) / "default-safe-profile.EVENTS.raw"
            raw_path.write_bytes(framed(UNKNOWN))
            assert_safe_lane_alias_privacy(
                "default-safe-profile", [raw_path])
            raw_path.write_bytes(framed(REGISTERED, [(72, ALIASES["pss_hash"])]))
            reject("events raw packed parameter alias",
                   lambda: assert_safe_lane_alias_privacy(
                       "default-safe-profile", [raw_path]))
            raw_path.write_bytes(framed(REGISTERED, [(56, UNKNOWN)]))
            reject("events raw mechanism outside its field",
                   lambda: assert_safe_lane_alias_privacy(
                       "default-safe-profile", [raw_path]))
        initialize(entry_bits)

        pss = [{
            "shape": "rsa_pkcs_pss", "hash_alg": ALIASES["pss_hash"],
            "hash_alg_hex": f"0x{ALIASES['pss_hash']:x}", "mgf": ALIASES["pss_mgf"],
            "salt_len": ALIASES["pss_salt"], "count": 1,
        }]
        gcm = [
            {"layout": "v2.20", "iv_len": ALIASES["gcm220_iv"],
             "aad_len": ALIASES["gcm220_aad"], "tag_bits": ALIASES["gcm220_tag"]},
            {"layout": "v2.40", "iv_len": ALIASES["gcm240_iv"],
             "aad_len": ALIASES["gcm240_aad"], "tag_bits": ALIASES["gcm240_tag"]},
        ]
        unsafe = {
            "schema": "p11scope/observed-profile/v3",
            "capture": {"mode": "profile", "privacy_mode": "unsafe-unvalidated-metadata"},
            "evidence": {**terminal("unsafe-unvalidated-metadata", 7),
                         "templates_truncated": False},
            "mechanisms": [
                {"mechanism": REGISTERED, "params": None, "registered": True},
                {"mechanism": UNKNOWN, "params": None, "registered": False},
                {"mechanism": MAXIMUM, "params": None, "registered": False},
                {"mechanism": 0xD, "params": pss, "registered": True},
                {"mechanism": 0x1087, "params": gcm, "registered": True},
            ],
            "templates": {"operations": [
                {"names": ["C_CreateObject"], "requested": True,
                 "attr_types": [{"attr_type": ALIASES["template_type"]}],
                 "policy_booleans": {"observed_true": sorted(POLICY_BOOLEANS),
                                     "observed_false": []}},
                {"names": ["C_CopyObject"], "requested": True,
                 "attr_types": [{"attr_type": 2}],
                 "policy_booleans": {"observed_true": [], "observed_false": []}},
                {"names": ["C_SetAttributeValue"], "requested": True,
                 "attr_types": [{"attr_type": 1}],
                 "policy_booleans": {"observed_true": [], "observed_false": []}},
            ]},
        }
        assert_unsafe_profile(unsafe)
        bad_unsafe = json.loads(json.dumps(unsafe))
        bad_unsafe["templates"]["operations"][0]["policy_booleans"]["observed_true"].pop()
        reject("unsafe profile policy boolean", lambda: assert_unsafe_profile(bad_unsafe))
        bad_unsafe = json.loads(json.dumps(unsafe))
        bad_unsafe["evidence"]["semantic_capture_failures"] = 6
        reject("unsafe profile failure total", lambda: assert_unsafe_profile(bad_unsafe))

        unsafe_values = [UNKNOWN, MAXIMUM, *[ALIASES[name] for name in (
            "pss_hash", "pss_mgf", "pss_salt", "gcm220_iv", "gcm220_aad",
            "gcm220_tag", "gcm240_iv", "gcm240_aad", "gcm240_tag")]]
        unsafe_trace = "CAPTURE privacy=unsafe-unvalidated-metadata\n" + \
            " ".join(f"0x{value:x}" for value in unsafe_values) + "\n" + count_line() + \
            "EVIDENCE " + \
            json.dumps(terminal("unsafe-unvalidated-metadata", 7))
        assert_unsafe_trace(unsafe_trace)
        missing = f"0x{ALIASES['pss_hash']:x}"
        reject("unsafe trace PSS alias", lambda: assert_unsafe_trace(
            unsafe_trace.replace(missing, "removed", 1)
        ))

        aborted = "CAPTURE privacy=allowlisted\nEVIDENCE " + json.dumps({
            "completeness": "PARTIAL", "privacy_mode": "allowlisted",
            "capture_aborted": "object_lease_break", "final_drain": False,
            "counters_available": False, "event_loss": None,
        })
        trace_abort_terminal(aborted, "allowlisted")
        reject("trace abort extra count", lambda:
               trace_abort_terminal(aborted + "\n" + count_line(), "allowlisted"))
        reject("trace abort duplicate count", lambda:
               trace_abort_terminal(count_line() + count_line() + aborted, "allowlisted"))
        reject("trace abort misplaced count", lambda:
               trace_abort_terminal(aborted.replace("EVIDENCE ", count_line() + "EVIDENCE "),
                                    "allowlisted"))
        for field, value in (("capture_aborted", None), ("final_drain", True),
                             ("counters_available", True), ("event_loss", 0)):
            mutated = json.loads(aborted.split("EVIDENCE ", 1)[1])
            mutated[field] = value
            reject(f"trace abort {field}", lambda mutated=mutated:
                   trace_abort_terminal("EVIDENCE " + json.dumps(mutated), "allowlisted"))
        mutated = json.loads(aborted.split("EVIDENCE ", 1)[1])
        mutated["unmatched_returns"] = 0
        reject("trace abort fabricated counter", lambda:
               trace_abort_terminal("EVIDENCE " + json.dumps(mutated), "allowlisted"))

        aggregate = {
            "schema": "p11scope/observed-profile/v3-metrics",
            "lane": "metrics",
            "capture": {"mode": "metrics", "privacy_mode": "aggregate-only"},
            "evidence": {
                **full_fixture,
                "completeness": "PARTIAL", "templates_truncated": False,
                "attach_failures": [], "skipped": [], "aliased": [],
                "in_flight_at_end": 0,
                "surfaces": [{"walk": "full", "acquisition": "ok"}],
                "vendor_interfaces": 0, "interface_list": "ok",
            },
            "functions": [{"calls": 28}],
            "layer_totals": {
                "logical": {"calls": 28, "errors": 0, "in_flight": 0},
                "forwarding": {"calls": 0, "errors": 0, "in_flight": 0},
            },
        }
        assert_aggregate_metrics(aggregate)
        owned_aggregate = json.loads(json.dumps(aggregate))
        owned_aggregate["functions"][0]["calls"] = 30
        owned_aggregate["layer_totals"]["logical"]["calls"] = 30
        assert_owned_aggregate_metrics(owned_aggregate)
        for calls in (28, 29, 31):
            bad_owned = json.loads(json.dumps(owned_aggregate))
            bad_owned["functions"][0]["calls"] = calls
            bad_owned["layer_totals"]["logical"]["calls"] = calls
            reject(f"owned metrics call count {calls}",
                   lambda bad_owned=bad_owned: assert_owned_aggregate_metrics(bad_owned))
        for label, mutate in (
            ("logical calls", lambda d: d["layer_totals"]["logical"].update(calls=29)),
            ("logical errors", lambda d: d["layer_totals"]["logical"].update(errors=1)),
            ("logical in_flight", lambda d: d["layer_totals"]["logical"].update(in_flight=1)),
            ("forwarding calls", lambda d: d["layer_totals"]["forwarding"].update(calls=1)),
            ("missing totals", lambda d: d.pop("layer_totals")),
        ):
            bad_totals = json.loads(json.dumps(owned_aggregate))
            mutate(bad_totals)
            reject(f"owned metrics {label}",
                   lambda bad_totals=bad_totals: assert_owned_aggregate_metrics(bad_totals))
        extra_metrics = json.loads(json.dumps(aggregate))
        extra_metrics["evidence"]["secret_selection_payload"] = "CANARY"
        reject("metrics extra evidence field", lambda: assert_aggregate_metrics(extra_metrics))

        # This preserves the artifact-side output/privacy contract. The
        # producer-shaped Rust test proves the State/Tracer path; this oracle keeps
        # its exact scan-only rendered shape and hostile-output refusal in canaries.
        hostile = [
            "CANARY_SCAN_ONLY_SESSION_PAYLOAD",
            "CANARY_SCAN_ONLY_MECHANISM_PAYLOAD",
            "CANARY_SCAN_ONLY_ARGUMENT_PAYLOAD",
        ]
        scan_module = {"dev": [8, 1], "ino": 42, "sha256": "11" * 32}
        scan_only = {
            "schema": "p11scope/observed-profile/v3",
            "capture": {
                "start": "t0", "end": "t1", "mode": "profile",
                "privacy_mode": "allowlisted", "kernel": "6.8.0",
                "modules": [{
                    **scan_module, "path": "/opt/p11.so", "build_id": "aabb",
                }],
            },
            "evidence": {
                **selection_fixture,
                "completeness": "PARTIAL", "table_entries": 1, "slots": 1,
                "attached_probes": 2,
                "task_uprobe_link_losses": 0,
                "surfaces": [{
                    "source": "/opt/p11.so table 2.40", "walk": "full", "acquisition": "ok",
                    "functions": 1,
                }],
                "discovery": [{
                    **scan_module, "path": "/opt/p11.so", "build_id": "aabb",
                    "sources": ["scan"],
                    "tables": [{"version": [2, 40], "entries": 1, "source": "scan"}],
                }],
            },
            "functions": [{
                "names": ["C_OpenSession"], "aliased": False, "module": scan_module,
                "module_ambiguous": False, "module_unresolved": False,
                "calls": 25, "errors": 3,
                "pending_returns": 5, "in_flight": 0,
                "latency_ns": {
                    "approximate": True, "p50": 64, "p95": 64, "p99": 64,
                    "total": 2500, "max": 100,
                },
                "rv_counts": {
                    "0x0000000000000000": 17,
                    "0x0000000000000005": 3,
                    "0x0000000000000204": 5,
                },
            }],
            "mechanisms": [],
            "sessions": {
                "opened": 0, "inherited": 0, "closed": 0, "async_opened": 0,
                "peak_concurrent": 0, "balance": 0,
            },
            "logins": {}, "templates": {"operations": []},
            "cgroups": [{
                "cgroup_id": 7, "label": None, "calls": 25, "errors": 3,
                "mechanisms": [],
            }],
        }
        scan_terminal = {
            **selection_fixture,
            "completeness": "PARTIAL", "privacy_mode": "allowlisted",
            "capture_aborted": None, "final_drain": False, "counters_available": True,
            "table_entries": 1, "slots": 1, "attached_probes": 2,
            "task_uprobe_link_losses": 0,
            "semantic_capture_failures": 0,
        }
        scan_trace = "CAPTURE privacy=allowlisted\n" + "\n".join([
            "00:00:00.000000 pid 100 tid 1 C_OpenSession [semantics unverified] -> CKR_OK 100ns",
            "00:00:00.000001 pid 100 tid 1 C_OpenSession [semantics unverified] -> CKR_GENERAL_ERROR 100ns",
            "00:00:00.000024 pid 100 tid 1 C_OpenSession [semantics unverified] -> CKR_PENDING 100ns",
        ]) + "\n" + count_line() + "EVIDENCE " + json.dumps(scan_terminal)
        assert_scan_only_hostile_output(scan_only, scan_trace, hostile)
        reject("scan-only hostile trace payload", lambda: assert_scan_only_hostile_output(
            scan_only,
            scan_trace.replace("CKR_PENDING", "CKR_PENDING " + hostile[0]),
            hostile,
        ))
        reject("scan-only hostile count payload", lambda: assert_scan_only_hostile_output(
            scan_only,
            scan_trace.replace('"raw_calls": 3', f'"raw_calls": "{hostile[0]}"'),
            hostile,
        ))
        # The owner relation is part of that exact shape: an owned cell may not be
        # relabelled unowned or ambiguous, and it may not drop the boolean either.
        for label, mutate in (
            ("scan-only owned cell relabelled unowned",
             lambda d: d["functions"][0].update(module=None, module_unresolved=True)),
            ("scan-only owned cell relabelled ambiguous",
             lambda d: d["functions"][0].update(module=None, module_ambiguous=True)),
            ("scan-only owner relation dropped",
             lambda d: d["functions"][0].pop("module_unresolved")),
        ):
            mutated = json.loads(json.dumps(scan_only))
            mutate(mutated)
            reject(label, lambda m=mutated: assert_scan_only_hostile_output(
                m, scan_trace, hostile
            ))
        print("scan-only hostile output contract: OK")

        for family, sentinel in sorted(fixture_sentinels().items()):
            control = positive_control_content(sentinel)
            assert sentinel_hits(control) == set()
            assert sentinel_hits(control, reconstruct(control)) == {family}
            print(f"scanner sentinel OK: {family}")
        alias = ALIASES["pss_hash"]
        assert alias_hits(str(alias).encode()) == {"pss_hash"}
        assert alias_hits(struct.pack("<Q", alias)) == {"pss_hash"}
        assert alias_hits(b"", struct.pack("<Q", alias)) == {"pss_hash"}
        print("raw binary alias scanner self-test: OK")

        def start_bytes(session, target=FUNCTION_NONE, mechanism=MECH_NONE,
                        mechanism_ptr=0, attr_type=0, capture=0):
            raw = bytearray(CALL_START_SIZE)
            struct.pack_into("<Q", raw, 8, session)
            struct.pack_into("<Q", raw, 24, mechanism)
            struct.pack_into("<Q", raw, 32, mechanism_ptr)
            struct.pack_into("<I", raw, 56, (1 << 32) - 1)
            if attr_type:
                struct.pack_into("<Q", raw, 96, attr_type)
                struct.pack_into("<II", raw, 160, 1, 1)
            struct.pack_into("<I", raw, 256, capture)
            struct.pack_into("<I", raw, 260, target)
            return bytes(raw)

        pointers = {
            "unknown_mechanism": 0x123456789ABCDEF0,
            "exact_async": 0x223456789ABCDEF0,
            "legacy_name": 0x323456789ABCDEF0,
            "alias_name": 0x423456789ABCDEF0,
        }
        starts = [decode_start(start_bytes(
                      0x301, mechanism_ptr=pointers["unknown_mechanism"]
                  )),
                  decode_start(start_bytes(0x302, target=30)),
                  decode_start(start_bytes(0x303, capture=ARG_READ_FAILURE)),
                  decode_start(start_bytes(0x304, capture=ARG_READ_FAILURE))]
        assert_hostile_records(starts, pointers)
        nonzero_pad = bytearray(start_bytes(0x301))
        struct.pack_into("<I", nonzero_pad, 268, 1)
        reject("CallStart padding", lambda: decode_start(bytes(nonzero_pad)))
        # H7 finite marker: 0 stays ordinary, eligible markers are
        # accepted, NONE/out-of-range/high-bit markers refuse.
        for marker in (22, 96):
            marked = bytearray(start_bytes(0x305))
            struct.pack_into("<Q", marked, 264, marker)
            decode_start(bytes(marked))
        for marker in (1, 2, 18, 106, 255, 256, 1 << 32, (1 << 64) - 1):
            bad = bytearray(start_bytes(0x305))
            struct.pack_into("<Q", bad, 264, marker)
            reject(f"object marker {marker}",
                   lambda bad=bad: decode_start(bytes(bad)))
        for session in (0x301, 0x302, 0x303, 0x304):
            mutated = [dict(record) for record in starts]
            record = next(record for record in mutated if record["session"] == session)
            if session == 0x301:
                record["mechanism"] = UNKNOWN
            else:
                record["target"] ^= 1
            reject(f"hostile START {session:#x}", lambda mutated=mutated:
                   assert_hostile_records(mutated, pointers))
        for field, value in (("shape", 1), ("p0", 1), ("attrs", (1,) + (0,) * 7),
                             ("attr_count", 1), ("slot_id", 1), ("flags", 1),
                             ("out_ptr", 1), ("user_type", 0), ("async_value", 1)):
            mutated = [dict(record) for record in starts]
            mutated[0][field] = value
            reject(f"safe raw {field}", lambda mutated=mutated:
                   assert_hostile_records(mutated, pointers))
        for name in ("exact_async", "legacy_name", "alias_name"):
            mutated_pointers = dict(pointers)
            mutated_pointers[name] = pointers["unknown_mechanism"]
            reject(f"pointer identity {name}", lambda mutated_pointers=mutated_pointers:
                   assert_hostile_records(starts, mutated_pointers))
        print("full CallStart safe defaults self-test: OK")

        faults = [decode_start(start_bytes(0x401, attr_type=2, capture=ARG_READ_FAILURE)),
                  decode_start(start_bytes(0x402, attr_type=1, capture=ARG_READ_FAILURE))]
        assert_fault_records(faults, 2)
        for label, session, field, value in (
            ("metadata type", 0x401, "attrs", (0,) * 8),
            ("value boolean", 0x402, "attr_seen", 1),
            ("fault capture", 0x401, "capture", 0),
        ):
            mutated = [dict(record) for record in faults]
            next(record for record in mutated if record["session"] == session)[field] = value
            reject(label, lambda mutated=mutated: assert_fault_records(mutated, 2))
        for total in (1, 3):
            reject(f"fault evidence {total}", lambda total=total: assert_fault_records(faults, total))

        raw = bytearray(2 * mmap.PAGESIZE)
        event = bytes(EVENT_SIZE)
        struct.pack_into("<I", raw, 0, EVENT_SIZE)
        raw[8:8 + EVENT_SIZE] = event
        assert parse_ring_records(raw, mmap.PAGESIZE, 0, 376) == [event]
        for label, header, producer in (
            ("ring busy", EVENT_SIZE | (1 << 31), 376),
            ("ring discard", EVENT_SIZE | (1 << 30), 376),
            ("ring short", EVENT_SIZE - 1, 376),
            ("ring long", EVENT_SIZE + 1, 384),
        ):
            mutated = bytearray(raw)
            struct.pack_into("<I", mutated, 0, header)
            reject(label, lambda mutated=mutated, producer=producer:
                   parse_ring_records(mutated, mmap.PAGESIZE, 0, producer))
        reject("ring producer wrap", lambda: parse_ring_records(raw, mmap.PAGESIZE, 376, 0))

        def event_bytes(index, mechanism=None, slot=0, shape=0, p0=0, p1=0, p2=0,
                        attrs=(), attr_count=0, attr_total=0, attr_bools=0,
                        attr_seen=0, capture=0, root_affiliation=0):
            raw_event = bytearray(EVENT_SIZE)
            struct.pack_into("<Q", raw_event, 16, 0x555 << 32 | index)
            if 22 <= index < 25:
                session, target = ((0x11d, 30), (0x11e, FUNCTION_NONE),
                                   (0x11f, FUNCTION_NONE))[index - 22]
            else:
                session, target = 0x101, FUNCTION_NONE
            struct.pack_into("<Q", raw_event, 32, session)
            if mechanism is None:
                mechanism = (REGISTERED, 0xD, 0x1087)[index] if index < 3 else MECH_NONE
            struct.pack_into("<Q", raw_event, 48, mechanism)
            struct.pack_into("<QQQ", raw_event, 72, p0, p1, p2)
            struct.pack_into("<I", raw_event, 104, slot)
            struct.pack_into("<I", raw_event, 108, target)
            struct.pack_into("<I", raw_event, 116, shape)
            if attrs:
                struct.pack_into("<8Q", raw_event, 120, *(tuple(attrs) + (0,) * (8 - len(attrs))))
            struct.pack_into("<IIII", raw_event, 184, attr_count, attr_total,
                             attr_bools, attr_seen)
            struct.pack_into("<I", raw_event, 280, capture)
            struct.pack_into("<Q", raw_event, 320, root_affiliation)
            return bytes(raw_event)

        initialize(64)
        safe_events = [event_bytes(index) for index in range(28)]
        safe_events[0] = event_bytes(0, root_affiliation=1)
        assert_event_records(safe_events, "default-safe-profile", 0x555)
        assert_event_records([], "aggregate-only-metrics", 0x555)
        discovery_record = bytes(DISCOVERY_RECORD_SIZE)
        # An owned metrics lane is judged on what its rings produced, because
        # the observer drains DISCOVERY itself and the residue is a race. These
        # are the measured vectors: a healthy owned run publishes five DISCOVERY
        # records and consumes all five, and never publishes a call event; a
        # broken one either published no discovery record at all or leaked the
        # 28 aggregate-suppressed calls into EVENTS. The residue is empty in all
        # three, which is exactly why it cannot be the oracle.
        discovery_stride = RING_RECORD_STRIDES["DISCOVERY"]
        event_stride = RING_RECORD_STRIDES["EVENTS"]
        drained = 5 * discovery_stride
        leaked = 28 * event_stride
        for lane in OWNED_METRICS_LANES:
            assert_retained_ring_records(
                {"EVENTS": [], "DISCOVERY": []}, lane, 0x555,
                {"EVENTS": (0, 0), "DISCOVERY": (drained, drained)})
            # A record the canary happened to win the race for is still fine.
            assert_retained_ring_records(
                {"EVENTS": [], "DISCOVERY": [discovery_record]}, lane, 0x555,
                {"EVENTS": (0, 0), "DISCOVERY": (drained, drained + discovery_stride)})
            for label, retained, positions in (
                ("no discovery produced", {"EVENTS": [], "DISCOVERY": []},
                 {"EVENTS": (0, 0), "DISCOVERY": (0, 0)}),
                ("leaked call events", {"EVENTS": [], "DISCOVERY": []},
                 {"EVENTS": (leaked, leaked), "DISCOVERY": (drained, drained)}),
                ("partial discovery record", {"EVENTS": [], "DISCOVERY": []},
                 {"EVENTS": (0, 0), "DISCOVERY": (0, discovery_stride - 8)}),
                ("positions contradict residue",
                 {"EVENTS": [], "DISCOVERY": [discovery_record]},
                 {"EVENTS": (0, 0), "DISCOVERY": (drained, drained)}),
                ("consumer past producer", {"EVENTS": [], "DISCOVERY": []},
                 {"EVENTS": (0, 0), "DISCOVERY": (drained, 0)}),
                ("ordinary event", {"EVENTS": [safe_events[0]], "DISCOVERY": []},
                 {"EVENTS": (0, event_stride), "DISCOVERY": (drained, drained)}),
            ):
                reject(f"{lane} {label}",
                       lambda lane=lane, retained=retained, positions=positions:
                       assert_retained_ring_records(retained, lane, 0x555, positions))
        reject("raw event count", lambda: assert_event_records(
            safe_events[:-1], "default-safe-profile", 0x555
        ))
        for label, offset, encoded in (
            ("raw event pid", 16, struct.pack("<Q", 0x556 << 32)),
            ("raw event type", 284, struct.pack("<I", 1)),
            ("raw event metadata", 116, struct.pack("<I", 1)),
            ("raw alias target", 108, struct.pack("<I", 30)),
        ):
            mutated = list(safe_events)
            index = 23 if label == "raw alias target" else 0
            record = bytearray(mutated[index])
            record[offset:offset + len(encoded)] = encoded
            mutated[index] = bytes(record)
            reject(label, lambda mutated=mutated: assert_event_records(
                mutated, "default-safe-profile", 0x555
            ))
        for root_affiliation in (2, (1 << 64) - 1):
            mutated = list(safe_events)
            record = bytearray(mutated[0])
            struct.pack_into("<Q", record, 320, root_affiliation)
            mutated[0] = bytes(record)
            reject(f"raw root affiliation {root_affiliation}", lambda mutated=mutated:
                   assert_event_records(mutated, "default-safe-profile", 0x555))
        # 32-bit safe lanes publish the narrow ids as event mechanisms;
        # their packed bytes may touch only the mechanism field and
        # three frozen-constant artifact offsets (see the oracle rule).
        initialize(32)
        safe32_events = [event_bytes(index) for index in range(28)]
        safe32_events[0] = event_bytes(0, root_affiliation=1)
        safe32_events[3] = event_bytes(3, mechanism=UNKNOWN)
        safe32_events[4] = event_bytes(4, mechanism=MAXIMUM)
        live_user_type = bytearray(safe32_events[6])
        struct.pack_into("<I", live_user_type, 112, 0xFFFFFFFF)
        safe32_events[6] = bytes(live_user_type)
        no_session = bytearray(safe32_events[9])
        struct.pack_into("<Q", no_session, 32, 0xFFFFFFFFFFFFFFFF)
        safe32_events[9] = bytes(no_session)
        assert_event_records(safe32_events, "default-safe-profile", 0x555)
        reject("raw 32-bit safe events without published ids",
               lambda: assert_event_records(
                   safe_events, "default-safe-profile", 0x555))
        smuggled = list(safe32_events)
        record = bytearray(smuggled[5])
        struct.pack_into("<Q", record, 32, UNKNOWN)
        smuggled[5] = bytes(record)
        reject("raw 32-bit packed id outside the mechanism field",
               lambda smuggled=smuggled: assert_event_records(
                   smuggled, "default-safe-profile", 0x555))
        mistyped = list(safe32_events)
        record = bytearray(mistyped[7])
        struct.pack_into("<I", record, 112, UNKNOWN & 0xFFFFFFFF)
        mistyped[7] = bytes(record)
        reject("raw 32-bit wrong value at an artifact offset",
               lambda mistyped=mistyped: assert_event_records(
                   mistyped, "default-safe-profile", 0x555))
        forged_session = list(safe32_events)
        record = bytearray(forged_session[10])
        struct.pack_into("<Q", record, 32, (UNKNOWN & 0xFFFFFFFF) << 32 | 0x101)
        forged_session[10] = bytes(record)
        reject("raw 32-bit wrong value at the session artifact offset",
               lambda forged_session=forged_session: assert_event_records(
                   forged_session, "default-safe-profile", 0x555))
        initialize(entry_bits)
        print("raw policy oracle self-test: OK")

        unsafe_events = list(safe_events)
        unsafe_events[9] = event_bytes(9, mechanism=REGISTERED)
        unsafe_events[10] = event_bytes(10, mechanism=UNKNOWN)
        unsafe_events[11] = event_bytes(11, mechanism=MAXIMUM)
        unsafe_events[12] = event_bytes(
            12, mechanism=0xD, slot=401, shape=1, p0=ALIASES["pss_hash"],
            p1=ALIASES["pss_mgf"], p2=ALIASES["pss_salt"]
        )
        unsafe_events[13] = event_bytes(
            13, mechanism=0x1087, slot=402, shape=3, p0=ALIASES["gcm220_iv"],
            p1=ALIASES["gcm220_aad"], p2=ALIASES["gcm220_tag"]
        )
        unsafe_events[14] = event_bytes(
            14, mechanism=0x1087, slot=402, shape=4, p0=ALIASES["gcm240_iv"],
            p1=ALIASES["gcm240_aad"], p2=ALIASES["gcm240_tag"]
        )
        unsafe_events[15] = event_bytes(
            15, slot=403, attrs=(ALIASES["template_type"], *POLICY_BOOLEAN_TYPES[:6]),
            attr_count=7, attr_total=7, attr_bools=0x3F, attr_seen=0x3F
        )
        unsafe_events[16] = event_bytes(
            16, slot=403, attrs=(ALIASES["template_type"], *POLICY_BOOLEAN_TYPES[6:]),
            attr_count=6, attr_total=6, attr_bools=0x7C0, attr_seen=0x7C0
        )
        unsafe_events[17] = event_bytes(
            17, slot=404, attrs=(2,), attr_count=1, attr_total=1,
            capture=ARG_READ_FAILURE
        )
        unsafe_events[18] = event_bytes(
            18, slot=405, attrs=(1,), attr_count=1, attr_total=1,
            capture=ARG_READ_FAILURE
        )
        assert_event_records(unsafe_events, "feature-unsafe-profile", 0x555)
        for label, index, offset, encoded in (
            ("unsafe template A alias", 15, 120, struct.pack("<Q", 0)),
            ("unsafe template A count", 15, 184, struct.pack("<I", 6)),
            ("unsafe template B booleans", 16, 192, struct.pack("<I", 0x3C0)),
            ("unsafe template B seen", 16, 196, struct.pack("<I", 0x3C0)),
        ):
            mutated = list(unsafe_events)
            record = bytearray(mutated[index])
            record[offset:offset + len(encoded)] = encoded
            mutated[index] = bytes(record)
            reject(label, lambda mutated=mutated: assert_event_records(
                mutated, "feature-unsafe-profile", 0x555
            ))
        print("unsafe raw template oracle self-test: OK")

        # Loader/pause identity scan. The positive control comes first: every
        # spelling of every private value is found when it is deliberately placed
        # in each scanned surface, so the clean result below is a real absence and
        # not a scanner that matches nothing.
        surfaces = ("profile json", "trace output", "observer log",
                    "private temp output", "owned map value")
        for name, value in LOADER_PAUSE_IDENTITIES.items():
            for pattern in identity_patterns([value]):
                for surface in surfaces:
                    reject(
                        f"{surface} {name}",
                        lambda s=surface, p=pattern: assert_no_loader_pause_identity(
                            s, b"leading" + p + b"trailing"
                        ),
                    )
        clean_document = {
            "capture": {"modules": [{"path": "/opt/p11.so", "dev": [8, 1], "ino": 42,
                                     "sha256": "11" * 32, "build_id": "aabb"}]},
            "evidence": {
                "attach_gap_ms": 7, "pause": "partial", "pause_attempts": 2,
                "pause_confirmed": 1, "pause_partial": 1,
                "discovery_ring_loss": 0, "discovery_state_failures": 0,
                "discovery_read_failures": 0, "discovery_truncated": 0,
                "task_uprobe_link_losses": 0,
                "loader_discovery": {
                    # Two exact bound contexts: one ordinary `dlopen`, and the
                    # owned run's one pre-exec initial-set context.
                    "strategies": {"debug_state_every_hit": 2, "dlopen_return": 0,
                                   "unavailable": 0},
                    "dlopen_timing": {"qualified_pre_constructor": 0,
                                      "known_pre_relocation": 0, "unproven": 1,
                                      "none": 0},
                    "initial_set_timing": {"qualified_pre_constructor": 0,
                                           "known_pre_relocation": 0, "unproven": 1,
                                           "none": 0},
                    "initial_set_capture": {"eligible": 0, "none": 1},
                    "hits": 4, "state_read_failures": 0,
                },
            },
            "functions": [{
                "names": ["C_Sign"], "aliased": False,
                "module": {"dev": [8, 1], "ino": 42, "sha256": "11" * 32},
                "module_ambiguous": False, "module_unresolved": False,
                "rv_counts": {"0x0000000000000200": 3, "0x00000000000000fa": 1},
            }],
        }
        clean_aggregate = json.dumps(clean_document["evidence"])
        assert_no_loader_pause_identity("profile evidence", clean_aggregate)
        assert_no_loader_pause_identity(
            "trace output",
            "CAPTURE privacy=allowlisted\nC_Sign 0x0 sess#1 1.2ms\nEVIDENCE "
            + clean_aggregate,
        )
        assert_no_loader_pause_identity(
            "owned map value", struct.pack("<QQ", 1, 0) + struct.pack("<QQ", 2, 0)
        )
        print("loader/pause identity scanner self-test: OK")

        # Structural field checks. A published capture document carries the finite
        # loader/pause fields and nothing else from that namespace, at any depth —
        # and a legitimate allowlisted value whose spelling looks like a narrow
        # private constant (an `rv_counts` key of `0x…0200` or `0x…00fa`) must not
        # be mistaken for one.
        assert_json_identity_structure("clean profile json", clean_document)
        for label, mutate in (
            # The document as a whole is checked structurally, never byte-scanned:
            # this clean one carries `rv_counts` keys spelling `0x…0200` and
            # `0x…00fa`, which are allowlisted full-width return codes and also the
            # text spelling of two narrow private constants.
            ("evidence loader path", lambda d: d["evidence"].update(
                loader="/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")),
            ("evidence child pid", lambda d: d["evidence"].update(child_pid=4242424)),
            ("nested pause identity", lambda d: d["evidence"]["loader_discovery"].update(
                pause_tasks=[4242424, 4242425])),
            ("function row owner key", lambda d: d["functions"][0].update(loader_context=3)),
            ("module ref process identity", lambda d: d["functions"][0]["module"].update(
                owner_tid=4242425)),
            ("capture module interface bytes", lambda d: d["capture"]["modules"][0].update(
                path="PKCS 11")),
            ("discovered loader digest", lambda d: d["evidence"].update(
                discovery=[{"path": "/opt/p11.so", "sha256": "ab" * 32}])),
        ):
            mutated = json.loads(json.dumps(clean_document))
            mutate(mutated)
            reject(label, lambda m=mutated: assert_json_identity_structure("profile json", m))

        # The trace's two allowlisted identity positions are removed by shape, so a
        # real PID that collides with a private constant cannot fire, while an
        # identity anywhere else on the same line — or on an unfrozen line — still
        # does.
        allowlisted_trace = (
            "CAPTURE privacy=allowlisted\n"
            f"00:00:00.000000 pid {LOADER_PAUSE_IDENTITIES['child_pid']} "
            f"tid {LOADER_PAUSE_IDENTITIES['child_tid']} C_Sign -> CKR_OK 100ns\n"
            "LOST 2 events\nEVIDENCE " + clean_aggregate
        )
        assert_no_loader_pause_identity(
            "trace output", trace_scannable("trace output", allowlisted_trace)
        )
        for label, line in (
            ("trace session identity", "00:00:00.000000 pid 100 tid 1 C_Sign "
                                       f"sess#{LOADER_PAUSE_IDENTITIES['marker']} -> CKR_OK 100ns"),
            ("unfrozen trace line", "loader /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
        ):
            reject(label, lambda line=line: assert_no_loader_pause_identity(
                "trace output",
                trace_scannable("trace output", f"CAPTURE privacy=allowlisted\n{line}"),
            ))

        # The workload-log exemption is exactly one value wide: the target's own
        # stderr may name the interface it looked for, and nothing else.
        assert_no_loader_pause_identity(
            "workload log", b"no exact PKCS 11 v3.2 table\n", WORKLOAD_IDENTITIES
        )
        reject("observer log interface bytes", lambda: assert_no_loader_pause_identity(
            "observer log", b"no exact PKCS 11 v3.2 table\n"
        ))
        for label, leaked in (
            ("workload log loader path", LOADER_PAUSE_IDENTITIES["loader_path"]),
            ("workload log child pid", str(LOADER_PAUSE_IDENTITIES["child_pid"])),
        ):
            reject(label, lambda leaked=leaked: assert_no_loader_pause_identity(
                "workload log", f"leading{leaked}trailing".encode(), WORKLOAD_IDENTITIES
            ))
        print("loader/pause structural field checks: OK")

        # ------------------------------------------------------------------
        # Owned-map inventory and scan surfaces. The inventory comes from the one
        # checked-in BPF list, the dispatch from each map's `type`, and every owned
        # map must end up with a file the matrix scan actually reads.
        # ------------------------------------------------------------------
        RINGBUF = 27
        CGROUP_ARRAY = 8
        assert set(RING_RECORD_SIZES) == {
            name for name, definition in BPF_MAP_DEFS["UNSAFE_MAPS"].items()
            if definition["type"] == RINGBUF
        }, "a new owned ringbuf needs its exact record length here"
        # The birth-marker maps (the control row and the PID-scope birth
        # witness) must be in the default policy, or the subtraction below
        # would hold vacuously; the feature build carries no birth marker.
        birth_marker_maps = {"JOURNAL_MARKER_CTL", "PID_START_TICK"}
        assert "JOURNAL_MARKER_CTL" in SAFE_MAPS, "default policy lacks the marker map"
        assert "PID_START_TICK" in SAFE_MAPS, "default policy lacks the PID birth witness map"

        def feature_policy_matches(safe, feature):
            return (
                bool(safe)
                and birth_marker_maps <= safe
                and not birth_marker_maps & feature
                and feature == (safe - birth_marker_maps) | {"ATTR_BOOL_BITS", "PAIR_CALLS"}
            )

        assert feature_policy_matches(SAFE_MAPS, FEATURE_MAPS)
        # Refusal twins: a feature build that gains the PID witness, or a
        # default policy that loses it, no longer matches.
        assert not feature_policy_matches(SAFE_MAPS, FEATURE_MAPS | {"PID_START_TICK"})
        assert not feature_policy_matches(SAFE_MAPS - {"PID_START_TICK"}, FEATURE_MAPS)
        assert not feature_policy_matches(SAFE_MAPS, FEATURE_MAPS | {"JOURNAL_MARKER_CTL"})
        assert {
            "COUNTERS", "DISCOVERY", "DISCOVERY_STATE", "PAUSE_PIDS",
            "TASK_COOKIE", "COOKIE_CTL", "THREAD_OWNER", "OWNER_CTL",
            "ROOT_AFFILIATION", "ROOT_CTL",
        } <= SAFE_MAPS
        assert FEATURE_MAPS - SAFE_MAPS == {"ATTR_BOOL_BITS", "PAIR_CALLS"}

        with tempfile.TemporaryDirectory() as scan_dir:
            prefix = f"{scan_dir}/default-safe-profile"

            def owned_manifest():
                manifest = []
                for map_id, (name, definition) in enumerate(
                    sorted(BPF_MAP_DEFS["SAFE_MAPS"].items()), start=1
                ):
                    ring = definition["type"] == RINGBUF
                    # Type every row from the one checked-in BPF list. A blanket
                    # "everything else is a hash/dump" is the fiction that let a
                    # cgroup_array claim a dump no kernel will ever answer.
                    map_type, oracle = {
                        RINGBUF: ("ringbuf", "mmap"), 29: ("task_storage", "task-storage"),
                        CGROUP_ARRAY: ("cgroup_array", "refused-lookup"),
                        9: ("lru_hash", "dump"),
                    }.get(definition["type"], ("hash", "dump"))
                    item = {
                        "name": name, "id": map_id, "max_entries": definition["max_entries"],
                        "key_size": definition["key_size"] if not ring else 0,
                        "value_size": definition["value_size"] if not ring else 0,
                        "type": map_type, "oracle": oracle,
                    }
                    if not ring:
                        item["file"] = f"{scan_dir}/mapdump_{name}_lane.json"
                    manifest.append(item)
                return manifest

            def refusal_cells(item):
                """One kernel -ENOTSUPP per key: a cgroup_array's whole surface."""
                return [{"key": [f"0x{byte:02x}" for byte
                                 in index.to_bytes(item["key_size"], "little")], "errno": 524}
                        for index in range(item["max_entries"])]

            def write_surfaces(manifest, planted=None):
                for item in manifest:
                    if item["type"] == "ringbuf":
                        payload = planted if planted and item["name"] == planted[0] else (b"", b"")
                        ring_raw_path(prefix, item["name"]).write_bytes(bytes(64) + payload[1])
                    else:
                        if planted and item["name"] == planted[0]:
                            content = positive_control_content(planted[1])
                        elif item["type"] == "cgroup_array":
                            content = json.dumps(refusal_cells(item)).encode() + b"\n"
                        else:
                            content = b"[]\n"
                        Path(item["file"]).write_bytes(content)

            manifest = owned_manifest()
            write_surfaces(manifest)
            surfaces = owned_map_surfaces("lane", manifest, SAFE_MAPS, prefix)
            assert len(surfaces) == len(SAFE_MAPS)
            assert all(path.is_file() for path in surfaces), red(surfaces)
            assert {path.name for path in surfaces} >= {
                f"default-safe-profile.{name}.raw" for name in RING_RECORD_SIZES
            }, red(surfaces)
            print("owned map inventory routes every map by type: OK")

            for label, mutate in (
                # The frozen name-keyed dispatch: every ringbuf that is not EVENTS
                # was required to be a `bpftool map dump`, which cannot read one.
                ("ringbuf dumped", lambda m: m[[i["name"] for i in m].index("DISCOVERY")].update(
                    oracle="dump", type="hash", file=f"{scan_dir}/mapdump_DISCOVERY_lane.json")),
                ("non-ringbuf mmapped", lambda m: [
                    i.update(oracle="mmap") or i.pop("file") for i in m
                    if i["name"] == "DISCOVERY_STATE"]),
                ("stale inventory", lambda m: m.pop([i["name"] for i in m].index("PAUSE_PIDS"))),
                ("duplicate map ids", lambda m: m[1].update(id=m[0]["id"])),
                # A surface that is not on disk is an unscanned owned map.
                ("dump surface missing", lambda m: [
                    i.update(file=f"{scan_dir}/absent.json") for i in m
                    if i["name"] == "COUNTERS"]),
                ("ring surface missing",
                 lambda m: ring_raw_path(prefix, "DISCOVERY").unlink()),
                # A cgroup_array has no userspace lookup, so a row claiming a
                # dump of one is claiming evidence the kernel never produced,
                # and a dropped row is an owned map nothing ever scanned.
                ("cgroup_array dropped", lambda m: m.pop(
                    [i["name"] for i in m].index("CGROUP_FILTER"))),
                ("cgroup_array dumped", lambda m: [
                    i.update(oracle="dump") for i in m if i["name"] == "CGROUP_FILTER"]),
                ("cgroup_array surface missing", lambda m: [
                    i.update(file=f"{scan_dir}/absent.json") for i in m
                    if i["name"] == "CGROUP_FILTER"]),
            ):
                mutated = json.loads(json.dumps(manifest))
                mutate(mutated)
                reject(label, lambda mutated=mutated:
                       owned_map_surfaces("lane", mutated, SAFE_MAPS, prefix))
            print("owned map surface mutations are all rejected: OK")

            # `owned_map_surfaces` pairs a refusal with the file the scan reads;
            # the bytes are refused by the validator the stopped replay runs over
            # them, which raises RuntimeError rather than the AssertionError
            # shape the surface mutations above produce.
            normalize_refused_lookup = runpy.run_path(
                str(SCRIPT_DIR / "dump-owned-bpf-maps.py"))["normalize_refused_lookup"]
            filter_row = next(i for i in manifest if i["name"] == "CGROUP_FILTER")
            filter_metadata = {
                "id": filter_row["id"], "name": "CGROUP_FILTER", "type": "cgroup_array",
                "oracle": "refused-lookup", "bytes_key": filter_row["key_size"],
                "bytes_value": filter_row["value_size"], "map_flags": 0,
                "max_entries": filter_row["max_entries"],
            }
            assert normalize_refused_lookup(refusal_cells(filter_row), filter_metadata)
            for label, cells in (
                ("cgroup_array fabricated", [{"key": ["0x00"] * 4, "value": ["0x00"] * 4}]),
                ("cgroup_array errno 0", [{"key": ["0x00"] * 4, "errno": 0}]),
            ):
                try:
                    normalize_refused_lookup(cells, filter_metadata)
                except RuntimeError:
                    continue
                raise AssertionError(f"{label} mutation was accepted")
            print("a fabricated cgroup_array value is never a refusal: OK")

            # Each owned map is a scan surface in its own right: a canary
            # planted in it must be found by the same reader the matrix uses.
            write_surfaces(manifest)
            for name in sorted(SAFE_MAPS):
                planted = json.loads(json.dumps(manifest))
                write_surfaces(planted, (name, SENTINELS["PIN"]))
                found = {}
                for path in owned_map_surfaces("lane", planted, SAFE_MAPS, prefix):
                    content = path.read_bytes()
                    hits = sentinel_hits(
                        content, reconstruct(content) if path.suffix == ".json" else b""
                    )
                    if hits:
                        found[path.name] = sorted(hits)
                assert list(found.values()) == [["PIN"]], red((name, found))
                assert name in next(iter(found)), red((name, found))
                write_surfaces(manifest)
            print("every owned map is a scanned canary surface: OK")

        print("canary lane assertion self-test: OK")
        return 0

    profiles = {
        lane: read_json(f"{work}/{lane}.output")
        for lane in ["default-safe-profile", "feature-safe-profile",
                     "feature-unsafe-profile", "aggregate-only-metrics",
                     "owned-default-metrics", "owned-feature-metrics"]
    }
    traces = {
        lane: Path(f"{work}/{lane}.output").read_text(encoding="utf-8")
        for lane in ["default-safe-trace", "feature-safe-trace", "feature-unsafe-trace"]
    }
    assert_safe_profile(profiles["default-safe-profile"])
    assert_safe_profile(profiles["feature-safe-profile"])
    assert_safe_trace(traces["default-safe-trace"])
    assert_safe_trace(traces["feature-safe-trace"])
    assert_unsafe_profile(profiles["feature-unsafe-profile"])
    assert_unsafe_trace(traces["feature-unsafe-trace"])
    assert_aggregate_metrics(profiles["aggregate-only-metrics"])
    assert_owned_aggregate_metrics(profiles["owned-default-metrics"])
    assert_owned_aggregate_metrics(profiles["owned-feature-metrics"])

    lanes = {
        "default-safe-profile": SAFE_MAPS, "default-safe-trace": SAFE_MAPS,
        "feature-safe-profile": FEATURE_MAPS, "feature-safe-trace": FEATURE_MAPS,
        "feature-unsafe-profile": FEATURE_MAPS, "feature-unsafe-trace": FEATURE_MAPS,
        "aggregate-only-metrics": SAFE_MAPS,
        "owned-default-metrics": SAFE_MAPS,
        "owned-feature-metrics": FEATURE_MAPS,
    }
    lane_surfaces = {
        lane: assert_exact_owned_map_inventory(work, lane, expected)
        for lane, expected in lanes.items()
    }
    object_lane = "object-lp64" if target_bits == 64 else "object-ia32"
    additional_lanes = {
        "default-safe-start": SAFE_MAPS,
        "feature-safe-start": FEATURE_MAPS,
        "feature-unsafe-fault": FEATURE_MAPS,
        object_lane: SAFE_MAPS,
        f"{object_lane}-blocked": SAFE_MAPS,
    }
    lane_surfaces.update({
        lane: assert_exact_owned_map_inventory(work, lane, expected)
        for lane, expected in additional_lanes.items()
    })
    for lane in ["default-safe-profile", "default-safe-trace",
                 "feature-safe-profile", "feature-safe-trace",
                 "aggregate-only-metrics", "owned-default-metrics",
                 "owned-feature-metrics",
                 "feature-unsafe-profile", "feature-unsafe-trace",
                 object_lane, f"{object_lane}-blocked"]:
        # The worker only: TAIL_CALLS slot 1 is retired and always reads back
        # empty; the pair continuation lives in PAIR_CALLS.
        assert len(read_json(f"{work}/mapdump_TAIL_CALLS_{lane}.json")) == 1
    for lane in ["feature-safe-profile", "feature-safe-trace", "owned-feature-metrics"]:
        assert read_json(f"{work}/mapdump_ATTR_BOOL_BITS_{lane}.json") == []
        assert read_json(f"{work}/mapdump_PAIR_CALLS_{lane}.json") == []
    for lane in ["feature-unsafe-profile", "feature-unsafe-trace"]:
        assert len(read_json(f"{work}/mapdump_ATTR_BOOL_BITS_{lane}.json")) == 11
        assert len(read_json(f"{work}/mapdump_PAIR_CALLS_{lane}.json")) == 1

    for lane in ["feature-unsafe-profile", "feature-unsafe-trace"]:
        log = Path(f"{work}/{lane}.observer.log").read_text(encoding="utf-8")
        assert "WARNING: unsafe-unvalidated-metadata" in log, f"{lane}: warning missing"
    for lane in lanes.keys() - {"feature-unsafe-profile", "feature-unsafe-trace"}:
        log = Path(f"{work}/{lane}.observer.log").read_text(encoding="utf-8")
        assert "WARNING: unsafe-unvalidated-metadata" not in log, f"{lane}: false warning"

    control = Path(work) / "positive_control.json"
    control.write_bytes(positive_control_content())
    content = control.read_bytes()
    assert sentinel_hits(content) == set()
    assert sentinel_hits(content, reconstruct(content)) == {"PIN"}
    print(f"positive control OK: scanner found PIN in {control}")

    all_lanes = (*lanes, *additional_lanes)
    artifacts = []
    for lane in all_lanes:
        artifacts.extend(final_lane_artifacts(
            work, lane, lane_surfaces[lane], combined_log=lane in OWNED_METRICS_LANES
        ))
    artifacts.append(Path(work) / "mapdump_START_live.json")
    # Loader and pause identities, over every artifact surface: the capture
    # documents, the trace streams, the observer/workload logs, the raw event dumps,
    # every map owned by the exact observer map ids (including the published copy of
    # the private temporary START dump), and every lane's stopped receipt bytes --
    # all 12 of them, not just the two owned rows, because a semantic receipt replay
    # never reads the receipt's own bytes. Each surface is scanned the way a leak
    # into it would actually look: a capture document structurally, because its
    # allowlisted `rv_counts`/mechanism values legitimately spell narrow private
    # constants; a trace with its two allowlisted call-event identity positions
    # removed by shape, so a real PID cannot fire the scan and an identity anywhere
    # else on the line still does; a map dump as the bytes it encodes, never as its
    # `0x..` token text, whose two-hex-digit runs would match a narrow spelling in
    # every clean dump.
    assert_final_artifact_privacy(artifacts)

    safe_lanes = (set(lanes) - {"feature-unsafe-profile", "feature-unsafe-trace"}) | {
        "default-safe-start", "feature-safe-start",
        object_lane, f"{object_lane}-blocked",
    }
    for lane in safe_lanes:
        paths = final_lane_artifacts(
            work, lane, lane_surfaces[lane], combined_log=lane in OWNED_METRICS_LANES
        )
        assert_safe_lane_alias_privacy(lane, paths)

    print(f"canary matrix OK: {len(all_lanes)} lanes; no ordinary or safe-policy alias leak")


if __name__ == "__main__":
    raise SystemExit(main())
