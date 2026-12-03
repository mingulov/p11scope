#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Gate 6: saved v0.7.1 reports read by this tree's report read and diff.

Generates v0.7.1 inventory reports with the v0.7.1 binary, reads them with
this tree's `inventory cbom` (report read) and `inventory diff` (diff), and
proves the upgrade notes' breaking items are exactly the differences.

The breaking items (docs/releases/v0.7.2.md upgrade notes):
  B1 departed_use fold: proven-exited callers leave callers[]/edges[]/
     instances[] for per-module departed_use once rendered; new budgets
     counters account the fold. Consumers enumerating those arrays must
     also read departed_use.
  B2 live_joint_feed_absent: object-observations sections v1-v5 gained the
     live_joint_feed_absent status reason, so strict v0.7.1-era validators
     can reject new output.
  B3 observed-profile v3 new evidence fields: pid_descendant_gaps_admitted,
     member_stop_attached, member_stop_unattached and
     coverage_retired_slots under the same schema id. Not breaking:
     they stay optional, coupled all-or-none by dependentRequired, so
     saved v0.7.1 profiles still validate against the new schema file.

Typed checks (exit 0 only if all pass):
  1. Old inventory churn report generates with the v0.7.1 binary (rc 0,
     schema p11scope/inventory/v1).
  2. New binary reads old via cbom (rc 0, CycloneDX JSON), via diff
     old-vs-old (rc 0 and typed zero changes) and old-vs-new (rc 0).
  3. B1: old has no departed_use key; new has every pinned B1 key; the
     new-vs-old STRUCTURAL key delta is exactly the B1 set plus keys
     the shipped v0.7.2 schema declares (path and type, no v0.7.1 type
     conflict), with no removed keys. Reason-map leaves compare by
     vocabulary membership (derived label sets per era), never by
     occurrence; dynamic reason leaves are not compared. Admission
     parity runs first so shape comparison never
     masks a shortfall: the churn workload emits a typed ground-truth
     ledger per side (one record per child plus a final record). Per
     child, old measured + new measured must not regress, old measured
     + new unknown is a REGRESSION, and old unknown records a typed
     baseline-unmeasured note (never a pass reason); the new build
     must account every child and its attributed entries must equal
     the old total exactly over both-measured children (shortfall
     and overcount both fail, and an empty both-measured set fails:
     no vacuous pass). The new gap (subject, reason) multiset must
     be covered by the old multiset plus declared v0.7.2 labels.
     Folded-unmeasured counts report per build. Children born before
     the observer could admit them classify from ledger timing the
     same way in both builds.
  4. B2: v0.7.1 object-observations schemas v1-v5 (from tag v0.7.1) do not
     list live_joint_feed_absent in their reason enums; this tree's do;
     new cbom accepts a report carrying that reason and renders it through.
  5. B3: the v0.7.1 observed-profile-v3 schema (from tag) does not name
     the four new fields; this tree's schema keeps them optional and
     couples them all-or-none by dependentRequired; new cbom still reads
     an old-shaped profile and renders its typed profile markers.

Profile leg (--profile-compare): both binaries capture the F2
workload (1100 short-lived exits plus one SoftHSM child) under `run
--manifest`, and the new observed profile must match the old one or
better: per-function (calls, errors) exactly equal, the terminal
(completeness, verdict_detail) equal or improved to COMPLETE with a
clean_proven detail, and every new gap cause and skipped pair already
present on the old side. The old side must count at least one call
(no vacuous pass).

Usage:
  python3 -I scripts/upgrade-gate6.py \
    --old-binary /tmp/v071/p11scope \
    --new-binary target/.../p11scope \
    --workdir /tmp/gate6
  python3 -I scripts/upgrade-gate6.py --profile-compare \
    --old-binary /tmp/v071/p11scope \
    --new-binary target/.../p11scope \
    --helper-binary target/.../p11scope-discover \
    --workdir /tmp/gate6-profile
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import select
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import upgrade_artifact_validation as artifact_validation


def _load_workload():
    spec = importlib.util.spec_from_file_location(
        "upgrade_softhsm_workload",
        SCRIPT_DIR / "upgrade-softhsm-workload.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


workload = _load_workload()

# B1: exact new-only inventory keys the current binary always emits.
# Fold budgets plus the per-module departed_use key itself (its populated
# subtree is conditional and allowed from the shipped schema, never from
# a pinned list). Every B1 key must be present in the new report;
# unexpected keys fail b1_exact.
B1_KEYS = frozenset(
    [
        "budgets.callers.late_refused",
        "budgets.callers.retired",
        "budgets.callers.retired_with_calls",
        "budgets.departed_use",
        "budgets.departed_use.identities_dropped",
        "budgets.departed_use.mech_overflow",
        "budgets.edges.folded",
        "budgets.edges.folded_entries",
        "budgets.instances.folded",
        "budgets.native_departed",
        "budgets.native_departed.exec_prune_overflow",
        "budgets.native_departed.pair_dropped_base",
        "budgets.native_departed.pair_dropped_rows",
        "budgets.native_departed.pair_prune_overflow",
        "modules[0].departed_use",
    ]
)

# B1 additive allowance comes from the delivered candidate-era inventory
# schema (--new-inventory-schema), never from a list copied out of a run
# and never from a snapshot path in this script: each candidate run binds
# the schema file that qualifies it, and the run records its path+sha256.
# v0.7.1 shipped no machine-readable inventory schema (only prose .md;
# pinned by test_tag_v071_has_no_inventory_schema), so the v071 side of
# the schema comparison is vacuous and only the v0.7.2 declaration rule
# is live; the type-change guard stands tested for schema pairs
# that both exist. The old report still validates against the same
# run-input schema (absence-tolerant by construction, pinned by the
# substantive-fixture acceptance test), exactly as it did against the
# tree file before; the v0.7.1 pinning below (B2/B3) covers the legs
# where v0.7.1 schemas exist.


def _schema_branches(node):
    branches = []
    for key in ("anyOf", "oneOf"):
        options = node.get(key)
        if isinstance(options, list):
            branches.extend(
                branch for branch in options if isinstance(branch, dict)
            )
    return branches


def _schema_object_branch(node):
    if not isinstance(node, dict):
        return None
    if node.get("type") == "object" or "properties" in node:
        return node
    for branch in _schema_branches(node):
        if branch.get("type") == "object" or "properties" in branch:
            return branch
    return None


def _schema_array_branch(node):
    if not isinstance(node, dict):
        return None
    if node.get("type") == "array" or "items" in node:
        return node
    for branch in _schema_branches(node):
        if branch.get("type") == "array" or "items" in branch:
            return branch
    return None


def schema_subschema_for(schema: dict, path: str):
    """Subschema a flattened key path resolves to, or None.

    Follows explicit properties/items declarations ([N] list steps map
    to items); anyOf/oneOf object/array branches resolve by the needed
    kind. Wildcards (additionalProperties/patternProperties), $refs and
    boolean schemas never resolve: B1 needs an explicit path AND type.
    """
    segments = []
    for part in path.split("."):
        name, _, brackets = part.partition("[")
        segments.append(name)
        segments.extend(f"[{piece}" for piece in brackets.split("[") if piece)
    current = schema
    for segment in segments:
        if segment.startswith("["):
            current = _schema_array_branch(current)
            if current is None or "items" not in current:
                return None
            current = current["items"]
            continue
        current = _schema_object_branch(current)
        if current is None:
            return None
        properties = current.get("properties") or {}
        if segment not in properties:
            return None
        current = properties[segment]
    return current


def json_value_type(value) -> str:
    """JSON type name of one value, mirroring the strict validator.

    Boolean precedes integer (True is not an integer here); floats
    are number even when integral, exactly like
    json_schema._type_name (pinned by
    test_json_value_type_matches_validator). Unreachable values for
    JSON documents report "unknown" and match nothing.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    return "unknown"


def json_value_matches_type(value, want: tuple) -> bool:
    """Whether a value satisfies a declared effective type set.

    Set membership plus the one JSON numeric subsumption (an
    integer value satisfies a number declaration), mirroring the
    strict validator's per-type check. Branch-counting (oneOf
    exactness) stays the validator's job; the shipped schema uses
    only anyOf, where union membership is exact.
    """
    found = json_value_type(value)
    if found in want:
        return True
    return found == "integer" and "number" in want


def schema_effective_types(node) -> tuple:
    """Normalized JSON type set of a subschema, () when untyped.

    Inferred from type, anyOf/oneOf branches, enum value types and
    const. Nodes with none of those (plain {}, $refs, boolean
    schemas) carry no type.
    """
    if not isinstance(node, dict):
        return ()
    found = set()
    todo = [node]
    while todo:
        current = todo.pop()
        declared = current.get("type")
        if isinstance(declared, str):
            found.add(declared)
        elif isinstance(declared, list):
            found.update(item for item in declared if isinstance(item, str))
        enum = current.get("enum")
        if isinstance(enum, list):
            found.update(json_value_type(item) for item in enum)
        if "const" in current:
            found.add(json_value_type(current["const"]))
        for key in ("anyOf", "oneOf"):
            branches = current.get(key)
            if isinstance(branches, list):
                todo.extend(
                    branch for branch in branches if isinstance(branch, dict)
                )
    found.discard("unknown")
    return tuple(sorted(found))


def schema_allows_new_key(path: str, schema072: dict, schema071=None) -> tuple:
    """Whether a new-only structural key passes B1 from the schemas.

    Passes only when the v0.7.2 schema declares the path with a
    non-empty type and the v0.7.1 schema (None when the tag never
    shipped the file) does not declare it with a different type.
    Returns (allowed, reason).
    """
    node072 = schema_subschema_for(schema072, path)
    if node072 is None:
        return False, "undeclared in v0.7.2 schema"
    if not schema_effective_types(node072):
        return False, "declaration without a type"
    if schema071 is None:
        return True, "new in v0.7.2 schema"
    node071 = schema_subschema_for(schema071, path)
    if node071 is None:
        return True, "new in v0.7.2 schema"
    types072 = schema_effective_types(node072)
    types071 = schema_effective_types(node071)
    if types071 != types072:
        return False, f"type change v0.7.1 {types071} vs v0.7.2 {types072}"
    return True, "same type in both schemas"


# B1 reason vocabularies: flattened paths of count-maps keyed by reason
# labels. Leaves compare by vocabulary membership (mechanical sets from the
# producer's enums/tables), never by per-capture occurrence: a reason that
# fires on capture timing in one run is not a removal. Map nodes are exempt
# from occurrence comparison for the same reason (populated-or-not is
# timing); the strict schema, which runs first, still requires every node
# and types every map shape, so nothing structural goes unguarded.
REASON_MAP_PREFIXES = frozenset(
    [
        "modules[0].unbound_use.reasons",
        "modules[0].departed_use.entries.coverage.unknown",
        "modules[0].departed_use.entries.observation",
        "modules[0].departed_use.semantics.labels",
        "modules[0].departed_use.instances.reasons",
        "modules[0].departed_use.instances.loss_reasons",
        "observation.native_witnesses.unbound_reasons",
    ]
)
# Dynamic reason leaves carry capture values (clock ticks) and have no finite
# vocabulary; both sides' nodes and leaves under these maps are not compared.
DYNAMIC_LEAF_PREFIXES = frozenset(
    [
        "modules[0].departed_use.mapping.reasons",
    ]
)
VOCABULARIES_MANIFEST = SCRIPT_DIR / "upgrade-reason-vocabularies.json"


def load_reason_vocabularies(path=None):
    """Load committed reason-label sets; fail closed on any problem.

    Returns (vocabularies, error): vocabularies maps era -> map prefix ->
    label list when error is "". Unknown eras, missing maps, extra maps and
    non-string labels all refuse: the gate must not run B1 on a vocabulary
    it cannot account for exactly.
    """
    manifest = Path(path) if path is not None else VOCABULARIES_MANIFEST
    try:
        data = json.loads(manifest.read_text())
    except (OSError, ValueError) as exc:
        return None, f"refused: reason vocabularies unreadable: {exc}"
    if not isinstance(data, dict):
        return None, "refused: reason vocabularies root is not an object"
    expected = set(REASON_MAP_PREFIXES)
    for era in ("v071", "v072"):
        vocab = data.get(era)
        if not isinstance(vocab, dict) or set(vocab) != expected:
            return None, f"refused: reason vocabularies {era} map mismatch"
        for prefix, labels in vocab.items():
            if not isinstance(labels, list) or not all(
                isinstance(label, str) for label in labels
            ):
                return None, f"refused: reason vocabularies {era}.{prefix} not string list"
    return {"v071": data["v071"], "v072": data["v072"]}, ""


def vocab_removed_labels(v071, v072) -> set:
    """Reasons present in the v0.7.1 registry but absent from v0.7.2's.

    Capture-independent: compares the mechanically derived vocabularies,
    never per-capture occurrences. A removal fails whether or not any
    capture exercised the reason. Returns flattened "map.label" paths.
    """
    removed = set()
    for prefix, labels in v071.items():
        for label in labels:
            if label not in v072.get(prefix, ()):
                removed.add(f"{prefix}.{label}")
    return removed


def split_reason_keys(keys):
    """Partition flattened paths into structural paths and reason leaves.

    Returns (structural, leaves) where leaves holds (map prefix, label)
    for static-map leaves. Reason-map nodes and dynamic-map subtrees are
    dropped from both sides: their occurrence is per-capture timing.
    """
    structural = set()
    leaves = []
    for path in keys:
        kind = None
        for prefix in DYNAMIC_LEAF_PREFIXES:
            if path == prefix or path.startswith(prefix + "."):
                kind = "dynamic"
                break
        if kind is None:
            for prefix in REASON_MAP_PREFIXES:
                if path == prefix:
                    kind = "node"
                    break
                if path.startswith(prefix + "."):
                    kind = ("leaf", prefix, path[len(prefix) + 1:])
                    break
        if kind is None:
            structural.add(path)
        elif kind != "node" and kind != "dynamic":
            leaves.append((kind[1], kind[2]))
    return structural, leaves


B3_FIELDS = (
    "pid_descendant_gaps_admitted",
    "member_stop_attached",
    "member_stop_unattached",
)
# The four v0.7.2 profile evidence fields the gate names: optional in
# the accepted contract, coupled by dependentRequired (any one present
# requires the other three).
B3_COUPLED_FIELDS = frozenset(B3_FIELDS) | {"coverage_retired_slots"}
BREAKING = ["departed_use", "live_joint_feed_absent", "profile_evidence_fields"]
LIVE_JOINT_REASON = "live_joint_feed_absent"
PROFILE_TEST_WINDOW = "2026-01-01T00:00:00Z..2026-01-01T00:00:01Z (capture wall clock)"
PROFILE_INPUT_NOTE = (
    "profile input: mechanisms are capture-global, without caller, usage-edge or key linkage"
)
PROFILE_FIXTURE = ROOT / "tests/fixtures/upgrade/v071-observed-profile.json"


class GateFailure(Exception):
    """One typed gate check failed; the result has already been recorded."""


def initial_result() -> dict:
    return {
        "gate": 6,
        "status": "fail",
        "checks": {},
        "breaking": list(BREAKING),
        "notes": {},
        "fail_reason": "",
    }


def check(result: dict, name: str, ok: bool, detail: str = "") -> None:
    result["checks"][name] = {"pass": bool(ok), "detail": detail}
    if not ok:
        result["fail_reason"] = f"{name}: {detail}"
        raise GateFailure(result["fail_reason"])


def run(args, timeout=120, **kw):
    """Run a command, converting timeout/exec failure into a typed result."""
    try:
        return subprocess.run(
            args, capture_output=True, text=True, timeout=timeout, **kw
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            args, 124, stdout="", stderr=f"timeout after {timeout} seconds"
        )
    except OSError as exc:
        return subprocess.CompletedProcess(
            args, 127, stdout="", stderr=f"exec failed: {exc}"
        )


def flatten_keys(value, path=""):
    """Yield key paths, uniting keys from every dict element of a list.

    List positions are normalized to ``[0]`` because the contract sets
    describe the shape of homogeneous rows, not row identities. Looking at
    every element matters: a key appearing first in modules[1] is still a
    schema-shape delta.
    """
    if isinstance(value, dict):
        for key, child in value.items():
            here = f"{path}.{key}" if path else key
            yield here
            yield from flatten_keys(child, here)
    elif isinstance(value, list):
        for row in value:
            if not isinstance(row, dict):
                continue
            for key, child in row.items():
                here = f"{path}[0].{key}" if path else f"[0].{key}"
                yield here
                yield from flatten_keys(child, here)


def flatten_values(value, path="", into=None):
    """Map every flattened key path to its value occurrences.

    Mirrors flatten_keys traversal exactly (same paths, [0]-normalized
    across every list element); each path maps to the list of values
    found there, so multi-occurrence paths check every element.
    """
    if into is None:
        into = {}
    if isinstance(value, dict):
        for key, child in value.items():
            here = f"{path}.{key}" if path else key
            into.setdefault(here, []).append(child)
            flatten_values(child, here, into)
    elif isinstance(value, list):
        for row in value:
            if not isinstance(row, dict):
                continue
            for key, child in row.items():
                here = f"{path}[0].{key}" if path else f"[0].{key}"
                into.setdefault(here, []).append(child)
                flatten_values(child, here, into)
    return into


def evaluate_b1_delta(old_keys, new_keys, vocabularies, schema072,
                    schema071=None, *, new_values) -> dict:
    """Evaluate the typed B1 key delta in both directions.

    Structural paths compare by occurrence, gated by the candidate
    schema in both directions; new-only structural keys pass only
    from the shipped v0.7.2 schema (declared path and type, no v0.7.1
    type conflict), never from a pinned list; every value at a
    new-only path must additionally match the declared type at exact
    value-type level (branch exactness stays delegated to the strict
    validator, which runs first). An old-only path the schema still
    declares is occurrence absence, not removal. Reason leaves
    compare by vocabulary membership. An old leaf outside the v0.7.2
    vocabulary is a removal when v0.7.1 has it, else unknown (forged
    input or a derivation gap: fails closed, never silently passes).
    A new leaf outside the v0.7.2 vocabulary is unexpected.
    Timing-only absence passes silently. new_values must cover every
    consulted path (fail closed on a programmer-skipped map, never
    silently uncompared).
    """
    old_struct, old_leaves = split_reason_keys(set(old_keys))
    new_struct, new_leaves = split_reason_keys(set(new_keys))
    # Removed is a schema check: an old-only path counts only when the
    # candidate schema no longer declares it. A path the schema still
    # allows but this run omits (an occurrence-driven optional subtree)
    # is not removal; loss itself is caught attribution-aware by the
    # usage_totals check. The v0.7.1 schema leg stays vacuous (no tag
    # file); only the candidate declaration decides here.
    removed = set()
    for path in sorted(old_struct - new_struct):
        allowed, _ = schema_allows_new_key(path, schema072, None)
        if not allowed:
            removed.add(path)
    removed_unknown = set()
    old_vocab = vocabularies.get("v071", {})
    new_vocab = vocabularies.get("v072", {})
    for prefix, label in old_leaves:
        if label in new_vocab.get(prefix, ()):
            continue
        path = f"{prefix}.{label}"
        if label in old_vocab.get(prefix, ()):
            removed.add(path)
        else:
            removed_unknown.add(path)
    added = sorted(new_struct - old_struct)
    missing_values = [path for path in added if path not in new_values]
    if missing_values:
        raise ValueError(
            f"B1 values map skips consulted paths: {missing_values}"
        )
    unexpected = set()
    for path in added:
        allowed, reason = schema_allows_new_key(path, schema072, schema071)
        if not allowed:
            unexpected.add(f"{path} [{reason}]")
            continue
        node = schema_subschema_for(schema072, path)
        want = schema_effective_types(node)
        for value in new_values[path]:
            if not json_value_matches_type(value, want):
                unexpected.add(
                    f"{path} [value {json_value_type(value)} vs "
                    f"declared {','.join(want)}]"
                )
                break
    for prefix, label in new_leaves:
        if label not in new_vocab.get(prefix, ()):
            unexpected.add(f"{prefix}.{label}")
    return {
        "removed": removed,
        "removed_unknown": removed_unknown,
        "unexpected": unexpected,
        "missing_b1": set(B1_KEYS) - set(new_keys),
    }


OBSERVED_LABEL = "observed"

# Canonical exact counted-edge shape (allowlist, not a checklist): the
# entries keys the producer always emits (src/inventory/mod.rs
# edge_json/coverage_json) with the value/type rule each carries on an
# exact edge. The key sets equal the shipped schema's required sets
# (docs/schema/inventory-v1.schema.json, additionalProperties false at
# both levels; pinned by test_exact_shape_matches_shipped_schema). A
# count is exact only when the whole edge object matches this shape
# key-for-key with every rule satisfied; any extra, missing or
# off-rule key is unmeasured with the first mismatch named.
EXACT_EDGE_CAP = 18446744073709551615
EXACT_ENTRIES_KEYS = frozenset({
    "cap", "count", "coverage", "first_seen_ns", "in_flight",
    "last_seen_ns", "observation", "saturated",
})
EXACT_COVERAGE_KEYS = frozenset({
    "detail", "first_ns", "lossy", "reason", "since_ns", "state",
    "until_ns",
})

BEFORE_ADMISSION_WINDOW_S = 5.0


def ledger_dir_for(output: Path) -> Path:
    """Ledger directory paired with one churn capture report."""
    return output.parent / f"churn-ledger-{output.stem}"


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_num(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _ledger_record_error(path: Path, record, expected_index: int,
                         crashed: bool) -> str:
    name = path.name
    if not isinstance(record, dict):
        return f"{name} is not an object"
    if record.get("ledger_version") != workload.LEDGER_VERSION:
        return f"{name} has wrong ledger_version"
    if record.get("index") != expected_index:
        return f"{name} carries index {record.get('index')}"
    pid = record.get("pid")
    if not _is_int(pid) or pid <= 0:
        return f"{name} has untyped pid"
    if not _is_num(record.get("start_mono")):
        return f"{name} has untyped start_mono"
    if not _is_num(record.get("start_wall")):
        return f"{name} has untyped start_wall"
    if crashed:
        if record.get("digests_completed") is not None:
            return f"{name} crashed yet claims digests"
        if not _is_int(record.get("exit_code")) or record.get("exit_code") == 0:
            return f"{name} crashed yet claims exit 0"
    else:
        if record.get("digests_completed") != workload.CHILD_DIGESTS:
            return f"{name} has wrong digests_completed"
        if record.get("exit_code") != 0:
            return f"{name} completed yet claims a nonzero exit"
    if record.get("calls_per_digest") != workload.CALLS_PER_DIGEST:
        return f"{name} has wrong calls_per_digest"
    return ""


def validate_ledger(ledger_dir, side: str) -> tuple:
    """Validate one workload ground-truth ledger; fail closed.

    The ledger is missing, incomplete, or short unless every check
    passes: final + attach records present and typed, workload scale
    (child_count == CHILD_COUNT), every spawned child completed or
    crashed, every claimed record file present and typed, and
    completed == CHILD_COUNT. Returns (ok, payload, detail) where the
    payload carries the completed children and the capture attach time.
    """
    ledger_dir = Path(ledger_dir)
    if not ledger_dir.is_dir():
        return False, {}, f"{side} ledger missing: {ledger_dir}"
    try:
        final = json.loads((ledger_dir / "final.json").read_text())
    except (OSError, ValueError) as exc:
        return False, {}, f"{side} ledger final record missing: {exc}"
    if not isinstance(final, dict):
        return False, {}, f"{side} ledger final record is not an object"
    if final.get("ledger_version") != workload.LEDGER_VERSION:
        return False, {}, f"{side} ledger final record has wrong version"
    child_count = final.get("child_count")
    if child_count != workload.CHILD_COUNT:
        return False, {}, (
            f"{side} ledger scale: child_count={child_count} "
            f"expected={workload.CHILD_COUNT}"
        )
    if final.get("spawned") != child_count:
        return False, {}, (
            f"{side} ledger spawned/final cross-check: "
            f"spawned={final.get('spawned')} child_count={child_count}"
        )
    children = final.get("children")
    if (
        not isinstance(children, list)
        or any(not _is_int(index) for index in children)
        or len(set(children)) != len(children)
    ):
        return False, {}, f"{side} ledger final children are untyped"
    crashed = final.get("crashed")
    if not isinstance(crashed, list) or any(
        not isinstance(row, dict)
        or not _is_int(row.get("index"))
        or not _is_int(row.get("pid"))
        or not _is_int(row.get("exit_code"))
        or row.get("exit_code") == 0
        for row in crashed
    ):
        return False, {}, f"{side} ledger final crashed list is untyped"
    crashed_indexes = {row["index"] for row in crashed}
    if set(children) & crashed_indexes:
        return False, {}, f"{side} ledger completed/crashed overlap"
    if final.get("completed") != len(children):
        return False, {}, (
            f"{side} ledger completed cross-check: "
            f"completed={final.get('completed')} files={len(children)}"
        )
    if len(children) + len(crashed) != child_count:
        unrecorded = sorted(
            set(range(child_count)) - set(children) - crashed_indexes
        )
        return False, {}, (
            f"{side} ledger shortfall: completed={len(children)} "
            f"expected={child_count} unrecorded={unrecorded}"
        )
    if set(children) | crashed_indexes != set(range(child_count)):
        return False, {}, (
            f"{side} ledger index set is not 0..{child_count - 1}: "
            f"children={sorted(children)} "
            f"crashed={sorted(crashed_indexes)}"
        )
    seen_pids = set()
    for index in children:
        path = ledger_dir / f"child-{index:02d}.json"
        if not path.is_file():
            return False, {}, f"{side} ledger incomplete: {path.name} absent"
        try:
            record = json.loads(path.read_text())
        except ValueError as exc:
            return False, {}, f"{side} ledger {path.name} unreadable: {exc}"
        error = _ledger_record_error(path, record, index, crashed=False)
        if error:
            return False, {}, f"{side} ledger {error}"
        if record["pid"] in seen_pids:
            return False, {}, f"{side} ledger duplicate pid {record['pid']}"
        seen_pids.add(record["pid"])
    for row in crashed:
        path = ledger_dir / f"child-{row['index']:02d}.json"
        if not path.is_file():
            return False, {}, f"{side} ledger incomplete: {path.name} absent"
        try:
            record = json.loads(path.read_text())
        except ValueError as exc:
            return False, {}, f"{side} ledger {path.name} unreadable: {exc}"
        error = _ledger_record_error(path, record, row["index"], crashed=True)
        if error:
            return False, {}, f"{side} ledger {error}"
        if record.get("exit_code") != row["exit_code"]:
            return False, {}, (
                f"{side} ledger {path.name} exit/final cross-check"
            )
        if record["pid"] in seen_pids:
            return False, {}, f"{side} ledger duplicate pid {record['pid']}"
        seen_pids.add(record["pid"])
    try:
        attach = json.loads((ledger_dir / "attach.json").read_text())
    except (OSError, ValueError) as exc:
        return False, {}, f"{side} ledger capture attach missing: {exc}"
    if not isinstance(attach, dict) or not _is_num(attach.get("attach_mono")):
        return False, {}, f"{side} ledger capture attach is untyped"
    if crashed:
        names = " ".join(
            f"#{row['index']} pid={row['pid']} exit={row['exit_code']}"
            for row in sorted(crashed, key=lambda row: row["index"])
        )
        return False, {}, (
            f"{side} ledger shortfall: completed={len(children)} "
            f"expected={child_count} crashed={names}"
        )
    records = [
        json.loads((ledger_dir / f"child-{index:02d}.json").read_text())
        for index in children
    ]
    return True, {
        "children": sorted(records, key=lambda record: record["index"]),
        "attach_mono": attach["attach_mono"],
    }, (
        f"{side} ledger: {len(children)}/{child_count} children, "
        f"attach_mono={attach['attach_mono']}"
    )


def before_admission_set(children: list, attach_mono: float) -> set:
    """Ledger indexes born before the observer could admit them.

    RULE: a child born less than BEFORE_ADMISSION_WINDOW_S (5.0s) after
    observer attach is classified 'before admission'. Both builds apply
    this same rule to their own ledger; the index sets must match, so a
    pre-admission child is never counted as loss in one build and noise
    in the other. The churn workload spaces births after attach + 5s,
    so the live set is empty by construction.
    """
    return {
        child["index"]
        for child in children
        if child["start_mono"] - attach_mono < BEFORE_ADMISSION_WINDOW_S
    }


def child_account_tier(document: dict, pid: int) -> str:
    """Identity tier of one ledger child: row, folded, gap or absent.

    Tiers are identity only; usage measurement is the separate
    child_usage axis. Precedence row > folded > gap: a pid present
    both as a live row and a fold is a row.
    """
    for caller in document.get("callers", []):
        if isinstance(caller, dict) and caller.get("pid") == pid:
            return "row"
    for module in document.get("modules", []):
        departed = (module or {}).get("departed_use") or {}
        for identity in departed.get("identities", []) or []:
            if isinstance(identity, dict) and identity.get("pid") == pid:
                return "folded"
    for gap in document.get("gaps", []):
        if isinstance(gap, dict) and gap.get("pid") == pid:
            return "gap"
    return "absent"


def _exact_int(value) -> bool:
    """True for a genuine JSON integer (never bool, float or null)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _shape_reason(level: str, actual: dict, allowed: frozenset) -> str:
    """First key mismatch of one shape level: missing before extra."""
    missing = sorted(set(allowed) - set(actual))
    if missing:
        return f"{level}.{missing[0]}"
    extra = sorted(set(actual) - set(allowed))
    return f"{level}.{extra[0]}"


def child_usage(document: dict, pid: int, tier: str,
               post_stop=False) -> tuple:
    """Usage of one ledger child: (measured, count or None, reason).

    THE single definition of measured: a per-child usage record with
    an exact count whose source is that child. A row measures only
    with exactly one edge whose whole entries object matches the
    canonical exact shape (EXACT_ENTRIES_KEYS/EXACT_COVERAGE_KEYS)
    key-for-key: no extra or missing key, and every key carrying its
    exact value or exact type (count an integer 1 <= count < cap;
    cap exactly EXACT_EDGE_CAP; saturated/in_flight/lossy False;
    first/last-seen integer nanoseconds, ordered; observation
    observed; coverage counted with integer since_ns and null
    until/first/reason/detail), read post-stop. reason is None when
    measured, else the typed first mismatch (entries.<key>,
    entries.coverage.<key>, post_stop, edges, or tier:<tier>).
    Folds carry no per-child usage record (folded identities and
    folded instances carry identity only; the departed aggregate is
    shared, never per-child), so folded children are always
    unmeasured, as are gaps and absent children. Unknown usage is
    never a comparison value. Every comparison reads only this
    function (pinned by test_measured_reads_live_in_one_function,
    and this function reads only canonical keys per
    test_child_usage_reads_only_canonical_keys). post_stop defaults
    False (fail closed); run_gate passes True because its captures
    run to completion before reports are read.
    """
    if not post_stop:
        return False, None, "post_stop"
    if tier == "row":
        row_id = None
        for caller in document.get("callers", []):
            if isinstance(caller, dict) and caller.get("pid") == pid:
                row_id = caller.get("id")
                break
        edges = [
            item for item in document.get("edges", [])
            if isinstance(item, dict) and item.get("caller") == row_id
        ]
        if len(edges) != 1:
            return False, None, "edges"
        entries = edges[0].get("entries")
        if not isinstance(entries, dict):
            return False, None, "entries"
        if set(entries) != EXACT_ENTRIES_KEYS:
            return False, None, _shape_reason(
                "entries", entries, EXACT_ENTRIES_KEYS)
        count = entries.get("count")
        if not _exact_int(count) or count < 1 or count >= EXACT_EDGE_CAP:
            return False, None, "entries.count"
        cap = entries.get("cap")
        if cap != EXACT_EDGE_CAP:
            return False, None, "entries.cap"
        saturated = entries.get("saturated")
        if saturated is not False:
            return False, None, "entries.saturated"
        first_seen = entries.get("first_seen_ns")
        if not _exact_int(first_seen) or first_seen < 0:
            return False, None, "entries.first_seen_ns"
        last_seen = entries.get("last_seen_ns")
        if not _exact_int(last_seen) or last_seen < 0:
            return False, None, "entries.last_seen_ns"
        if first_seen > last_seen:
            return False, None, "entries.first_seen_ns"
        in_flight = entries.get("in_flight")
        if in_flight is not False:
            return False, None, "entries.in_flight"
        observation = entries.get("observation")
        if observation != OBSERVED_LABEL:
            return False, None, "entries.observation"
        coverage = entries.get("coverage")
        if not isinstance(coverage, dict):
            return False, None, "entries.coverage"
        if set(coverage) != EXACT_COVERAGE_KEYS:
            return False, None, _shape_reason(
                "entries.coverage", coverage, EXACT_COVERAGE_KEYS)
        state = coverage.get("state")
        if state != "counted":
            return False, None, "entries.coverage.state"
        since_ns = coverage.get("since_ns")
        if not _exact_int(since_ns) or since_ns < 0:
            return False, None, "entries.coverage.since_ns"
        until_ns = coverage.get("until_ns")
        if until_ns is not None:
            return False, None, "entries.coverage.until_ns"
        first_ns = coverage.get("first_ns")
        if first_ns is not None:
            return False, None, "entries.coverage.first_ns"
        lossy = coverage.get("lossy")
        if lossy is not False:
            return False, None, "entries.coverage.lossy"
        reason = coverage.get("reason")
        if reason is not None:
            return False, None, "entries.coverage.reason"
        detail = coverage.get("detail")
        if detail is not None:
            return False, None, "entries.coverage.detail"
        return True, count, None
    # No per-child fold record exists in the product; a shared
    # aggregate (counted, witnessed or watched) never proves an
    # individual child.
    if tier == "folded":
        return False, None, "tier:folded"
    return False, None, f"tier:{tier}"


def folded_unmeasured_count(document: dict, children: list) -> int:
    """Ledger children folded with no usage count in one build report.

    Every folded child is unmeasured by construction (see
    child_usage), so this counts the folded tier.
    """
    return sum(
        1
        for child in children
        if child_account_tier(document, child["pid"]) == "folded"
    )


def _usage_desc(tier: str, measured: bool, count) -> str:
    if tier == "absent":
        return "absent"
    if not measured:
        return f"{tier}-unknown"
    if count is None:
        return f"{tier}-measured"
    return f"{tier}-measured({count})"


def _usage_count(value) -> int:
    """One observed-use count: genuine JSON integers only, else 0."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return 0


def report_usage_totals(document: dict) -> dict:
    """Observed-use accounting for one report: attributed row counts +
    departed-counted aggregate + unbound entries (missing/non-integer
    reads 0; the strict validator ahead of this already typed them).

    Raw accounting on purpose, independent of measured-ness: rows the
    observer could not attribute still carry their counts here, so a
    shortfall against the other build means use vanished somewhere,
    not merely unattributed.
    """
    attributed = 0
    for edge in document.get("edges", []):
        if not isinstance(edge, dict):
            continue
        entries = edge.get("entries", {})
        if isinstance(entries, dict):
            attributed += _usage_count(entries.get("count"))
    departed = 0
    unbound = 0
    for module in document.get("modules", []):
        if not isinstance(module, dict):
            continue
        departed_section = module.get("departed_use", {})
        if isinstance(departed_section, dict):
            entries = departed_section.get("entries", {})
            if isinstance(entries, dict):
                departed += _usage_count(entries.get("count"))
        unbound_section = module.get("unbound_use", {})
        if isinstance(unbound_section, dict):
            unbound += _usage_count(unbound_section.get("entries"))
    return {
        "attributed": attributed,
        "departed": departed,
        "unbound": unbound,
        "total": attributed + departed + unbound,
    }


def admission_parity(old: dict, new: dict, old_ledger: dict,
                     new_ledger: dict, post_stop=False) -> tuple:
    """Ledger-grounded admission parity: regressions fail, blindness notes.

    Per ledger child: old measured + new measured passes (counts
    compare at the both-measured total, tolerant to per-child jitter);
    old measured + new unknown is a REGRESSION; old unknown is not
    comparable and records a typed baseline-unmeasured note with the
    new build's accounting, never a pass reason by itself. The new
    build must account every child (absent fails). Before-admission
    index sets must match. post_stop attests both reports are final
    post-capture renders (no report field marks it; the gate only
    reads completed captures); False unmeasures every child.
    Returns (ok, detail, extra) where extra carries the notes, the
    per-build folded-unmeasured counts and the both-measured entry
    totals.
    """
    old_children = old_ledger["children"]
    new_children = new_ledger["children"]
    old_before = before_admission_set(old_children, old_ledger["attach_mono"])
    new_before = before_admission_set(new_children, new_ledger["attach_mono"])
    if old_before != new_before:
        return False, (
            f"before-admission sets differ: "
            f"old_only={sorted(old_before - new_before)} "
            f"new_only={sorted(new_before - old_before)}"
        ), {}
    regressions = []
    unaccounted = []
    notes = []
    old_counts: dict = {}
    new_counts: dict = {}
    unmeasured_reasons: dict = {}
    for old_child, new_child in zip(old_children, new_children):
        index = old_child["index"]
        old_tier = child_account_tier(old, old_child["pid"])
        new_tier = child_account_tier(new, new_child["pid"])
        old_measured, old_count, old_why = child_usage(
            old, old_child["pid"], old_tier, post_stop=post_stop)
        new_measured, new_count, new_why = child_usage(
            new, new_child["pid"], new_tier, post_stop=post_stop)
        if not old_measured or not new_measured:
            unmeasured_reasons[index] = {
                "old": old_why, "new": new_why}
        if old_count is not None:
            old_counts[index] = old_count
        if new_count is not None:
            new_counts[index] = new_count
        old_desc = _usage_desc(old_tier, old_measured, old_count)
        new_desc = _usage_desc(new_tier, new_measured, new_count)
        if new_tier == "absent":
            if old_measured:
                regressions.append(
                    f"regression #{index}: old {old_desc} but new "
                    f"absent (usage lost)"
                )
            else:
                unaccounted.append(
                    f"new unaccounted #{index}: new absent "
                    f"(old {old_desc})"
                )
        elif old_measured and not new_measured:
            regressions.append(
                f"regression #{index}: old {old_desc} but new "
                f"{new_desc} (usage lost)"
            )
        elif not old_measured:
            notes.append(
                f"baseline-unmeasured #{index}: old {old_desc}; "
                f"new {new_desc}"
            )
    folded = {
        "old": folded_unmeasured_count(old, old_children),
        "new": folded_unmeasured_count(new, new_children),
    }
    both = sorted(set(old_counts) & set(new_counts))
    old_total = sum(old_counts[index] for index in both)
    new_total = sum(new_counts[index] for index in both)
    extra = {
        "baseline_unmeasured": notes,
        "folded_unmeasured": folded,
        "both_measured": both,
        "entry_totals": {"old": old_total, "new": new_total},
        "unmeasured_reasons": unmeasured_reasons,
    }
    folded_detail = (
        f"folded-unmeasured old={folded['old']} new={folded['new']}"
    )
    failures = regressions + unaccounted
    if failures:
        return False, f"{'; '.join(failures)}; {folded_detail}", extra
    if not both:
        return False, (
            "no both-measured children: neither build measured usage "
            f"on any ledger child (entries vacuous); {folded_detail}; "
            f"baseline-unmeasured notes={len(notes)}"
        ), extra
    if new_total != old_total:
        direction = "shortfall" if new_total < old_total else "overcount"
        return False, (
            f"entry {direction} over both-measured children: "
            f"old={old_total} new={new_total} children={both}; "
            f"{folded_detail}"
        ), extra
    return True, (
        f"no regressions; both-measured {len(both)}/{len(old_children)} "
        f"entries old={old_total} new={new_total}; {folded_detail}; "
        f"baseline-unmeasured notes={len(notes)}"
    ), extra


# New-only inventory gap labels the v0.7.2 breaking set declares: a new
# (subject, reason) pair in this set passes gap parity without an old-side
# occurrence. Empty: the B1 departed_use fold removes gap rows (exited
# callers fold instead of gapping); it declares no new gap labels.
# Calibrated on the live report-compat pair; every addition needs typed
# live evidence from both builds, never a bare label.
B1_DECLARED_GAP_LABELS = frozenset()


def gap_subject_reason_counts(document: dict) -> dict:
    """{(subject, reason): repeats} over an inventory report's gap rows.

    Raises ValueError naming the first malformed row (fail closed):
    callers compare only typed multisets, never raw rows.
    """
    counts = {}
    gaps = document.get("gaps", [])
    if not isinstance(gaps, list):
        raise ValueError("gaps is not an array")
    for pos, row in enumerate(gaps):
        if not isinstance(row, dict):
            raise ValueError(f"gaps[{pos}] is not an object")
        subject = row.get("subject")
        reason = row.get("reason")
        repeats = row.get("repeats")
        if not isinstance(subject, str) or not subject:
            raise ValueError(
                f"gaps[{pos}].subject is not a nonempty string")
        if not isinstance(reason, str) or not reason:
            raise ValueError(
                f"gaps[{pos}].reason is not a nonempty string")
        if not _exact_int(repeats) or repeats < 1:
            raise ValueError(
                f"gaps[{pos}].repeats is not an integer >= 1")
        key = (subject, reason)
        counts[key] = counts.get(key, 0) + repeats
    return counts


def gap_parity(old: dict, new: dict, declared=B1_DECLARED_GAP_LABELS) -> tuple:
    """(ok, detail, extra): the new run files no gap loss the old run lacked.

    The new (subject, reason) multiset (repeats-expanded) must be
    covered by the old multiset plus the declared v0.7.2 labels: every
    new pair needs an old occurrence with at least as many repeats,
    unless the pair is declared. A new-only pair, or more repeats of
    a shared pair, fails naming the pair. Malformed gap rows refuse.
    """
    try:
        old_counts = gap_subject_reason_counts(old)
    except ValueError as exc:
        return False, f"old gaps untyped: {exc}", {}
    try:
        new_counts = gap_subject_reason_counts(new)
    except ValueError as exc:
        return False, f"new gaps untyped: {exc}", {}
    allowed = set(declared)
    excess = {}
    for pair in sorted(new_counts):
        if pair in allowed:
            continue
        over = new_counts[pair] - old_counts.get(pair, 0)
        if over > 0:
            excess[pair] = over
    extra = {
        "old_pairs": len(old_counts),
        "new_pairs": len(new_counts),
        "declared_pairs": sorted(allowed),
    }
    if excess:
        first = sorted(excess)[0]
        return False, (
            "new gap rows exceed old on "
            f"{len(excess)} (subject, reason) pairs; "
            f"first {first[0]!r} / {first[1]!r}: "
            f"new={new_counts[first]} old={old_counts.get(first, 0)}"
        ), extra
    return True, (
        f"new gap multiset covered by old ({len(new_counts)} pairs) "
        f"plus {len(allowed)} declared labels"
    ), extra


def key_exists(value, wanted: str) -> bool:
    """True when typed JSON contains a key exactly named ``wanted``."""
    if isinstance(value, dict):
        return any(
            key == wanted or key_exists(child, wanted)
            for key, child in value.items()
        )
    if isinstance(value, list):
        return any(key_exists(child, wanted) for child in value)
    return False


def schema_reason_has(schema: dict, reason: str) -> bool:
    enum = schema.get("properties", {}).get("reason", {}).get("enum", [])
    return reason in enum


def cbom_properties(document: dict) -> dict:
    """Metadata properties as one typed name -> value mapping."""
    props = {}
    for row in document.get("metadata", {}).get("properties", []):
        if not isinstance(row, dict):
            continue
        name = row.get("name")
        value = row.get("value")
        if isinstance(name, str) and isinstance(value, str):
            props[name] = value
    return props


def diff_zero_same(document: dict) -> bool:
    """True only for a typed diff document with both change lists empty."""
    return (
        not artifact_validation.diff_errors(document)
        and document.get("application_changes") == []
        and document.get("module_path_changes") == []
    )


def cbom_live_joint_rendered(document: dict) -> bool:
    """True when cbom renders the exact injected object-observation reason."""
    return (
        cbom_properties(document).get("p11scope:object_observations")
        == f"partial ({LIVE_JOINT_REASON})"
    )


def profile_window(document: dict) -> str:
    """The typed capture window a cbom conversion must preserve."""
    capture = document.get("capture", {})
    start = capture.get("start")
    end = capture.get("end")
    if isinstance(start, str) and isinstance(end, str) and start and end:
        return f"{start}..{end} (capture wall clock)"
    return ""


def cbom_profile_markers_present(document: dict, window: str = PROFILE_TEST_WINDOW) -> bool:
    """True when the old-shaped profile's typed conversion markers flow through."""
    props = cbom_properties(document)
    return (
        props.get("p11scope:source_schema") == "p11scope/observed-profile/v3"
        and props.get("p11scope:window") == window
        and props.get("p11scope:profile_note") == PROFILE_INPUT_NOTE
    )


def profile_fixture_old_shape(document: dict) -> bool:
    """True only for a substantive v0.7.1 profile lacking the new evidence keys."""
    evidence = document.get("evidence", {})
    capture = document.get("capture", {})
    return (
        document.get("schema") == "p11scope/observed-profile/v3"
        and document.get("lane") == "profile"
        and capture.get("mode") == "profile"
        and bool(capture.get("modules"))
        and bool(document.get("functions"))
        and bool(document.get("mechanisms"))
        and evidence.get("completeness") == "COMPLETE"
        and all(key not in evidence for key in B3_COUPLED_FIELDS)
    )


def required_evidence(schema):
    req = set()
    evidence = schema.get("properties", {}).get("evidence", {})
    req.update(evidence.get("required", []))
    for clause in schema.get("allOf", []):
        # allOf entries nest required under then.properties.evidence
        # (profile lane) or properties.evidence.
        for container in (clause, clause.get("then", {})):
            props = container.get("properties", {}).get("evidence", {})
            req.update(props.get("required", []))
        for sub in clause.get("allOf", []):
            sub_props = sub.get("properties", {}).get("evidence", {})
            req.update(sub_props.get("required", []))
    return req


def then_required(schema):
    """The profile-lane then.required list (base set, four absent)."""
    for clause in schema.get("allOf", []):
        then = clause.get("then", {})
        props = then.get("properties", {}).get("evidence", {})
        if props.get("required"):
            return set(props["required"])
    return set()


def then_coupling(schema):
    """The profile-lane then dependentRequired map, sets normalized.

    Returns {field: {required others}} from the first then.evidence
    clause that carries it, else {}.
    """
    for clause in schema.get("allOf", []):
        then = clause.get("then", {})
        props = then.get("properties", {}).get("evidence", {})
        coupling = props.get("dependentRequired")
        if coupling:
            return {
                field: set(others) for field, others in coupling.items()
            }
    return {}


def fold_limitation_names(diff_schema: dict) -> set:
    """pre_fold* limitation codes pinned from the delivered diff schema.

    The family stem is fixed; the exact member names come only from the
    schema's limitations enum (no full-name literal lives here).
    """
    items = (
        diff_schema.get("properties", {}).get("limitations", {}).get("items", {})
    )
    return {
        name
        for name in items.get("enum", [])
        if isinstance(name, str) and name.startswith("pre_fold")
    }


def load_json_file(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: {exc}") from exc


def terminate_target(target: subprocess.Popen) -> None:
    target.terminate()
    try:
        target.wait(timeout=5)
    except subprocess.TimeoutExpired:
        target.kill()
        target.wait(timeout=5)


def find_provider_module() -> str | None:
    for candidate in (
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
    ):
        if Path(candidate).exists():
            return candidate
    return None


def object_observation_schema_names() -> list[str]:
    return [
        "docs/schema/inventory-v1-object-observations.schema.json",
        *(
            f"docs/schema/inventory-v1-object-observations-{version}.schema.json"
            for version in ("v2", "v3", "v4", "v5")
        ),
    ]


def load_object_observation_schemas(old_dir, new_dir) -> tuple[dict, dict]:
    """Era schema sets from delivered dirs (works on git-less hosts).

    Each dir carries the fixed layout (see extract-era-schema-dir.sh);
    results stay keyed by repo-relative name for stable messages.
    Missing/unreadable files and bad JSON propagate to the caller's
    typed check failure (fail closed).
    """
    names = object_observation_schema_names()
    old_schemas = {
        name: json.loads((Path(old_dir) / Path(name).name).read_text())
        for name in names
    }
    new_schemas = {
        name: json.loads((Path(new_dir) / Path(name).name).read_text())
        for name in names
    }
    return old_schemas, new_schemas


def load_profile_schemas(old_dir, new_dir) -> tuple[dict, dict]:
    """Old/new profile schemas from delivered era dirs (no git)."""
    old_prof = json.loads(
        (Path(old_dir) / "observed-profile-v3.schema.json").read_text()
    )
    new_prof = json.loads(
        (Path(new_dir) / "observed-profile-v3.schema.json").read_text()
    )
    return old_prof, new_prof


def sha256_of(path) -> str:
    """Hex digest of a delivered run input, for result auditability."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def generate_manifest(helper: Path, module: str, output: Path) -> str:
    """Generate the provider manifest needed for attested mechanism capture."""
    completed = run(
        [str(helper), "--module", module, "-o", str(output)],
        timeout=30,
    )
    if completed.returncode != 0 or not output.exists():
        return f"manifest generation rc={completed.returncode} stderr={completed.stderr[:300]}"
    return ""


PINS_MANIFEST = SCRIPT_DIR / "upgrade-artifact-pins.json"


def verify_artifact_pin(name: str, path: Path) -> str:
    """Check a consumed external artifact against the committed sha256 pins.

    Returns "" on match, else a typed refusal. Missing manifest entries,
    unreadable files and hash mismatches all refuse (fail closed).
    """
    try:
        manifest = json.loads(PINS_MANIFEST.read_text())
        want = manifest["artifacts"][name]["sha256"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return f"refused: artifact pin {name!r} unavailable: {exc}"
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        return f"refused: artifact {name!r} unreadable: {exc}"
    if digest != want:
        return f"refused: artifact {name!r} sha256 mismatch: got {digest}, want {want}"
    return ""


def output_owner_arguments(output: Path) -> list[str]:
    """Root handover arguments when the output directory belongs to a user."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        stat = output.parent.stat()
        if stat.st_uid != 0:
            return ["--output-owner", f"{stat.st_uid}:{stat.st_gid}"]
    return []


def generate_scan_report(binary: Path, output: Path, module: str) -> str:
    """Generate one churn-workload native inventory; empty string means success."""
    workload_path = SCRIPT_DIR / "upgrade-softhsm-workload.py"
    child_python = output.parent / "churn-child-python"
    ledger_dir = ledger_dir_for(output)
    try:
        ledger_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return f"ledger dir setup failed for {binary}: {exc}"
    try:
        target = subprocess.Popen(
            [sys.executable, str(workload_path), "--module", module, "--child-python", str(child_python),
             "--ledger-dir", str(ledger_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    except OSError as exc:
        return f"target exec failed for {binary}: {exc}"
    try:
        if target.stdout is None:
            return f"target stdout unavailable for {binary}"
        ready, _, _ = select.select([target.stdout], [], [], 10)
        if not ready:
            return f"target readiness timeout for {binary}"
        line = target.stdout.readline()
        if "ready" not in line:
            return f"target did not start for {binary}: {line[:200]}"
        cgroup = Path("/sys/fs/cgroup/p11scope-upgrade") / f"gate6-{os.getpid()}"
        try:
            cgroup.mkdir(parents=True, exist_ok=True)
            (cgroup / "cgroup.procs").write_text(str(target.pid))
            members = (cgroup / "cgroup.procs").read_text().split()
        except OSError as exc:
            return f"cgroup setup failed for {binary}: {exc}"
        if str(target.pid) not in members:
            return f"cgroup membership unverified for {binary} pid={target.pid}"
        try:
            (ledger_dir / "attach.json").write_text(json.dumps({
                "attach_mono": time.monotonic(),
                "capture_started_wall": time.time(),
            }))
        except OSError as exc:
            return f"ledger attach record failed for {binary}: {exc}"
        completed = run(
            [
                str(binary),
                "inventory",
                "--cgroup",
                str(cgroup),
                "--capture",
                "native",
                "--duration",
                "24s",
                "--manifest",
                str(output.parent / "softhsm-manifest.json"),
                "--json",
                "-o",
                str(output),
                *output_owner_arguments(output),
            ],
            timeout=60,
        )
        if completed.returncode != 0 or not output.exists():
            return (
                f"{binary} churn inventory rc={completed.returncode} "
                f"stderr={completed.stderr[:300]}"
            )
        try:
            document = load_json_file(output)
        except ValueError as exc:
            return f"{binary} report unreadable: {exc}"
        errors = artifact_validation.inventory_errors(document)
        if errors:
            return f"{binary} invalid churn inventory report: {errors[0]}"
        return ""
    finally:
        try:
            terminate_target(target)
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            for member in (cgroup / "cgroup.procs").read_text().split():
                try:
                    os.kill(int(member), signal.SIGKILL)
                except (OSError, ValueError):
                    pass
        except (OSError, NameError):
            pass
        try:
            cgroup.rmdir()
        except (OSError, NameError):
            pass


PROFILE_SCHEMA_ID = "p11scope/observed-profile/v3"
PROFILE_EXITS_COUNT = 1100
PROFILE_COMPLETE_PAIR = ("COMPLETE", "clean_proven")
PROFILE_COMPLETENESS_VALUES = frozenset({"COMPLETE", "PARTIAL"})
PROFILE_DETAIL_VALUES = frozenset({
    "clean_proven", "clean_but_unproven", "attribution_only",
    "concrete_gap",
})


# Strict schema for the gap_classes loss-class entries: each named
# class must be an object with exactly the LOSS_CLASS_KEYS keys, a
# string status inside its enum, and a unique string causes array.
# Mirrors the stable v0.7.1/current observed-profile-v3 gap_classes
# contract for the three loss classes; scalar leaves are out of scope
# by design. A frozen data table, never code: the closure scan
# exempts exactly this assignment.
LOSS_CLASS_SCHEMAS = {
    "observation": frozenset({"exact", "lossy"}),
    "attribution": frozenset({"attested", "withheld"}),
    "semantics": frozenset({"complete", "degraded", "not_applicable"}),
}
LOSS_CLASS_KEYS = frozenset({"status", "causes"})


def loss_classes_error(gap_classes: dict) -> str:
    """First loss-class schema violation, else "".

    Parses the three loss-class entries against LOSS_CLASS_SCHEMAS:
    unknown field, missing field, wrong type and unknown enum value
    each refuse with a typed message naming the class and rule.
    """
    for name, statuses in LOSS_CLASS_SCHEMAS.items():
        entry = gap_classes.get(name)
        if not isinstance(entry, dict):
            return f"gap_classes.{name} is not an object"
        keys = set(entry)
        if keys != LOSS_CLASS_KEYS:
            missing = sorted(LOSS_CLASS_KEYS - keys)
            if missing:
                return f"gap_classes.{name} is missing {missing}"
            extra = sorted(keys - LOSS_CLASS_KEYS)
            return f"gap_classes.{name} has unknown fields {extra}"
        status = entry["status"]
        if not isinstance(status, str):
            return f"gap_classes.{name}.status is not a string"
        if status not in statuses:
            return (f"gap_classes.{name}.status {status!r} is not in "
                    f"{sorted(statuses)}")
        causes = entry["causes"]
        if not isinstance(causes, list):
            return f"gap_classes.{name}.causes is not an array"
        if any(not isinstance(item, str) for item in causes):
            return f"gap_classes.{name}.causes has a non-string cause"
        if len(set(causes)) != len(causes):
            return f"gap_classes.{name}.causes has duplicate causes"
    return ""


def profile_report_shape_error(document: dict) -> str:
    """First typed-shape mismatch of an observed-profile doc, else "".

    Reads only envelope keys (never counts): the F2 compare below
    owns every count and cause read. Both sides parse their
    loss-class entries through LOSS_CLASS_SCHEMAS first, so unknown
    fields, missing fields, wrong types and unknown enum values
    refuse per side instead of silently skipping causes during the
    comparison. Genuine scalar leaves (open_calls, settlement,
    stdout_data_sink) are not constrained.
    """
    if not isinstance(document, dict):
        return "report is not an object"
    if document.get("schema") != PROFILE_SCHEMA_ID:
        return f"schema is {document.get('schema')!r}"
    evidence = document.get("evidence")
    if not isinstance(evidence, dict):
        return "evidence is not an object"
    if evidence.get("completeness") not in PROFILE_COMPLETENESS_VALUES:
        return f"completeness is {evidence.get('completeness')!r}"
    if evidence.get("verdict_detail") not in PROFILE_DETAIL_VALUES:
        return f"verdict_detail is {evidence.get('verdict_detail')!r}"
    classes = evidence.get("gap_classes")
    if not isinstance(classes, dict):
        return "gap_classes is not an object"
    loss_error = loss_classes_error(classes)
    if loss_error:
        return loss_error
    if not isinstance(evidence.get("skipped"), list):
        return "skipped is not an array"
    if not isinstance(document.get("functions"), list):
        return "functions is not an array"
    return ""


def skipped_pairs(rows: list, side: str) -> tuple:
    """(pairs, error): the typed (name, reason) set of skipped rows.

    error names the first malformed row (fail closed); pairs is empty
    then. Multiplicity is timing-driven and intentionally unchecked:
    new skip KINDS are the signal.
    """
    pairs = set()
    for pos, row in enumerate(rows):
        if not isinstance(row, dict):
            return set(), f"{side} skipped[{pos}] is not an object"
        name = row.get("name")
        reason = row.get("reason")
        if not isinstance(name, str) or not isinstance(reason, str):
            return set(), (
                f"{side} skipped[{pos}] lacks string name/reason")
        pairs.add((name, reason))
    return pairs, ""


def compare_observed_profiles(old: dict, new: dict) -> tuple:
    """(ok, detail, extra): the new build observes the F2 run like old.

    Both observed-profile v3 documents come from the same workload
    (PROFILE_EXITS_COUNT short-lived exits plus one SoftHSM child)
    under `run --manifest`. Both sides parse their loss-class entries
    through LOSS_CLASS_SCHEMAS first; the cause comparison below then
    walks exactly the schema classes. Per-function (calls, errors)
    compare exactly over rows joined by sorted names (a duplicated
    join or a row the other side lacks fails); the new (completeness,
    verdict_detail) must equal old or improve to COMPLETE with a
    clean_proven detail; every new gap cause and skipped pair must
    already occur on the old side. The old side must carry at least
    one counted call: comparing against an unobserved workload is
    vacuous, never a pass. Malformed documents refuse. This function
    reads the profile count keys (calls, errors) that the mechanical
    closure test allows only here.
    """
    for side, document in (("old", old), ("new", new)):
        error = profile_report_shape_error(document)
        if error:
            return False, f"{side} report untyped: {error}", {}
    old_rows = {}
    for pos, row in enumerate(old["functions"]):
        if not isinstance(row, dict):
            return False, f"old functions[{pos}] is not an object", {}
        names = row.get("names")
        if (not isinstance(names, list) or not names
                or any(not isinstance(item, str) for item in names)):
            return False, (
                f"old functions[{pos}].names is not a nonempty string "
                "array"), {}
        calls_value = row.get("calls")
        errors_value = row.get("errors")
        if not _exact_int(calls_value) or calls_value < 0:
            return False, (
                f"old functions[{pos}].calls is not an integer >= 0"), {}
        if not _exact_int(errors_value) or errors_value < 0:
            return False, (
                f"old functions[{pos}].errors is not an integer >= 0"), {}
        key = tuple(sorted(names))
        if key in old_rows:
            return False, (
                f"old functions share names {sorted(names)}: cannot "
                "join rows exactly"), {}
        old_rows[key] = (calls_value, errors_value)
    new_rows = {}
    for pos, row in enumerate(new["functions"]):
        if not isinstance(row, dict):
            return False, f"new functions[{pos}] is not an object", {}
        names = row.get("names")
        if (not isinstance(names, list) or not names
                or any(not isinstance(item, str) for item in names)):
            return False, (
                f"new functions[{pos}].names is not a nonempty string "
                "array"), {}
        calls_value = row.get("calls")
        errors_value = row.get("errors")
        if not _exact_int(calls_value) or calls_value < 0:
            return False, (
                f"new functions[{pos}].calls is not an integer >= 0"), {}
        if not _exact_int(errors_value) or errors_value < 0:
            return False, (
                f"new functions[{pos}].errors is not an integer >= 0"), {}
        key = tuple(sorted(names))
        if key in new_rows:
            return False, (
                f"new functions share names {sorted(names)}: cannot "
                "join rows exactly"), {}
        new_rows[key] = (calls_value, errors_value)
    if not any(seen > 0 for seen, _ in old_rows.values()):
        return False, (
            "old workload unobserved: no function row counts a call "
            "(vacuous)"), {}
    old_pair = (old["evidence"]["completeness"],
                old["evidence"]["verdict_detail"])
    new_pair = (new["evidence"]["completeness"],
                new["evidence"]["verdict_detail"])
    extra = {
        "old_verdict": list(old_pair),
        "new_verdict": list(new_pair),
        "functions_compared": len(old_rows),
    }
    if new_pair != old_pair and not (
            old_pair != PROFILE_COMPLETE_PAIR
            and new_pair == PROFILE_COMPLETE_PAIR):
        return False, (
            f"terminal verdict regressed: old "
            f"{old_pair[0]}/{old_pair[1]} new "
            f"{new_pair[0]}/{new_pair[1]}"), extra
    old_classes = old["evidence"]["gap_classes"]
    new_classes = new["evidence"]["gap_classes"]
    for key in LOSS_CLASS_SCHEMAS:
        old_causes = old_classes[key]["causes"]
        new_causes = new_classes[key]["causes"]
        added = sorted(set(new_causes) - set(old_causes))
        if added:
            return False, (
                f"new gap causes exceed old in {key!r}: {added} "
                f"(old {sorted(set(old_causes))})"), extra
    old_skipped, error = skipped_pairs(
        old["evidence"]["skipped"], "old")
    if error:
        return False, error, extra
    new_skipped, error = skipped_pairs(
        new["evidence"]["skipped"], "new")
    if error:
        return False, error, extra
    added_skips = sorted(new_skipped - old_skipped)
    if added_skips:
        return False, (
            f"new skipped rows exceed old: {added_skips}"), extra
    if set(old_rows) != set(new_rows):
        only_old = sorted(set(old_rows) - set(new_rows))[:3]
        only_new = sorted(set(new_rows) - set(old_rows))[:3]
        return False, (
            f"function rows differ: only-old={only_old} "
            f"only-new={only_new}"), extra
    for key in sorted(old_rows):
        if old_rows[key] != new_rows[key]:
            old_seen, old_failed = old_rows[key]
            new_seen, new_failed = new_rows[key]
            return False, (
                f"{list(key)}: old (calls, errors)="
                f"({old_seen}, {old_failed}) new="
                f"({new_seen}, {new_failed})"), extra
    return True, (
        f"profile parity: {len(old_rows)} function rows exact; "
        f"terminal {new_pair[0]}/{new_pair[1]}; new causes and "
        "skips covered by old"), extra


def write_profile_workload(workdir: Path, module: str) -> Path:
    """Write the F2 workload script: many short exits, one SoftHSM child.

    The observer runs it under `run --manifest`: PROFILE_EXITS_COUNT
    /bin/true exits (past the 1024 exit-order bound) then the shared
    upgrade workload's --child (one SoftHSM call sequence).
    """
    workload = SCRIPT_DIR / "upgrade-softhsm-workload.py"
    script = workdir / "f2-many-exits-workload.sh"
    script.write_text(
        "#!/bin/sh\n"
        "# F2 many-exits workload (written by upgrade-gate6.py).\n"
        "set -u\n"
        "i=1\n"
        f"while [ \"$i\" -le {PROFILE_EXITS_COUNT} ]; do\n"
        "  /bin/true\n"
        "  i=$((i + 1))\n"
        "done\n"
        f"exec {shlex.quote(sys.executable)} "
        f"{shlex.quote(str(workload))} "
        f"--module {shlex.quote(module)} --child\n"
    )
    os.chmod(script, 0o755)
    return script


def chown_tree_to_invoker(root: Path) -> str:
    """Hand a prepared token tree to the sudo invoker; "" means done.

    Returns "" when the gate is not root-under-sudo (no handover to
    do) or after a successful handover, else a typed refusal. The
    observed child runs as the invoker while prepare_token creates
    root-only paths, so without the handover the child cannot read
    its token and C_Initialize fails.
    """
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return ""
    try:
        uid = int(os.environ.get("SUDO_UID", ""))
    except ValueError:
        return ""
    if uid == 0:
        return ""
    try:
        gid = int(os.environ.get("SUDO_GID", "-1"))
    except ValueError:
        gid = -1
    try:
        for base, dirs, files in os.walk(root):
            os.chown(base, uid, gid)
            for name in dirs + files:
                os.chown(os.path.join(base, name), uid, gid)
    except OSError as exc:
        return f"token handover to {uid}:{gid} failed: {exc}"
    return ""


def generate_run_report(binary: Path, output: Path, manifest: Path,
                        module: str) -> str:
    """Capture the F2 workload with one binary; "" means success.

    The SoftHSM token is prepared before the capture (via the shared
    workload module) and handed to the observed tree as SOFTHSM2_CONF,
    so the child makes its deterministic call sequence with no token
    subprocess of its own: short-lived grandchildren shed racily, and
    exact cross-build counts need a fixed call set.
    """
    try:
        script = write_profile_workload(output.parent, module)
    except OSError as exc:
        return f"workload setup failed for {binary}: {exc}"
    previous_conf = os.environ.get("SOFTHSM2_CONF")
    try:
        token_dir = workload.prepare_token()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        return f"token setup failed for {binary}: {exc}"
    try:
        handover = chown_tree_to_invoker(Path(token_dir.name))
        if handover:
            return f"token setup failed for {binary}: {handover}"
        conf = os.path.join(token_dir.name, "softhsm2.conf")
        completed = run(
            [
                str(binary),
                "run",
                "--manifest",
                str(manifest),
                "-o",
                str(output),
                *output_owner_arguments(output),
                "--",
                "/bin/sh",
                str(script),
            ],
            timeout=300,
            env=dict(os.environ, SOFTHSM2_CONF=conf),
        )
    finally:
        if previous_conf is None:
            os.environ.pop("SOFTHSM2_CONF", None)
        else:
            os.environ["SOFTHSM2_CONF"] = previous_conf
        token_dir.cleanup()
    if completed.returncode != 0 or not output.exists():
        return (
            f"{binary} F2 run rc={completed.returncode} "
            f"stderr={completed.stderr[:300]}"
        )
    try:
        document = load_json_file(output)
    except ValueError as exc:
        return f"{binary} report unreadable: {exc}"
    error = profile_report_shape_error(document)
    if error:
        return f"{binary} invalid F2 run report: {error}"
    return ""


def run_gate(args, workdir: Path, result: dict) -> int:
    # Allowed output vocabulary is the delivered candidate-era schema,
    # bound before anything validates (missing/unreadable input refuses
    # at first use, never passes). The run records every schema input
    # with its digest, so the result shows what qualified it.
    artifact_validation.set_inventory_schema_input(args.new_inventory_schema)
    artifact_validation.set_diff_schema_input(args.new_diff_schema)

    def _digest(path):
        try:
            return sha256_of(path)
        except OSError as exc:
            return f"unreadable: {exc}"

    def _dir_digests(path):
        try:
            return {
                entry.name: sha256_of(entry)
                for entry in sorted(Path(path).iterdir())
            }
        except OSError as exc:
            return f"unreadable: {exc}"

    result["notes"]["schema_inputs"] = {
        "new_inventory_schema": {
            "path": str(args.new_inventory_schema),
            "sha256": _digest(args.new_inventory_schema),
        },
        "new_diff_schema": {
            "path": str(args.new_diff_schema),
            "sha256": _digest(args.new_diff_schema),
        },
        "old_schema_dir": {
            "path": str(args.old_schema_dir),
            "files": _dir_digests(args.old_schema_dir),
        },
        "new_schema_dir": {
            "path": str(args.new_schema_dir),
            "files": _dir_digests(args.new_schema_dir),
        },
    }
    pin_errors = [
        verify_artifact_pin("v071-observer-binary", args.old_binary),
        verify_artifact_pin("v071-profile-fixture", PROFILE_FIXTURE),
    ]
    pin_detail = "; ".join(error for error in pin_errors if error)
    check(
        result,
        "inputs_present",
        args.old_binary.is_file()
        and os.access(args.old_binary, os.X_OK)
        and args.new_binary.is_file()
        and os.access(args.new_binary, os.X_OK)
        and not pin_detail,
        f"old={args.old_binary} new={args.new_binary}"
        + (f"; {pin_detail}" if pin_detail else ""),
    )

    # 1. Generate old + new inventory churn reports from live targets.
    module = find_provider_module()
    check(result, "reports_generated", module is not None, "no SoftHSM provider found")
    old_report = workdir / "v071-inventory.json"
    new_report = workdir / "v072-inventory.json"
    helper = getattr(args, "helper_binary", None) or args.new_binary.parent / "p11scope-discover"
    manifest = workdir / "softhsm-manifest.json"
    manifest_detail = generate_manifest(helper, module, manifest)
    if manifest_detail:
        check(result, "reports_generated", False, manifest_detail)
    for binary, output in ((args.old_binary, old_report), (args.new_binary, new_report)):
        detail = generate_scan_report(binary, output, module)
        if detail:
            check(result, "reports_generated", False, detail)
    check(
        result,
        "reports_generated",
        True,
        f"old={old_report} new={new_report}",
    )
    try:
        old = load_json_file(old_report)
        new = load_json_file(new_report)
    except ValueError as exc:
        check(result, "inventory_reports_typed", False, f"report load: {exc}")
    inventory_errors = []
    old_errors = artifact_validation.inventory_errors(old)
    new_errors = artifact_validation.inventory_errors(new)
    if old_errors:
        inventory_errors.append(f"old: {old_errors[0]}")
    if new_errors:
        inventory_errors.append(f"new: {new_errors[0]}")
    check(
        result,
        "inventory_reports_typed",
        not inventory_errors,
        "; ".join(inventory_errors)
        if inventory_errors
        else "old/new inventory reports carry typed root, observation, budget, row and gap content",
    )

    # 1b. Ledger validation, then admission parity before B1:
    # comparing key shapes across an admission-divergent pair is noise;
    # the shortfall gets one signature.
    old_ledger_ok, old_ledger, old_ledger_detail = validate_ledger(
        ledger_dir_for(old_report), "old")
    new_ledger_ok, new_ledger, new_ledger_detail = validate_ledger(
        ledger_dir_for(new_report), "new")
    check(
        result,
        "ledgers_typed",
        old_ledger_ok and new_ledger_ok,
        f"old: {old_ledger_detail}; new: {new_ledger_detail}",
    )
    # Both reports render after their captures complete, so the usage
    # reads are post-stop by construction (no report field marks it).
    parity_ok, parity_detail, parity_extra = admission_parity(
        old, new, old_ledger, new_ledger, post_stop=True)
    result["notes"]["admission"] = parity_extra
    check(result, "admission_parity", parity_ok, parity_detail)
    gap_ok, gap_detail, gap_extra = gap_parity(old, new)
    result["notes"]["gap_parity"] = gap_extra
    check(result, "gap_parity", gap_ok, gap_detail)

    # 1c. Attribution-aware loss tripwire: both captures ran the same
    # workload (ledgers above), so the new total observed use must
    # cover the old total; use that merely moved facets (unbound to
    # attributed or departed) still counts. A shortfall fails by name.
    old_totals = report_usage_totals(old)
    new_totals = report_usage_totals(new)
    result["notes"]["usage_totals"] = {"old": old_totals, "new": new_totals}
    check(
        result,
        "usage_totals",
        new_totals["total"] >= old_totals["total"],
        f"old_total={old_totals['total']} "
        f"(attributed={old_totals['attributed']} "
        f"departed={old_totals['departed']} "
        f"unbound={old_totals['unbound']}) "
        f"new_total={new_totals['total']} "
        f"(attributed={new_totals['attributed']} "
        f"departed={new_totals['departed']} "
        f"unbound={new_totals['unbound']})",
    )

    # 2. B1: departed_use delta is exactly B1 plus schema-declared
    # keys, nothing else, and every pinned B1 key is present in the new
    # typed report. Reason leaves compare by vocabulary, never by
    # occurrence.
    try:
        inventory_schema = json.loads(Path(args.new_inventory_schema).read_text())
    except (OSError, ValueError) as exc:
        check(result, "b1_schemas", False, f"schema load: {exc}")
    check(
        result,
        "b1_schemas",
        True,
        f"schema={args.new_inventory_schema} "
        f"sha256={result['notes']['schema_inputs']['new_inventory_schema']['sha256']}",
    )
    vocabularies, vocab_error = load_reason_vocabularies()
    check(
        result,
        "b1_vocabularies",
        not vocab_error,
        vocab_error
        or f"v071/v072 cover {len(REASON_MAP_PREFIXES)} reason maps",
    )
    removed_labels = vocab_removed_labels(
        vocabularies["v071"], vocabularies["v072"]
    )
    check(
        result,
        "b1_vocab_removed",
        len(removed_labels) == 0,
        f"removed_reasons={sorted(removed_labels)}",
    )
    old_keys = set(flatten_keys(old))
    new_keys = set(flatten_keys(new))
    new_values = flatten_values(new)
    # v0.7.1 shipped no inventory schema file, so the v071 side is
    # vacuous (see the run-input comment above); only the v0.7.2
    # declaration rule is live.
    delta = evaluate_b1_delta(old_keys, new_keys, vocabularies,
                              inventory_schema, None,
                              new_values=new_values)
    check(
        result,
        "b1_no_removed",
        len(delta["removed"]) == 0 and len(delta["removed_unknown"]) == 0,
        f"removed={sorted(delta['removed'])} "
        f"unknown={sorted(delta['removed_unknown'])}",
    )
    check(
        result,
        "b1_all_present",
        len(delta["missing_b1"]) == 0,
        f"missing B1={sorted(delta['missing_b1'])}",
    )
    check(
        result,
        "b1_exact",
        len(delta["unexpected"]) == 0,
        f"unexpected new keys={sorted(delta['unexpected'])}",
    )
    old_has_departed = key_exists(old, "departed_use")
    check(
        result,
        "b1_old_absent",
        not old_has_departed,
        "departed_use key present in old report"
        if old_has_departed
        else "no departed_use key in old report",
    )

    # 3. B2: live_joint_feed_absent in the v1-v5 reason enums, and the new
    # reader renders it through rather than merely exiting zero.
    try:
        old_schemas, new_schemas = load_object_observation_schemas(
            args.old_schema_dir, args.new_schema_dir
        )
    except (OSError, json.JSONDecodeError) as exc:
        check(result, "b2_schemas", False, f"schema load: {exc}")
    old_carrying = [
        name
        for name, schema in old_schemas.items()
        if schema_reason_has(schema, LIVE_JOINT_REASON)
    ]
    check(
        result,
        "b2_old_absent",
        not old_carrying,
        f"old schemas carrying the reason={old_carrying}",
    )
    new_missing = [
        name
        for name, schema in new_schemas.items()
        if not schema_reason_has(schema, LIVE_JOINT_REASON)
    ]
    check(
        result,
        "b2_new_present",
        not new_missing,
        f"new schemas missing the reason={new_missing}",
    )

    try:
        injected = load_json_file(old_report)
        budgets = injected["object_observations"]["budgets"]
        if not isinstance(budgets, dict):
            raise TypeError("object_observations.budgets is not an object")
        injected["object_observations"] = {
            "version": 1,
            "revision": 1,
            "status": "partial",
            "reason": LIVE_JOINT_REASON,
            "budgets": budgets,
            "gaps": {"rows": [], "suppressed": 0},
            "key_operations": [],
            "objects": [],
            "sessions": [],
            "unknown_key_operations": [],
        }
    except (ValueError, KeyError, TypeError) as exc:
        check(result, "b2_reader_accepts", False, f"cannot build injection: {exc}")
    injected_path = workdir / "injected-live-joint.json"
    injected_path.write_text(json.dumps(injected))
    completed = run([str(args.new_binary), "inventory", "cbom", str(injected_path), "--json"])
    rendered = None
    cbom = {}
    cbom_errors = ["cbom command failed"]
    reader_detail = f"rc={completed.returncode}"
    if completed.returncode == 0:
        try:
            cbom = json.loads(completed.stdout)
            cbom_errors = artifact_validation.cbom_inventory_errors(cbom, injected)
            rendered = cbom_properties(cbom).get("p11scope:object_observations")
            reader_detail = (
                cbom_errors[0]
                if cbom_errors
                else f"object_observations={rendered!r}"
            )
        except json.JSONDecodeError as exc:
            cbom_errors = [f"cbom JSON parse: {exc}"]
            reader_detail = cbom_errors[0]
    expected_render = f"partial ({LIVE_JOINT_REASON})"
    rendered_ok = not cbom_errors and cbom_live_joint_rendered(cbom)
    check(
        result,
        "b2_reader_accepts",
        rendered_ok,
        f"{reader_detail}, expected {expected_render!r}",
    )

    # 4. B3: the profile schema keeps the four new evidence fields
    # optional: no then.required or evidence-required delta, with the
    # exact dependentRequired coupling over the four fields.
    try:
        old_prof, new_prof = load_profile_schemas(
            args.old_schema_dir, args.new_schema_dir
        )
    except (OSError, json.JSONDecodeError) as exc:
        check(result, "b3_schemas", False, f"schema load: {exc}")

    old_req = required_evidence(old_prof)
    new_req = required_evidence(new_prof)
    added = new_req - old_req
    removed = old_req - new_req
    old_then = then_required(old_prof)
    new_then = then_required(new_prof)
    then_added = new_then - old_then
    then_removed = old_then - new_then
    coupling = then_coupling(new_prof)
    expected_coupling = {
        field: set(B3_COUPLED_FIELDS) - {field}
        for field in B3_COUPLED_FIELDS
    }
    coupling_ok = coupling == expected_coupling
    check(
        result,
        "b3_then_exact",
        not then_added and not then_removed and coupling_ok,
        f"then_added={sorted(then_added)} "
        f"then_removed={sorted(then_removed)} "
        f"coupling_ok={coupling_ok}",
    )
    check(
        result,
        "b3_exact",
        not added and not removed,
        f"added={sorted(added)} removed={sorted(removed)}",
    )
    result["notes"]["b3_coverage"] = (
        "the four v0.7.2 evidence fields are optional and coupled by "
        "dependentRequired (accepted contract); upgrade notes must no "
        "longer list B3 as breaking (docs item, gate 21)"
    )

    # New cbom still reads a real v0.7.1-generated profile (lenient reader).
    # The fixture has non-empty capture-module, evidence, function and mechanism
    # rows; conversion must flow those rows into typed cbom properties rather
    # than merely exiting zero on a sparse synthetic object.
    try:
        profile_doc = load_json_file(PROFILE_FIXTURE)
    except ValueError as exc:
        check(result, "b3_fixture_old_shape", False, f"fixture load: {exc}")
    fixture_ok = profile_fixture_old_shape(profile_doc)
    check(
        result,
        "b3_fixture_old_shape",
        fixture_ok,
        "real v0.7.1 profile fixture with modules/evidence/functions/mechanisms "
        "and without the four coupled evidence keys"
        if fixture_ok
        else "fixture is not a substantive old-shaped v0.7.1 profile",
    )

    # Versioned-schema matrix: the v0.7.1 artifact is valid against the
    # schema file shipped at tag v0.7.1, and (accepted contract) also
    # against the candidate schema, whose four evidence fields are
    # optional and coupled instead of required.
    # Both era schemas come from delivered files (see extract-era-schema-dir.sh),
    # so the matrix runs on git-less hosts; the real paths anchor relative
    # $ref resolution (this schema has no external references, so a future
    # one would fail loudly instead of resolving somewhere stale).
    old_schema_path = (
        Path(args.old_schema_dir) / "observed-profile-v3.schema.json"
    )
    new_schema_path = (
        Path(args.new_schema_dir) / "observed-profile-v3.schema.json"
    )
    # Both profile schemas are legacy loose contracts (partial subschemas
    # plus lane-gated conditionals): strict would refuse the product's own
    # output and break if-matching, so the matrix stays non-strict. Strict
    # fail-closed applies to the current complete schemas (inventory, diff,
    # CBOM, object observations). The old fixture bytes are pinned by sha256.
    try:
        old_schema_errors = artifact_validation.json_schema.validate(
            profile_doc, old_prof, old_schema_path, strict=False
        )
        head_schema_errors = artifact_validation.json_schema.validate(
            profile_doc, new_prof, new_schema_path, strict=False
        )
    except artifact_validation.json_schema.SchemaError as exc:
        check(result, "b3_schema_matrix", False, f"schema validation error: {exc}")
    check(
        result,
        "b3_old_schema_passes",
        not old_schema_errors,
        "v0.7.1 artifact validates against tag v0.7.1 schema"
        if not old_schema_errors
        else old_schema_errors[0],
    )
    check(
        result,
        "b3_old_against_head_expected_failure",
        not head_schema_errors,
        "old validates under candidate schema (accepted optional contract)"
        if not head_schema_errors
        else f"old rejected under candidate schema: {head_schema_errors[0]}",
    )
    result["notes"]["b3_schema_matrix"] = (
        "old artifact/tag-v0.7.1 schema: valid; old artifact/candidate "
        "schema: valid under the accepted optional coupled contract"
    )
    try:
        full_evidence = dict(profile_doc.get("evidence", {}))
        for field in B3_COUPLED_FIELDS:
            full_evidence[field] = 0
        full_errors = artifact_validation.json_schema.validate(
            dict(profile_doc, evidence=full_evidence),
            new_prof,
            new_schema_path,
            strict=False,
        )
        unenforced = []
        for field in sorted(B3_COUPLED_FIELDS):
            single_evidence = dict(profile_doc.get("evidence", {}))
            single_evidence[field] = 0
            single_errors = artifact_validation.json_schema.validate(
                dict(profile_doc, evidence=single_evidence),
                new_prof,
                new_schema_path,
                strict=False,
            )
            if not single_errors:
                unenforced.append(field)
    except artifact_validation.json_schema.SchemaError as exc:
        check(result, "b3_coupling_enforced", False, f"schema validation error: {exc}")
    check(
        result,
        "b3_coupling_enforced",
        not full_errors and not unenforced,
        f"full_set_errors={len(full_errors)} "
        f"unenforced_singles={unenforced}",
    )

    completed = run(
        [str(args.new_binary), "inventory", "cbom", str(PROFILE_FIXTURE), "--json"]
    )
    cbom = {}
    profile_errors = ["cbom command failed"]
    profile_detail = f"rc={completed.returncode}"
    if completed.returncode == 0:
        try:
            cbom = json.loads(completed.stdout)
            profile_errors = artifact_validation.cbom_profile_errors(cbom, profile_doc)
            profile_detail = (
                profile_errors[0]
                if profile_errors
                else "typed profile markers and substantive rows present"
            )
        except json.JSONDecodeError as exc:
            profile_errors = [f"cbom JSON parse: {exc}"]
            profile_detail = profile_errors[0]
    profile_ok = completed.returncode == 0 and not profile_errors
    check(result, "b3_reader_accepts_old", profile_ok, profile_detail)

    # 5. New binary reads old via cbom and diff.
    completed = run([str(args.new_binary), "inventory", "cbom", str(old_report), "--json"])
    check(
        result,
        "cbom_reads_old",
        completed.returncode == 0,
        f"rc={completed.returncode}",
    )
    try:
        cbom = json.loads(completed.stdout)
        cbom_errors = artifact_validation.cbom_inventory_errors(cbom, old)
        cbom_typed_ok = not cbom_errors
        cbom_typed_detail = (
            cbom_errors[0]
            if cbom_errors
            else "typed inventory cbom flow-through matches scope/window/passes/gaps/provider/application counts"
        )
    except json.JSONDecodeError as exc:
        cbom_typed_ok = False
        cbom_typed_detail = f"cbom JSON parse: {exc}"
    check(result, "cbom_old_typed", cbom_typed_ok, cbom_typed_detail)

    completed = run(
        [
            str(args.new_binary),
            "inventory",
            "diff",
            str(old_report),
            str(old_report),
            "--json",
        ]
    )
    zero_detail = f"rc={completed.returncode}"
    zero_ok = completed.returncode == 0
    if zero_ok:
        try:
            same_diff = json.loads(completed.stdout)
            zero_errors = artifact_validation.diff_errors(same_diff, old, old)
            if same_diff.get("application_changes") != [] or same_diff.get("module_path_changes") != []:
                zero_errors.append("same-input diff has nonempty application/module-path changes")
            zero_ok = not zero_errors
            zero_detail = (
                zero_errors[0]
                if zero_errors
                else "typed ten-field diff, consistent before/after snapshots and zero changes"
            )
        except json.JSONDecodeError as exc:
            zero_ok = False
            zero_detail = f"diff JSON parse: {exc}"
    check(result, "diff_old_old_zero", zero_ok, zero_detail)

    completed = run(
        [
            str(args.new_binary),
            "inventory",
            "diff",
            str(old_report),
            str(new_report),
            "--json",
        ]
    )
    check(result, "diff_old_new", completed.returncode == 0, f"rc={completed.returncode}")
    try:
        diff_doc = json.loads(completed.stdout)
        diff_errors = artifact_validation.diff_errors(diff_doc, old, new)
        diff_ok = not diff_errors
        diff_detail = (
            diff_errors[0]
            if diff_errors
            else "typed ten-field diff with consistent before/after snapshots, comparison and summary"
        )
    except json.JSONDecodeError as exc:
        diff_doc = {}
        diff_detail = f"diff JSON parse: {exc}"
        diff_ok = False
    check(result, "diff_typed", diff_ok, diff_detail)

    # The churn workload keeps one caller alive while short-lived children
    # enter and leave over several passes.  A lifecycle claim for that group
    # is only acceptable when the reader names the pre-fold input limitation
    # (lane v072-compat-071); otherwise independent windows must not invent
    # a lifecycle transition.
    lifecycle_rows = []
    if isinstance(diff_doc, dict):
        for row in diff_doc.get("application_changes", []):
            if isinstance(row, dict) and any("lifecycle" in str(change) for change in row.get("changes", [])):
                lifecycle_rows.append(row)
    try:
        accepted_folds = fold_limitation_names(
            json.loads(Path(args.new_diff_schema).read_text())
        )
    except (OSError, ValueError):
        accepted_folds = set()
    limitations = diff_doc.get("limitations", []) if isinstance(diff_doc, dict) else []
    pre_fold_present = any(name in accepted_folds for name in limitations)
    check(
        result,
        "diff_churn_lifecycle",
        not lifecycle_rows or pre_fold_present,
        f"lifecycle_rows={len(lifecycle_rows)} "
        f"accepted_folds={sorted(accepted_folds)} "
        f"present={pre_fold_present}",
    )

    result["status"] = "pass"
    return emit(workdir, result, 0)


def run_profile_gate(args, workdir: Path, result: dict) -> int:
    """Gate 6 profile leg: old-vs-new `run --manifest` on the F2 workload."""
    check(
        result,
        "profile_inputs_present",
        args.old_binary.is_file()
        and os.access(args.old_binary, os.X_OK)
        and args.new_binary.is_file()
        and os.access(args.new_binary, os.X_OK),
        f"old={args.old_binary} new={args.new_binary}",
    )
    module = find_provider_module()
    check(result, "profile_reports_generated", module is not None,
          "no SoftHSM provider found")
    helper = getattr(args, "helper_binary", None) or args.new_binary.parent / "p11scope-discover"
    manifest = workdir / "f2-softhsm-manifest.json"
    manifest_detail = generate_manifest(helper, module, manifest)
    if manifest_detail:
        check(result, "profile_reports_generated", False, manifest_detail)
    old_report = workdir / "v071-run.json"
    new_report = workdir / "v072-run.json"
    for binary, output in ((args.old_binary, old_report),
                           (args.new_binary, new_report)):
        detail = generate_run_report(binary, output, manifest, module)
        if detail:
            check(result, "profile_reports_generated", False, detail)
    check(
        result,
        "profile_reports_generated",
        True,
        f"old={old_report} new={new_report}",
    )
    try:
        old = load_json_file(old_report)
        new = load_json_file(new_report)
    except ValueError as exc:
        check(result, "profile_reports_typed", False, f"report load: {exc}")
    shape_errors = []
    old_error = profile_report_shape_error(old)
    new_error = profile_report_shape_error(new)
    if old_error:
        shape_errors.append(f"old: {old_error}")
    if new_error:
        shape_errors.append(f"new: {new_error}")
    check(
        result,
        "profile_reports_typed",
        not shape_errors,
        "; ".join(shape_errors)
        if shape_errors
        else "old/new F2 run reports are typed observed-profile v3",
    )
    parity_ok, parity_detail, parity_extra = compare_observed_profiles(
        old, new)
    result["notes"]["profile_parity"] = parity_extra
    check(result, "profile_parity", parity_ok, parity_detail)
    result["status"] = "pass"
    return emit_profile(workdir, result, 0)


def emit(workdir: Path, result: dict, code: int) -> int:
    out = workdir / "gate6-result.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return code


def emit_profile(workdir: Path, result: dict, code: int) -> int:
    out = workdir / "gate6-profile-result.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return code


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--old-binary", required=True, type=Path)
    parser.add_argument("--new-binary", required=True, type=Path)
    parser.add_argument("--helper-binary", type=Path)
    parser.add_argument("--workdir", required=True, type=Path)
    parser.add_argument("--profile-compare", action="store_true")
    parser.add_argument("--new-inventory-schema", type=Path)
    parser.add_argument("--new-diff-schema", type=Path)
    parser.add_argument("--old-schema-dir", type=Path)
    parser.add_argument("--new-schema-dir", type=Path)
    args = parser.parse_args()
    workdir = args.workdir
    result = initial_result()
    try:
        workdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        result["checks"]["internal"] = {"pass": False, "detail": repr(exc)}
        result["fail_reason"] = f"internal: {exc!r}"
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1
    if args.profile_compare:
        try:
            return run_profile_gate(args, workdir, result)
        except GateFailure:
            return emit_profile(workdir, result, 1)
        except Exception as exc:  # typed failure record even for an unexpected checker bug
            result["checks"]["internal"] = {"pass": False, "detail": repr(exc)}
            result["fail_reason"] = f"internal: {exc!r}"
            return emit_profile(workdir, result, 1)
    missing = sorted(
        name for name in ("new_inventory_schema", "new_diff_schema",
                          "old_schema_dir", "new_schema_dir")
        if getattr(args, name) is None
    )
    if missing:
        result["checks"]["internal"] = {
            "pass": False,
            "detail": f"missing inventory-mode inputs: {missing}",
        }
        result["fail_reason"] = f"internal: missing {missing}"
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1
    try:
        return run_gate(args, workdir, result)
    except GateFailure:
        return emit(workdir, result, 1)
    except Exception as exc:  # typed failure record even for an unexpected checker bug
        result["checks"]["internal"] = {"pass": False, "detail": repr(exc)}
        result["fail_reason"] = f"internal: {exc!r}"
        return emit(workdir, result, 1)


if __name__ == "__main__":
    raise SystemExit(main())
